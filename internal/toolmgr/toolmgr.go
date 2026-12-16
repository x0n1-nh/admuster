// Package toolmgr manages the lifecycle of the supported audit tools: version
// discovery, download with hash verification, archive extraction, a local
// cache, portable imports, version pinning, and fully offline operation. Tool
// specifics come from the data-driven catalog; nothing tool-specific is
// hardcoded here.
package toolmgr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
)

// userAgent is intentionally generic: it must not leak the operator's identity
// or the client's details to GitHub or any download host.
const userAgent = "admuster/1.0 (+offline-capable)"

const metaFile = ".admuster-tool.json"

// InstallInfo records what is installed for a tool. Persisted alongside the
// tool's binaries so the state survives restarts and feeds the campaign record.
type InstallInfo struct {
	ToolID      string    `json:"tool_id"`
	Version     string    `json:"version"`
	Source      string    `json:"source"`
	SHA256      string    `json:"sha256,omitempty"`
	AssetName   string    `json:"asset_name,omitempty"`
	ExeRelPath  string    `json:"exe_rel_path,omitempty"`
	InstalledAt time.Time `json:"installed_at"`
	Pinned      bool      `json:"pinned"`
	// Integrity records how the SHA-256 was established: "pinned-sha256" when it
	// matched an expected hash from the catalog, else "recorded-on-download"
	// (trust-on-first-use) or "imported".
	Integrity string `json:"integrity,omitempty"`
	// Signature is the Authenticode verification result for the primary
	// executable (authenticity, distinct from integrity): Valid / NotSigned /
	// HashMismatch / etc. Signer is the signing certificate subject, if any.
	Signature string `json:"signature,omitempty"`
	Signer    string `json:"signer,omitempty"`
	// SignatureNote goes with Signature. Without a verdict ("Unavailable",
	// "UnknownError") it says why, the check's time against its limit, and the
	// session it ran in. For a verdict that rests on the certificate chain it
	// says the check was made offline and whether revocation was checked.
	// Empty for an unsigned file.
	SignatureNote string `json:"signature_note,omitempty"`
}

// ReleaseInfo is the release a tool's definition resolves to.
type ReleaseInfo struct {
	Version     string
	AssetName   string
	DownloadURL string
	Digest      string // "sha256:..." as GitHub states it, or empty
}

// Manager coordinates tool acquisition.
type Manager struct {
	ToolsDir string
	CacheDir string
	Offline  bool
	HTTP     *http.Client
	Log      *logx.Logger
	// Embedded reads a file carried inside the program for a tool; nil means the
	// copies built into this executable.
	Embedded func(id, name string) []byte
	// placed, set only by tests, is called when a new folder has just been moved
	// into place, where an antivirus can act.
	placed func(dir string)
	// approvePin is catalog.ApprovePin; tests give it a made-up program.
	approvePin func(diskDir, id string, shown model.Source, tag, sha256 string, at time.Time) (*model.ToolDef, error)
}

// New builds a Manager with a bounded HTTP client.
func New(toolsDir, cacheDir string, offline bool, log *logx.Logger) *Manager {
	return &Manager{
		ToolsDir: toolsDir,
		CacheDir: cacheDir,
		Offline:  offline,
		HTTP:     &http.Client{Timeout: 10 * time.Minute},
		Log:      log,

		approvePin: catalog.ApprovePin,
	}
}

// installDir is where a tool's binaries live.
func (m *Manager) installDir(id string) string { return filepath.Join(m.ToolsDir, id) }

// Installed returns the recorded install info for a tool, if present. For a
// script unpacked from the program the file is read again: a removed one is not
// installed, and a changed one is not reported as verified.
func (m *Manager) Installed(id string) (*InstallInfo, bool) {
	b, err := os.ReadFile(filepath.Join(m.installDir(id), metaFile))
	if err != nil {
		return nil, false
	}
	var info InstallInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return nil, false
	}
	if info.Source == string(model.SourceEmbedded) {
		got, err := sha256File(filepath.Join(m.installDir(id), filepath.Base(info.AssetName)))
		if err != nil {
			return nil, false
		}
		if got != info.SHA256 {
			info.SHA256, info.Integrity = got, "MODIFIED (differs from the unpacked file)"
		}
	}
	return &info, true
}

func (m *Manager) saveInfo(info *InstallInfo) error {
	return writeInfo(m.installDir(info.ToolID), info)
}

// writeInfo writes the record of a tool in dir.
func writeInfo(dir string, info *InstallInfo) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(info, "", "  ")
	return os.WriteFile(filepath.Join(dir, metaFile), b, 0o644)
}

// ResolveExecutable returns the absolute path to a tool's executable within its
// install dir, resolving a simple "*" glob segment and otherwise searching by
// basename. Returns an error if not found.
func (m *Manager) ResolveExecutable(def *model.ToolDef) (string, error) {
	if def.Executable == "" {
		return "", nil // enabler-only tool
	}
	dir := m.installDir(def.ID)
	// Direct path first.
	direct := filepath.Join(dir, def.Executable)
	if fileExists(direct) {
		return direct, nil
	}
	// Glob (supports * in any segment).
	if strings.ContainsAny(def.Executable, "*?[") {
		matches, _ := filepath.Glob(filepath.Join(dir, def.Executable))
		for _, mt := range matches {
			if fileExists(mt) {
				return mt, nil
			}
		}
	}
	// Recursive search by basename (shallowest match).
	base := filepath.Base(def.Executable)
	var found string
	_ = filepath.Walk(dir, func(path string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return nil
		}
		if strings.EqualFold(fi.Name(), base) {
			if found == "" || len(path) < len(found) {
				found = path
			}
		}
		return nil
	})
	if found != "" {
		return found, nil
	}
	return "", fmt.Errorf("executable %q not found under %s", def.Executable, dir)
}

// LatestRelease resolves the release Install downloads: the pinned tag when the
// definition has one, the latest release only when it has none. The update check
// does not use it (see CheckUpdate). Returns an error in offline mode or for
// sources that cannot be resolved online.
func (m *Manager) LatestRelease(ctx context.Context, def *model.ToolDef) (*ReleaseInfo, error) {
	if m.Offline {
		return nil, fmt.Errorf("offline mode: cannot query latest release for %s", def.ID)
	}
	switch def.Source.Type {
	case model.SourceGitHubRelease:
		which := "latest"
		if def.Source.Tag != "" {
			// A pinned tool names its release: never "whatever is latest today".
			which = "tags/" + neturl.PathEscape(def.Source.Tag)
		}
		rel, err := m.githubRelease(ctx, def, which)
		if err != nil {
			return nil, err
		}
		return pickAsset(def, rel)
	case model.SourceURL:
		// Fixed URL: version is unknown unless templated; report as "url".
		name := filepath.Base(def.Source.URL)
		version := "fixed-url"
		if def.Source.Tag != "" {
			version = def.Source.Tag
		}
		return &ReleaseInfo{Version: version, AssetName: name, DownloadURL: def.Source.URL}, nil
	default:
		return nil, fmt.Errorf("tool %s has no online source (%s)", def.ID, def.Source.Type)
	}
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name   string `json:"name"`
		URL    string `json:"browser_download_url"`
		Digest string `json:"digest"`
	} `json:"assets"`
}

// githubRelease reads one release; which is "latest" or "tags/<tag>".
func (m *Manager) githubRelease(ctx context.Context, def *model.ToolDef, which string) (*githubRelease, error) {
	if def.Source.Repo == "" {
		return nil, fmt.Errorf("tool %s: missing github repo", def.ID)
	}
	url := "https://api.github.com/repos/" + def.Source.Repo + "/releases/" + which
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("github api %s: %s (%s)", def.Source.Repo, resp.Status, strings.TrimSpace(string(body)))
	}
	var rel githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// pickAsset returns the first asset of a release that matches the definition.
func pickAsset(def *model.ToolDef, rel *githubRelease) (*ReleaseInfo, error) {
	var re *regexp.Regexp
	if def.Source.AssetPattern != "" {
		var err error
		re, err = regexp.Compile(def.Source.AssetPattern)
		if err != nil {
			return nil, fmt.Errorf("tool %s: bad asset_pattern: %w", def.ID, err)
		}
	}
	for _, a := range rel.Assets {
		if re == nil || re.MatchString(a.Name) {
			// The name becomes part of a file path.
			if a.Name == "" || a.Name == "." || a.Name == ".." || strings.ContainsAny(a.Name, `/\:<>"|?*`) ||
				strings.IndexFunc(a.Name, unsafeOnConsole) >= 0 {
				return nil, fmt.Errorf("tool %s: unusable asset name %q", def.ID, a.Name)
			}
			return &ReleaseInfo{Version: rel.TagName, AssetName: a.Name, DownloadURL: a.URL, Digest: a.Digest}, nil
		}
	}
	return nil, fmt.Errorf("tool %s: no release asset matched %q in %s", def.ID, def.Source.AssetPattern, rel.TagName)
}

// Install downloads (or reuses cache), verifies, extracts and records a tool.
// Pinned installs are not modified unless force is set.
func (m *Manager) Install(ctx context.Context, def *model.ToolDef, force bool) (*InstallInfo, error) {
	if cur, ok := m.Installed(def.ID); ok && cur.Pinned && !force {
		return cur, fmt.Errorf("tool %s is pinned at %s; use force to override", def.ID, cur.Version)
	}
	if def.Source.Type == model.SourceManual {
		return nil, fmt.Errorf("tool %s is manual-source; import an approved portable copy instead", def.ID)
	}
	if def.Source.Type == model.SourceBuiltin {
		return m.installBuiltin(def)
	}
	if def.Source.Type == model.SourceEmbedded {
		return m.installEmbedded(def)
	}

	rel, err := m.LatestRelease(ctx, def)
	if err != nil {
		return nil, err
	}
	cached, sha, err := m.download(ctx, def.ID, rel.AssetName, rel.DownloadURL)
	if err != nil {
		return nil, err
	}

	// Integrity: verify against a pinned expected hash when the catalog provides
	// one; otherwise record the received hash (trust-on-first-use).
	integrity := "recorded-on-download"
	if def.Source.SHA256 != "" {
		if !strings.EqualFold(sha, def.Source.SHA256) {
			_ = os.Remove(cached)
			return nil, fmt.Errorf("tool %s: INTEGRITY CHECK FAILED (expected sha256 %s, got %s) — the file was REFUSED and removed; nothing was installed",
				def.ID, def.Source.SHA256, sha)
		}
		integrity = "pinned-sha256"
		if def.Source.ApprovedByOperator {
			integrity += " (operator-approved)"
		}
	}

	if err := m.materialize(def, cached, rel.AssetName); err != nil {
		return nil, err
	}
	rel.Version = strings.TrimSpace(rel.Version)
	info := &InstallInfo{
		ToolID:      def.ID,
		Version:     rel.Version,
		Source:      string(def.Source.Type),
		SHA256:      sha,
		AssetName:   rel.AssetName,
		InstalledAt: time.Now(),
		Integrity:   integrity,
	}
	if exe, err := m.ResolveExecutable(def); err == nil && exe != "" {
		info.ExeRelPath, _ = filepath.Rel(m.installDir(def.ID), exe)
		// Authenticity: check the Authenticode signature of the primary binary.
		if strings.EqualFold(filepath.Ext(exe), ".exe") {
			info.Signature, info.Signer, info.SignatureNote = CheckAuthenticode(exe)
			m.logSignatureNote(def.ID, info)
		}
	}
	if err := m.saveInfo(info); err != nil {
		return nil, err
	}
	m.logf("installed %s version %s (sha256 %s, integrity=%s, signature=%s)",
		def.ID, rel.Version, short(sha), integrity, orNA(info.Signature))
	return info, nil
}

// logSignatureNote writes the signature check's note in a line of its own;
// nothing when there is none (an unsigned file).
func (m *Manager) logSignatureNote(id string, info *InstallInfo) {
	if info.SignatureNote != "" {
		m.logf("signature check of %s (%s): %s", id, info.Signature, info.SignatureNote)
	}
}

func orNA(s string) string {
	if s == "" {
		return "n/a"
	}
	return s
}

// installBuiltin records a builtin tool (a script of the program) as present.
// The script itself is materialized by the catalog into the tool's install dir.
func (m *Manager) installBuiltin(def *model.ToolDef) (*InstallInfo, error) {
	info := &InstallInfo{
		ToolID:      def.ID,
		Version:     "builtin",
		Source:      string(model.SourceBuiltin),
		InstalledAt: time.Now(),
	}
	if exe, err := m.ResolveExecutable(def); err == nil && exe != "" {
		info.ExeRelPath, _ = filepath.Rel(m.installDir(def.ID), exe)
	}
	return info, m.saveInfo(info)
}

// licenceFiles are the licence texts a carried script can have. Those present in
// this build are written beside the script; the first one is required.
var licenceFiles = []string{"LICENSE", "LICENSE-MS-PL.txt", "LICENSE-THIRD-PARTY.txt"}

// installEmbedded writes out a script carried inside the program. Its SHA-256
// must equal the pin before anything is written, and again on the file in its
// final place; its licences go with it. No network is involved.
func (m *Manager) installEmbedded(def *model.ToolDef) (*InstallInfo, error) {
	read := m.Embedded
	if read == nil {
		read = catalog.EmbeddedToolFile
	}
	name := filepath.Base(def.Executable)
	script := read(def.ID, name)
	if script == nil {
		return nil, fmt.Errorf("tool %s: this build carries no copy of %s", def.ID, name)
	}
	if def.Source.SHA256 == "" {
		return nil, fmt.Errorf("tool %s: no SHA-256 is recorded for the embedded copy; nothing was written", def.ID)
	}
	sha := fmt.Sprintf("%x", sha256.Sum256(script))
	if !strings.EqualFold(sha, def.Source.SHA256) {
		return nil, fmt.Errorf("tool %s: INTEGRITY CHECK FAILED (expected sha256 %s, got %s) — the embedded file was REFUSED; nothing was installed",
			def.ID, def.Source.SHA256, sha)
	}
	if read(def.ID, licenceFiles[0]) == nil {
		return nil, fmt.Errorf("tool %s: the licence of %s is missing from this build; nothing was written", def.ID, name)
	}
	err := m.swapIn(def.ID, func(stage string) error {
		for _, l := range licenceFiles {
			if text := read(def.ID, l); text != nil {
				if err := os.WriteFile(filepath.Join(stage, l), text, 0o644); err != nil {
					return err
				}
			}
		}
		path := filepath.Join(stage, name)
		err := os.WriteFile(path, script, 0o644)
		if err == nil {
			var got string
			if got, err = sha256File(path); err == nil && got != sha {
				err = errors.New("the written file differs from the embedded one")
			}
		}
		return err
	}, func(dir string) error {
		// The antivirus can act while the file is written, while the folder is
		// moved into place, or just after: look at the file where it ended up.
		got, err := sha256File(filepath.Join(dir, name))
		if err == nil && got != sha {
			err = errors.New("the file changed after it was written")
		}
		return err
	})
	if err != nil {
		left := ""
		if stage := m.installDir(def.ID) + ".staging"; fileExists(filepath.Join(stage, name)) {
			left = "; a copy may remain in " + stage
		}
		return nil, fmt.Errorf("tool %s: %s was not unpacked: %w (an antivirus may have blocked it; this program does not change antivirus settings)%s",
			def.ID, name, err, left)
	}
	info := &InstallInfo{
		ToolID:      def.ID,
		Version:     def.Source.Tag,
		Source:      string(model.SourceEmbedded),
		SHA256:      sha,
		AssetName:   name,
		ExeRelPath:  name,
		InstalledAt: time.Now(),
		Integrity:   "pinned-sha256",
	}
	if err := m.saveInfo(info); err != nil {
		return nil, err
	}
	m.logf("unpacked embedded %s %s (sha256 %s)", def.ID, def.Source.Tag, short(sha))
	return info, nil
}

// ImportPortable copies an operator-provided approved file or archive into the
// tool's install dir (extracting if it is a zip), records its hash, and pins it.
func (m *Manager) ImportPortable(def *model.ToolDef, srcPath, version string) (*InstallInfo, error) {
	if !fileExists(srcPath) {
		return nil, fmt.Errorf("source not found: %s", srcPath)
	}
	sha, err := sha256File(srcPath)
	if err != nil {
		return nil, err
	}
	assetName := filepath.Base(srcPath)
	if err := m.materialize(def, srcPath, assetName); err != nil {
		return nil, err
	}
	if version == "" {
		version = "imported"
	}
	info := &InstallInfo{
		ToolID:      def.ID,
		Version:     version,
		Source:      "manual-import",
		SHA256:      sha,
		AssetName:   assetName,
		InstalledAt: time.Now(),
		Pinned:      true, // imported copies are approved+fixed by policy
		Integrity:   "imported",
	}
	if exe, err := m.ResolveExecutable(def); err == nil && exe != "" {
		info.ExeRelPath, _ = filepath.Rel(m.installDir(def.ID), exe)
		if strings.EqualFold(filepath.Ext(exe), ".exe") {
			info.Signature, info.Signer, info.SignatureNote = CheckAuthenticode(exe)
			m.logSignatureNote(def.ID, info)
		}
	}
	if err := m.saveInfo(info); err != nil {
		return nil, err
	}
	m.logf("imported portable %s version %s (sha256 %s)", def.ID, version, short(sha))
	return info, nil
}

// RecordDemo records clearly-simulated metadata for a demo tool: the real
// SHA-256 of the simulated script, a demo source, and a simulated verification
// status. It never represents a real authenticity check.
func (m *Manager) RecordDemo(def *model.ToolDef, exePath string) error {
	sha, err := sha256File(exePath)
	if err != nil {
		return err
	}
	info := &InstallInfo{
		ToolID:      def.ID,
		Version:     "demo-1.0 (simulated)",
		Source:      "demo (simulated)",
		SHA256:      sha,
		AssetName:   filepath.Base(exePath),
		InstalledAt: time.Now(),
		Integrity:   "simulated",
		Signature:   "N/A (simulated tool)",
	}
	info.ExeRelPath, _ = filepath.Rel(m.installDir(def.ID), exePath)
	return m.saveInfo(info)
}

// RecordBuiltin records provenance for a collector script bundled inside the
// orchestrator executable. Every field states only what was actually established:
//   - SHA256: hash of the script file on disk that will be executed;
//   - Integrity: "embedded-match" if that file is byte-identical to the copy
//     embedded in this orchestrator build, otherwise "MODIFIED (differs from
//     embedded copy)";
//   - Signature: whether the script carries an Authenticode signature block at
//     all. A present block is reported as present but NOT verified.
func (m *Manager) RecordBuiltin(def *model.ToolDef, exePath string, embedded []byte, orchVersion string) (*InstallInfo, error) {
	disk, err := os.ReadFile(exePath)
	if err != nil {
		return nil, err
	}
	sha, err := sha256File(exePath)
	if err != nil {
		return nil, err
	}
	integrity := "embedded-match"
	if embedded == nil {
		integrity = "unverified (no embedded reference)"
	} else if !bytesEqual(disk, embedded) {
		integrity = "MODIFIED (differs from embedded copy)"
	}
	signature := "NotSigned (no Authenticode signature block)"
	if strings.Contains(string(disk), "# SIG # Begin signature block") {
		signature = "signature block present (not verified)"
	}
	info := &InstallInfo{
		ToolID:      def.ID,
		Version:     "bundled with orchestrator v" + orchVersion,
		Source:      "builtin (embedded in orchestrator executable)",
		SHA256:      sha,
		AssetName:   filepath.Base(exePath),
		InstalledAt: time.Now(),
		Integrity:   integrity,
		Signature:   signature,
	}
	info.ExeRelPath, _ = filepath.Rel(m.installDir(def.ID), exePath)
	return info, m.saveInfo(info)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Pin sets or clears the pinned flag, preventing/allowing updates.
func (m *Manager) Pin(id string, pinned bool) error {
	info, ok := m.Installed(id)
	if !ok {
		return fmt.Errorf("tool %s is not installed", id)
	}
	info.Pinned = pinned
	return m.saveInfo(info)
}

// materialize places a cached asset into the tool install dir. If the tool is
// an archive, the zip is extracted; otherwise the file is copied in place.
//
// The new version is built in a staging folder and then swapped in, so files of
// a previous version never stay next to the new ones (they could be the ones
// that run) and a failed install leaves the old version in place.
func (m *Manager) materialize(def *model.ToolDef, cachedPath, assetName string) error {
	return m.swapIn(def.ID, func(stage string) error {
		if def.Archive || strings.EqualFold(filepath.Ext(assetName), ".zip") {
			return unzip(cachedPath, stage)
		}
		return copyFile(cachedPath, filepath.Join(stage, assetName))
	}, nil)
}

// swapIn builds a tool's folder aside with fill and puts it in place only when
// that succeeded, so a failure keeps the previous version. check, when given,
// looks at the folder in its final place; if it refuses, the previous version
// comes back. The previous version is deleted only after that.
func (m *Manager) swapIn(id string, fill, check func(dir string) error) error {
	// The folder is renamed and removed below: the id must name a folder directly
	// inside the tools folder.
	if id == "" || id == "." || id == ".." || filepath.Base(id) != id {
		return fmt.Errorf("tool id %q is not a plain folder name; nothing was installed", id)
	}
	dir := m.installDir(id)
	stage, old := dir+".staging", dir+".old"
	// A recorded copy set aside next to a folder without a record is the only good
	// one: an earlier swap was refused or cut short. It goes back before anything.
	if fileExists(filepath.Join(old, metaFile)) && !fileExists(filepath.Join(dir, metaFile)) {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("%s holds a copy refused earlier and cannot be removed (%w): delete that folder, do not use it; the copy that was there before is in %s", dir, err, old)
		}
		if err := os.Rename(old, dir); err != nil {
			return fmt.Errorf("the copy that was there before could not be put back (%w): it is in %s", err, old)
		}
	}
	for _, p := range []string{stage, old} {
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("clearing %s: %w", p, err)
		}
	}
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return err
	}
	if err := fill(stage); err != nil {
		_ = os.RemoveAll(stage)
		return err
	}
	hadOld := false
	if _, statErr := os.Stat(dir); statErr == nil {
		hadOld = true
		if err := os.Rename(dir, old); err != nil {
			_ = os.RemoveAll(stage)
			return fmt.Errorf("replacing the installed version (is the tool running?): %w", err)
		}
	}
	if err := os.Rename(stage, dir); err != nil {
		_ = os.Rename(old, dir) // put the previous version back
		_ = os.RemoveAll(stage)
		return err
	}
	if m.placed != nil {
		m.placed(dir)
	}
	if check != nil {
		if err := check(dir); err != nil {
			return takeBack(dir, old, hadOld, err)
		}
	}
	_ = os.RemoveAll(old)
	return nil
}

// takeBack removes a folder refused in its final place and puts the previous
// version back. The error says what is on disk afterwards.
func takeBack(dir, old string, hadOld bool, cause error) error {
	if err := os.RemoveAll(dir); err != nil {
		if hadOld {
			return fmt.Errorf("%w; the refused copy could not be removed from %s: delete that folder, do not use it; the copy that was there before is in %s", cause, dir, old)
		}
		return fmt.Errorf("%w; the refused copy could not be removed from %s: delete that folder, do not use it", cause, dir)
	}
	if !hadOld {
		return fmt.Errorf("%w; nothing of it was left in %s", cause, dir)
	}
	if err := os.Rename(old, dir); err != nil {
		return fmt.Errorf("%w; the copy that was there before could not be put back (%v): it is in %s", cause, err, old)
	}
	return fmt.Errorf("%w; the copy that was there before is back in place", cause)
}

// download fetches url into the cache (reusing an existing file), returning the
// cached path and its sha256. Verifies size > 0.
func (m *Manager) download(ctx context.Context, id, assetName, url string) (string, string, error) {
	if m.Offline {
		return "", "", fmt.Errorf("offline mode: cannot download %s", assetName)
	}
	if err := os.MkdirAll(m.CacheDir, 0o755); err != nil {
		return "", "", err
	}
	dst := filepath.Join(m.CacheDir, id+"__"+assetName)
	if fi, err := os.Stat(dst); err == nil && fi.Size() > 0 {
		sha, _ := sha256File(dst)
		m.logf("cache hit for %s (%s)", assetName, short(sha))
		return dst, sha, nil
	}
	m.logf("downloading %s ...", assetName)
	tmp := dst + ".part"
	sha, n, err := m.fetchInto(ctx, m.HTTP, assetName, url, tmp, 0)
	if err != nil {
		return "", "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", "", err
	}
	m.logf("downloaded %s (%d bytes, sha256 %s)", assetName, n, short(sha))
	return dst, sha, nil
}

// fetchInto downloads url into the file at path and returns its sha256 and size.
// maxBytes > 0 refuses an answer larger than that. On any failure, including an
// empty answer, no file is left at path.
func (m *Manager) fetchInto(ctx context.Context, client *http.Client, assetName, url, path string, maxBytes int64) (string, int64, error) {
	fail := func(err error) (string, int64, error) {
		_ = os.Remove(path)
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("download %s: %s", assetName, resp.Status))
	}
	f, err := os.Create(path)
	if err != nil {
		return fail(err)
	}
	h := sha256.New()
	var body io.Reader = resp.Body
	if maxBytes > 0 {
		body = io.LimitReader(resp.Body, maxBytes+1)
	}
	n, err := io.Copy(io.MultiWriter(f, h), body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fail(err)
	}
	if n == 0 {
		return fail(fmt.Errorf("download %s: empty response", assetName))
	}
	if maxBytes > 0 && n > maxBytes {
		return fail(fmt.Errorf("download %s: larger than %d bytes; refused", assetName, maxBytes))
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// FileSHA256 computes the hex SHA-256 of a file (exported helper).
func FileSHA256(path string) (string, error) {
	return sha256File(path)
}

// VerifyHash checks a file against an expected hex sha256.
func VerifyHash(path, expected string) (bool, string, error) {
	got, err := sha256File(path)
	if err != nil {
		return false, "", err
	}
	return strings.EqualFold(got, expected), got, nil
}

func (m *Manager) logf(format string, args ...any) {
	if m.Log != nil {
		m.Log.Info(fmt.Sprintf(format, args...))
	}
}

// --- file helpers ---

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

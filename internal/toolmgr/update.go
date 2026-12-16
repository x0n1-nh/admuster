package toolmgr

// Guided updates. Pinned versions stay the default and nothing moves on its own:
// CheckUpdate only reports, FetchCandidate downloads a newer release aside and
// hashes it, and only Approve, called after the operator has confirmed, moves
// the pin. Install is not involved and keeps resolving the pinned tag.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/x0n1-nh/admuster/internal/model"
)

// UpdateState is the outcome of an update check for one tool.
type UpdateState string

const (
	UpdateUpToDate      UpdateState = "up to date"
	UpdateAvailable     UpdateState = "newer version available"
	UpdateOlder         UpdateState = "latest upstream is older than the pin"
	UpdateManualCheck   UpdateState = "manual check required"
	UpdateNotApplicable UpdateState = "N/A"
	UpdateElsewhere     UpdateState = "managed by its own import/build flow"
	UpdateFailed        UpdateState = "check failed"
	UpdateFrozen        UpdateState = "embedded, frozen at pinned commit"
	// UpdateReimport: the upstream file of a tool carried inside the program
	// differs from the carried copy. There is no review here: the operator imports
	// a newer copy or waits for a program release that carries it.
	UpdateReimport UpdateState = "upstream file differs: re-import"
)

// UpdateReport is what an update check found. Latest is empty when it was not,
// or could not be, determined.
type UpdateReport struct {
	ToolID, Name, Pinned, Installed, Latest, Detail, ApprovedAt string
	State                                                       UpdateState
	// InstalledIsNotPin: a copy is installed and it is not the pinned one, so it
	// is what a campaign would run until the tool is installed again.
	InstalledIsNotPin bool
}

// Reviewable reports whether the newer version can be reviewed and approved in
// the Tool Manager. Only a release download can (see FetchCandidate).
func (r UpdateReport) Reviewable() bool { return r.State == UpdateAvailable }

// Candidate is a newer release downloaded aside, waiting for the operator's
// decision. PublishedSHA256 is the digest GitHub states for the file, empty
// when it states none.
type Candidate struct {
	ToolID, Version, AssetName, SHA256, PublishedSHA256 string
	file                                                string
}

// Discard removes the downloaded file of a candidate that was not approved.
func (c *Candidate) Discard() {
	if c != nil && c.file != "" {
		_ = os.Remove(c.file)
		c.file = ""
	}
}

// checkTimeout bounds one version lookup.
const checkTimeout = 30 * time.Second

// checkMaxBytes bounds the file an embedded tool's update check downloads to
// hash (they are scripts of a few KB).
const checkMaxBytes = 4 << 20

// CheckUpdate compares a tool's pin with the latest upstream release. It changes
// no pin, no definition and no installed file. For an embedded tool with a
// check_url it downloads the upstream file into a temporary file in the cache
// folder, hashes it and removes it.
func (m *Manager) CheckUpdate(ctx context.Context, def *model.ToolDef) UpdateReport {
	r := UpdateReport{ToolID: def.ID, Name: def.Name, Pinned: def.Source.Tag}
	if def.Source.ApprovedByOperator {
		r.ApprovedAt = def.Source.ApprovedAt
	}
	if info, ok := m.Installed(def.ID); ok {
		r.Installed = info.Version
		r.InstalledIsNotPin = notThePin(def.Source, info)
	}
	say := func(s UpdateState, detail string) UpdateReport {
		r.State, r.Detail = s, detail
		return r
	}
	switch def.Source.Type {
	case model.SourceBuiltin:
		return say(UpdateNotApplicable, "comes with the program")
	case model.SourceManual:
		if def.Source.Homepage != "" {
			return say(UpdateElsewhere, "nothing is fetched automatically — check for a newer version at "+def.Source.Homepage)
		}
		return say(UpdateElsewhere, "nothing is fetched")
	case model.SourceEmbedded:
		if def.Source.CheckURL == "" {
			return say(UpdateFrozen, "carried inside the program; there is no update path")
		}
		if m.Offline {
			return say(UpdateFailed, "offline mode: the update check is disabled")
		}
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		upstream, err := m.hashURL(cctx, def.Source.CheckURL)
		if err != nil {
			return say(UpdateFailed, printable(err.Error()))
		}
		r.Latest = short(upstream)
		switch {
		case def.Source.SHA256 == "":
			return say(UpdateManualCheck, "no pinned hash to compare; see "+def.Source.Homepage)
		case strings.EqualFold(upstream, def.Source.SHA256):
			return say(UpdateUpToDate, "the embedded copy matches the current upstream file")
		default:
			from := def.Source.Homepage
			if from == "" {
				from = "its upstream project"
			}
			return say(UpdateReimport, "the upstream file differs from the copy carried inside the program. To use it: download it from "+
				from+", check it, and use Tool Manager > Import a portable copy (it replaces the carried copy); or wait for a program release that carries it")
		}
	case model.SourceURL:
		return say(UpdateManualCheck, "downloaded from a fixed address, so no latest version can be determined; see "+def.Source.Homepage)
	case model.SourceGitHubRelease:
	default:
		return say(UpdateManualCheck, "unknown source type "+string(def.Source.Type))
	}
	if m.Offline {
		return say(UpdateFailed, "offline mode: the update check is disabled")
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	rel, err := m.githubRelease(ctx, def, "latest")
	if err != nil {
		return say(UpdateFailed, printable(err.Error()))
	}
	r.Latest = printable(rel.TagName)
	switch {
	case def.Source.Tag == "":
		return say(UpdateManualCheck, "not pinned: Install takes whatever release is latest")
	case rel.TagName == def.Source.Tag:
		return say(UpdateUpToDate, "")
	}
	cmp, ok := compareVersions(rel.TagName, def.Source.Tag)
	switch {
	case !ok:
		return say(UpdateManualCheck, "the two tags cannot be compared as version numbers; see "+def.Source.Homepage)
	case cmp < 0:
		return say(UpdateOlder, "GitHub marks as latest a release numbered lower than the pin")
	case cmp == 0:
		return say(UpdateManualCheck, "the same version number written differently; see "+def.Source.Homepage)
	}
	if _, err := pickAsset(def, rel); err != nil {
		return say(UpdateManualCheck, printable(err.Error()))
	}
	return say(UpdateAvailable, "")
}

// notThePin compares an installed copy with the pin: by SHA-256 when both are
// known, by version label otherwise.
func notThePin(pin model.Source, info *InstallInfo) bool {
	switch {
	case pin.Type != model.SourceGitHubRelease && pin.Type != model.SourceURL && pin.Type != model.SourceEmbedded:
		return false
	case pin.SHA256 != "" && info.SHA256 != "":
		return !strings.EqualFold(pin.SHA256, info.SHA256)
	default:
		return pin.Tag != "" && info.Version != strings.TrimSpace(pin.Tag)
	}
}

// FetchCandidate downloads the release `version` of a tool aside and hashes it.
// The release is resolved exactly as Install will resolve it once pinned. The
// download cache is not read: an asset whose name carries no version would be
// answered with the old file.
func (m *Manager) FetchCandidate(ctx context.Context, def *model.ToolDef, version string) (_ *Candidate, err error) {
	// The messages quote what the server said and are shown to the operator.
	defer func() {
		if err != nil {
			err = consoleError{err}
		}
	}()
	if def.Source.Type != model.SourceGitHubRelease {
		return nil, fmt.Errorf("tool %s: only release downloads can be updated here", def.ID)
	}
	if m.Offline {
		return nil, fmt.Errorf("offline mode: cannot fetch %s", def.ID)
	}
	if cmp, ok := compareVersions(version, def.Source.Tag); !ok || cmp <= 0 {
		return nil, fmt.Errorf("tool %s: %q is not newer than the pin %q", def.ID, version, def.Source.Tag)
	}
	target := *def
	target.Source.Tag = version
	rel, err := m.LatestRelease(ctx, &target)
	if err != nil {
		return nil, err
	}
	if rel.Version != version {
		return nil, fmt.Errorf("tool %s: asked for release %q, GitHub answered %q", def.ID, version, rel.Version)
	}
	if !strings.HasPrefix(rel.DownloadURL, "https://") {
		return nil, fmt.Errorf("tool %s: the download address is not https", def.ID)
	}
	if err := os.MkdirAll(m.CacheDir, 0o755); err != nil {
		return nil, err
	}
	m.removeAbandoned(def.ID)
	tmp, err := os.CreateTemp(m.CacheDir, def.ID+candidateMark+"*.part")
	if err != nil {
		return nil, err
	}
	c := &Candidate{ToolID: def.ID, Version: version, AssetName: rel.AssetName, file: tmp.Name()}
	if err := tmp.Close(); err != nil {
		c.Discard()
		return nil, err
	}
	if c.SHA256, _, err = m.fetchInto(ctx, m.httpsOnly(), rel.AssetName, rel.DownloadURL, c.file, 0); err != nil {
		c.Discard()
		return nil, err
	}
	if published, ok := strings.CutPrefix(rel.Digest, "sha256:"); ok {
		c.PublishedSHA256 = strings.ToLower(published)
		if c.PublishedSHA256 != c.SHA256 {
			c.Discard()
			return nil, fmt.Errorf("tool %s: the downloaded file (sha256 %s) does not match the digest GitHub publishes for it (%s); it was removed",
				def.ID, c.SHA256, printable(c.PublishedSHA256))
		}
	}
	m.logf("fetched %s %s for approval (sha256 %s)", def.ID, version, short(c.SHA256))
	return c, nil
}

const candidateMark = "__candidate-"

// removeAbandoned deletes the downloads left by reviews of this tool that never
// finished (a window closed in the middle).
func (m *Manager) removeAbandoned(id string) {
	entries, err := os.ReadDir(m.CacheDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if n := e.Name(); strings.HasPrefix(n, id+candidateMark) && strings.HasSuffix(n, ".part") {
			_ = os.Remove(filepath.Join(m.CacheDir, n))
		}
	}
}

// httpsOnly is the manager's HTTP client, refusing a redirect to anything that
// is not https: the hash about to be shown is of whatever arrives.
func (m *Manager) httpsOnly() *http.Client {
	client := *m.HTTP
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("redirected to an address that is not https")
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &client
}

// hashURL fetches rawURL over https (refusing any non-https redirect), at most
// checkMaxBytes, into a throwaway file and returns its SHA-256. Nothing is kept. Used by the embedded
// update check to compare the carried copy with the current upstream file.
func (m *Manager) hashURL(ctx context.Context, rawURL string) (string, error) {
	if !strings.HasPrefix(rawURL, "https://") {
		return "", fmt.Errorf("the check address is not https")
	}
	if err := os.MkdirAll(m.CacheDir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(m.CacheDir, "update-check-*.part")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(path)
	sum, _, err := m.fetchInto(ctx, m.httpsOnly(), filepath.Base(rawURL), rawURL, path, checkMaxBytes)
	if err != nil {
		return "", err
	}
	return sum, nil
}

// Approve moves the pin to the candidate and keeps its file as the cached
// download, so the next Install uses the very bytes that were shown. Call it
// only after the operator has confirmed. It installs nothing.
func (m *Manager) Approve(dataDir string, def *model.ToolDef, c *Candidate, at time.Time) (*model.ToolDef, error) {
	if c.ToolID != def.ID {
		return nil, fmt.Errorf("approve: the download is for %s, not %s", c.ToolID, def.ID)
	}
	if got, err := sha256File(c.file); err != nil || got != c.SHA256 {
		return nil, fmt.Errorf("tool %s: the downloaded file is gone or has changed since its SHA-256 was shown (an antivirus?); nothing was approved", def.ID)
	}
	updated, err := m.approvePin(dataDir, def.ID, def.Source, c.Version, c.SHA256, at)
	if err != nil {
		return nil, err
	}
	cached := filepath.Join(m.CacheDir, def.ID+"__"+c.AssetName)
	if err := os.Rename(c.file, cached); err != nil {
		// Without it, Install downloads again and checks against the new pin; an
		// old file under the same name must not be left to fail that check.
		_ = os.Remove(cached)
		m.logf("could not cache the approved %s: %v", def.ID, err)
		c.Discard()
	}
	c.file = ""
	m.logf("operator approved %s %s (sha256 %s)", def.ID, c.Version, short(c.SHA256))
	return updated, nil
}

var versionRe = regexp.MustCompile(`^[vV]?([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})$`)

// compareVersions compares two dotted version tags ("v1.2.0", "4.5.6.7").
// ok is false when either is not such a tag; no order is guessed.
func compareVersions(a, b string) (cmp int, ok bool) {
	ma, mb := versionRe.FindStringSubmatch(a), versionRe.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return 0, false
	}
	pa, pb := strings.Split(ma[1], "."), strings.Split(mb[1], ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x > y {
				return 1, true
			}
			return -1, true
		}
	}
	return 0, true
}

// unsafeOnConsole: characters that move the cursor, repaint or reorder text.
func unsafeOnConsole(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }

func blankUnsafe(s string) string {
	return strings.Map(func(r rune) rune {
		if unsafeOnConsole(r) {
			return ' '
		}
		return r
	}, s)
}

// consoleError is an error whose message is safe to print.
type consoleError struct{ err error }

func (e consoleError) Error() string { return blankUnsafe(e.err.Error()) }
func (e consoleError) Unwrap() error { return e.err }

// printable makes text that came from the network safe, and short enough, to
// show on a console.
func printable(s string) string {
	s = blankUnsafe(s)
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "..."
	}
	return s
}

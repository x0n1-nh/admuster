package toolmgr

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/model"
)

// The asset name carries no version, like CharlieScan': a cache keyed by
// name would hand back the old file for the new release.
const assetName = "tool-windows-amd64.exe"

func sum(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

// fakeGitHub serves the two release endpoints and the asset downloads.
type fakeGitHub struct {
	latest   string            // tag returned by releases/latest
	files    map[string]string // tag -> asset content
	digest   map[string]string // tag -> "digest" field, when not the true one
	assetURL string            // override of browser_download_url
	asset    string            // override of the asset name
	truncate bool
	answer   string // tag_name answered to a request for a given tag
	redirect string // where a download is redirected to, once
	paths    []string
}

func (f *fakeGitHub) release(tag string) map[string]any {
	name := assetName
	if f.asset != "" {
		name = f.asset
	}
	url := "https://github.example/dl/" + tag
	if f.assetURL != "" {
		url = f.assetURL
	}
	var digest any = "sha256:" + sum(f.files[tag])
	if d, ok := f.digest[tag]; ok {
		digest = nil
		if d != "" {
			digest = d
		}
	}
	return map[string]any{"tag_name": tag, "assets": []any{
		map[string]any{"name": name, "browser_download_url": url, "digest": digest}}}
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.paths = append(f.paths, r.URL.Path)
	const repo = "/repos/owner/tool/releases/"
	tag := ""
	switch {
	case r.URL.Path == repo+"latest":
		tag = f.latest
	case strings.HasPrefix(r.URL.Path, repo+"tags/"):
		tag = strings.TrimPrefix(r.URL.Path, repo+"tags/")
	case strings.HasPrefix(r.URL.Path, "/dl/"):
		if f.redirect != "" && r.URL.RawQuery == "" {
			http.Redirect(w, r, f.redirect, http.StatusFound)
			return
		}
		body, ok := f.files[strings.TrimPrefix(r.URL.Path, "/dl/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if f.truncate {
			w.Header().Set("Content-Length", "100000")
		}
		_, _ = w.Write([]byte(body))
		return
	}
	if _, ok := f.files[tag]; !ok && tag != "nightly" && tag != "v1.3" && tag != "v1.2.0" {
		http.NotFound(w, r)
		return
	}
	rel := f.release(tag)
	if f.answer != "" && r.URL.Path != repo+"latest" {
		rel["tag_name"] = f.answer
	}
	_ = json.NewEncoder(w).Encode(rel)
}

type updateFixture struct {
	hub     *fakeGitHub
	m       *Manager
	def     *model.ToolDef
	data    string
	root    string
	shipped fs.FS // the files of the made-up program
}

// newUpdateFixture: a tool pinned at v1.3.0 while v1.4.0 is the latest, with its
// definition present in an on-disk data folder.
func newUpdateFixture(t *testing.T) *updateFixture {
	t.Helper()
	root := t.TempDir()
	hub := &fakeGitHub{latest: "v1.4.0", files: map[string]string{"v1.3.0": "MZ-old", "v1.4.0": "MZ-new"}}
	srv := httptest.NewServer(hub)
	t.Cleanup(srv.Close)
	m := New(filepath.Join(root, "tools"), filepath.Join(root, "cache"), false, nil)
	m.HTTP = &http.Client{Transport: hostRewrite{srv.URL}}
	data := filepath.Join(root, "data")
	def := &model.ToolDef{ID: "tool", Name: "Tool", Executable: assetName, DefaultContext: model.CtxStandardUser,
		Source: model.Source{Type: model.SourceGitHubRelease, Repo: "owner/tool", AssetPattern: `tool-.*\.exe$`,
			Tag: "v1.3.0", SHA256: sum("MZ-old")}}
	b, err := json.Marshal(def)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(data, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "tools", "tool.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	program := t.TempDir()
	if err := os.CopyFS(filepath.Join(program, "data"), os.DirFS(data)); err != nil {
		t.Fatal(err)
	}
	f := &updateFixture{hub: hub, m: m, def: def, data: data, root: root, shipped: os.DirFS(program)}
	m.approvePin = func(dir, id string, shown model.Source, tag, sha string, at time.Time) (*model.ToolDef, error) {
		return catalog.ApprovePinFrom(f.shipped, dir, id, shown, tag, sha, at)
	}
	return f
}

// snapshot is every file under the fixture with its content.
func (f *updateFixture) snapshot(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(f.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(f.root, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *updateFixture) unchanged(t *testing.T, before map[string]string) {
	t.Helper()
	if after := f.snapshot(t); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("files changed:\n before %v\n after  %v", before, after)
	}
}

func (f *updateFixture) installedBytes(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.m.ToolsDir, "tool", assetName))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCheckUpdateStates(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*updateFixture)
		want   UpdateState
		latest string
	}{
		{"newer", func(*updateFixture) {}, UpdateAvailable, "v1.4.0"},
		{"same", func(f *updateFixture) { f.hub.latest = "v1.3.0" }, UpdateUpToDate, "v1.3.0"},
		{"upstream latest is lower", func(f *updateFixture) { f.hub.latest = "v1.2.0" }, UpdateOlder, "v1.2.0"},
		{"tag is not a version", func(f *updateFixture) { f.hub.latest = "nightly" }, UpdateManualCheck, "nightly"},
		{"same number, other tag", func(f *updateFixture) { f.hub.latest = "v1.3" }, UpdateManualCheck, "v1.3"},
		{"pin is not a version", func(f *updateFixture) { f.def.Source.Tag = "stable" }, UpdateManualCheck, "v1.4.0"},
		{"not pinned", func(f *updateFixture) { f.def.Source.Tag = "" }, UpdateManualCheck, "v1.4.0"},
		{"no asset matches", func(f *updateFixture) { f.def.Source.AssetPattern = `\.msi$` }, UpdateManualCheck, "v1.4.0"},
		{"api error", func(f *updateFixture) { f.def.Source.Repo = "owner/gone" }, UpdateFailed, ""},
		{"offline", func(f *updateFixture) { f.m.Offline = true }, UpdateFailed, ""},
	}
	for _, c := range cases {
		f := newUpdateFixture(t)
		c.setup(f)
		before := f.snapshot(t)
		r := f.m.CheckUpdate(context.Background(), f.def)
		if r.State != c.want || r.Latest != c.latest {
			t.Errorf("%s: state=%q latest=%q (%s), want %q %q", c.name, r.State, r.Latest, r.Detail, c.want, c.latest)
		}
		if c.want != UpdateAvailable && c.want != UpdateUpToDate && r.Detail == "" {
			t.Errorf("%s: no explanation", c.name)
		}
		if c.name == "offline" && (len(f.hub.paths) != 0 || !strings.Contains(r.Detail, "offline")) {
			t.Errorf("offline: requests=%v detail=%q", f.hub.paths, r.Detail)
		}
		f.unchanged(t, before)
	}
}

// Sources that are not release downloads are described, and nothing is fetched.
func TestCheckUpdateOtherSources(t *testing.T) {
	f := newUpdateFixture(t)
	for typ, want := range map[model.SourceType]UpdateState{
		model.SourceURL:     UpdateManualCheck,
		model.SourceBuiltin: UpdateNotApplicable,
		model.SourceManual:  UpdateElsewhere,
	} {
		def := &model.ToolDef{ID: "x", Source: model.Source{Type: typ, URL: "https://github.example/x.ps1", Tag: "commit abc"}}
		r := f.m.CheckUpdate(context.Background(), def)
		if r.State != want || r.Latest != "" {
			t.Errorf("%s: state=%q latest=%q", typ, r.State, r.Latest)
		}
	}
	if len(f.hub.paths) != 0 {
		t.Fatalf("requests: %v", f.hub.paths)
	}
}

func TestCheckUpdateReportsPinAndInstalled(t *testing.T) {
	f := newUpdateFixture(t)
	if _, err := f.m.Install(context.Background(), f.def, false); err != nil {
		t.Fatal(err)
	}
	r := f.m.CheckUpdate(context.Background(), f.def)
	if r.Pinned != "v1.3.0" || r.Installed != "v1.3.0" || r.Latest != "v1.4.0" || r.State != UpdateAvailable || r.ToolID != "tool" {
		t.Fatalf("report = %+v", r)
	}
}

// Checking never changes what Install uses.
func TestInstallStaysOnThePinAfterACheck(t *testing.T) {
	f := newUpdateFixture(t)
	source := f.def.Source
	f.m.CheckUpdate(context.Background(), f.def)
	if f.def.Source != source {
		t.Fatalf("the check changed the definition: %+v", f.def.Source)
	}
	f.hub.paths = nil
	info, err := f.m.Install(context.Background(), f.def, false)
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "v1.3.0" || f.installedBytes(t) != "MZ-old" || info.Integrity != "pinned-sha256" {
		t.Fatalf("info = %+v", info)
	}
	for _, p := range f.hub.paths {
		if strings.HasSuffix(p, "/latest") {
			t.Fatalf("Install asked for the latest release: %v", f.hub.paths)
		}
	}
}

func TestFetchCandidateHashesTheNewFileNotTheCachedOne(t *testing.T) {
	f := newUpdateFixture(t)
	if _, err := f.m.Install(context.Background(), f.def, false); err != nil { // fills the cache
		t.Fatal(err)
	}
	before := f.snapshot(t)
	c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	if c.SHA256 != sum("MZ-new") || c.PublishedSHA256 != sum("MZ-new") || c.Version != "v1.4.0" || c.AssetName != assetName {
		t.Fatalf("candidate = %+v", c)
	}
	// Declining leaves everything as it was.
	c.Discard()
	f.unchanged(t, before)
}

func TestFetchCandidateWithoutPublishedDigest(t *testing.T) {
	f := newUpdateFixture(t)
	f.hub.digest = map[string]string{"v1.4.0": ""}
	c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Discard()
	if c.PublishedSHA256 != "" || c.SHA256 != sum("MZ-new") {
		t.Fatalf("candidate = %+v", c)
	}
}

func TestFetchCandidateRefusals(t *testing.T) {
	cases := []struct {
		name, version, want string
		setup               func(*updateFixture)
	}{
		{"differs from the published digest", "v1.4.0", "does not match", func(f *updateFixture) {
			f.hub.digest = map[string]string{"v1.4.0": "sha256:" + sum("something else")}
		}},
		{"not newer than the pin", "v1.3.0", "not newer", func(*updateFixture) {}},
		{"not a version", "nightly", "not newer", func(*updateFixture) {}},
		{"offline", "v1.4.0", "offline", func(f *updateFixture) { f.m.Offline = true }},
		{"unknown release", "v9.0.0", "404", func(*updateFixture) {}},
		{"download over plain http", "v1.4.0", "https", func(f *updateFixture) { f.hub.assetURL = "http://github.example/dl/v1.4.0" }},
		{"asset name with a path", "v1.4.0", "name", func(f *updateFixture) { f.hub.asset = `..\..\tool-x.exe` }},
		{"download not found", "v1.4.0", "404", func(f *updateFixture) { f.hub.assetURL = "https://github.example/dl/missing" }},
		{"cut-off download", "v1.4.0", "EOF", func(f *updateFixture) { f.hub.truncate = true }},
		{"empty file", "v1.4.0", "empty", func(f *updateFixture) {
			f.hub.files["v1.4.0"] = ""
		}},
		{"manual tool", "v1.4.0", "release", func(f *updateFixture) { f.def.Source.Type = model.SourceManual }},
	}
	for _, c := range cases {
		f := newUpdateFixture(t)
		c.setup(f)
		before := f.snapshot(t)
		got, err := f.m.FetchCandidate(context.Background(), f.def, c.version)
		if err == nil || got != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: candidate=%+v err=%v", c.name, got, err)
			continue
		}
		f.unchanged(t, before)
	}
}

func TestApproveMovesThePinAndInstallUsesIt(t *testing.T) {
	f := newUpdateFixture(t)
	ctx := context.Background()
	if _, err := f.m.Install(ctx, f.def, false); err != nil { // old version installed and cached
		t.Fatal(err)
	}
	c, err := f.m.FetchCandidate(ctx, f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Discard()
	def, err := f.m.Approve(f.data, f.def, c, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if f.installedBytes(t) != "MZ-old" {
		t.Fatal("approving must not install")
	}
	cat, err := catalog.LoadFrom(f.shipped, f.data, false)
	if err != nil {
		t.Fatal(err)
	}
	s := cat.Tool("tool").Source
	if s != def.Source || s.Tag != "v1.4.0" || s.SHA256 != sum("MZ-new") || !s.ApprovedByOperator || s.ApprovedAt == "" {
		t.Fatalf("source = %+v", s)
	}
	cached, err := os.ReadFile(filepath.Join(f.m.CacheDir, "tool__"+assetName))
	if err != nil || string(cached) != "MZ-new" {
		t.Fatalf("the cache must hold the approved file: %q %v", cached, err)
	}
	left, _ := filepath.Glob(filepath.Join(f.m.CacheDir, "*.part"))
	if len(left) != 0 {
		t.Fatalf("left over: %v", left)
	}
	info, err := f.m.Install(ctx, def, false)
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "v1.4.0" || info.SHA256 != sum("MZ-new") || f.installedBytes(t) != "MZ-new" ||
		info.Integrity != "pinned-sha256 (operator-approved)" {
		t.Fatalf("info = %+v", info)
	}
}

// The install-time check still applies to an approved pin.
func TestApprovedPinStillRefusesOtherBytes(t *testing.T) {
	f := newUpdateFixture(t)
	ctx := context.Background()
	c, err := f.m.FetchCandidate(ctx, f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	def, err := f.m.Approve(f.data, f.def, c, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The release is replaced upstream and the cache is gone.
	f.hub.files["v1.4.0"] = "MZ-swapped"
	if err := os.RemoveAll(f.m.CacheDir); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Install(ctx, def, false); err == nil || !strings.Contains(err.Error(), "INTEGRITY CHECK FAILED") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.m.CacheDir, "tool__"+assetName)); err == nil {
		t.Fatal("the refused file is still cached")
	}
}

// What is approved must be what was hashed and shown.
func TestApproveRefusesIfTheFetchedFileChanged(t *testing.T) {
	for _, change := range []func(string) error{
		func(p string) error { return os.WriteFile(p, []byte("MZ-tampered"), 0o644) },
		os.Remove, // for example taken away by an antivirus
	} {
		f := newUpdateFixture(t)
		c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0")
		if err != nil {
			t.Fatal(err)
		}
		if err := change(c.file); err != nil {
			t.Fatal(err)
		}
		def, err := f.m.Approve(f.data, f.def, c, time.Now())
		if err == nil || def != nil {
			t.Fatal("approved a file that is not the one shown")
		}
		cat, err := catalog.LoadFrom(f.shipped, f.data, false)
		if err != nil {
			t.Fatal(err)
		}
		if cat.Tool("tool").Source.Tag != "v1.3.0" {
			t.Fatal("the pin moved")
		}
		c.Discard()
	}
}

// A pin that moved ahead of what is installed must not read as "all good": the
// installed copy is the one a campaign would run.
func TestCheckUpdateFlagsAnInstalledCopyThatIsNotThePin(t *testing.T) {
	f := newUpdateFixture(t)
	ctx := context.Background()
	if r := f.m.CheckUpdate(ctx, f.def); r.InstalledIsNotPin {
		t.Fatal("nothing is installed")
	}
	if _, err := f.m.Install(ctx, f.def, false); err != nil {
		t.Fatal(err)
	}
	if r := f.m.CheckUpdate(ctx, f.def); r.InstalledIsNotPin {
		t.Fatal("the installed copy is the pinned one")
	}
	c, err := f.m.FetchCandidate(ctx, f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	def, err := f.m.Approve(f.data, f.def, c, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.m.CheckUpdate(ctx, def); r.State != UpdateUpToDate || !r.InstalledIsNotPin {
		t.Fatalf("approved but not installed: %+v", r)
	}
	// Same version label, other bytes expected.
	other := *f.def
	other.Source.SHA256 = sum("something else")
	if r := f.m.CheckUpdate(ctx, &other); !r.InstalledIsNotPin {
		t.Fatal("same tag, different hash")
	}
}

// Text from the network must not be able to repaint the console, in particular
// over the hash the operator is asked to compare.
func TestNetworkTextCannotCarryControlCharacters(t *testing.T) {
	for _, name := range []string{"tool-\x1b[3A\r forged.exe", "tool-\u202efdp.exe", "tool-a:b.exe", `tool-a|b.exe`, "tool-?.exe"} {
		f := newUpdateFixture(t)
		f.hub.asset = name
		if c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0"); err == nil {
			c.Discard()
			t.Errorf("accepted asset name %q", name)
		}
		if r := f.m.CheckUpdate(context.Background(), f.def); r.State == UpdateAvailable || strings.ContainsAny(r.Detail, "\x1b\r\u202e") {
			t.Errorf("%q: %+v", name, r)
		}
	}
	f := newUpdateFixture(t)
	f.hub.latest = "v9\x1b[2J"
	f.hub.files["v9\x1b[2J"] = "x"
	if r := f.m.CheckUpdate(context.Background(), f.def); strings.Contains(r.Latest, "\x1b") || r.State == UpdateAvailable {
		t.Fatalf("%+v", r)
	}
}

func TestFetchCandidateRefusesAPlainHTTPRedirect(t *testing.T) {
	f := newUpdateFixture(t)
	f.hub.redirect = "http://github.example/dl/v1.4.0?again=1"
	if c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("candidate=%+v err=%v", c, err)
	}
	f.hub.redirect = "https://objects.example/dl/v1.4.0?again=1" // how GitHub serves assets
	c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	c.Discard()
}

func TestFetchCandidateRefusesAnotherReleaseThanAskedFor(t *testing.T) {
	f := newUpdateFixture(t)
	f.hub.answer = "v1.3.0"
	if c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0"); err == nil || !strings.Contains(err.Error(), "answered") {
		t.Fatalf("candidate=%+v err=%v", c, err)
	}
}

func TestApproveRefusesACandidateOfAnotherTool(t *testing.T) {
	f := newUpdateFixture(t)
	c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Discard()
	other := *f.def
	other.ID = "other"
	if def, err := f.m.Approve(f.data, &other, c, time.Now()); err == nil || def != nil || !strings.Contains(err.Error(), "not other") {
		t.Fatalf("def=%+v err=%v", def, err)
	}
}

// A window closed during a review leaves its download behind; the next review
// of that tool removes it.
func TestFetchCandidateRemovesAbandonedDownloads(t *testing.T) {
	f := newUpdateFixture(t)
	if err := os.MkdirAll(f.m.CacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(f.m.CacheDir, "tool__candidate-123.part")
	theirs := filepath.Join(f.m.CacheDir, "other__candidate-123.part")
	for _, p := range []string{mine, theirs} {
		if err := os.WriteFile(p, []byte("abandoned"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Discard()
	if _, err := os.Stat(mine); err == nil {
		t.Fatal("the abandoned download is still there")
	}
	if _, err := os.Stat(theirs); err != nil {
		t.Fatal("another tool's file was removed")
	}
}

// An error message quotes what the server said; it is printed to the operator.
func TestFetchCandidateErrorCarriesNoControlCharacters(t *testing.T) {
	f := newUpdateFixture(t)
	f.hub.answer = "v1.4.0\x1b[3A\r"
	f.def.Source.AssetPattern = `\.msi$`
	_, err := f.m.FetchCandidate(context.Background(), f.def, "v1.4.0")
	if err == nil || !strings.Contains(err.Error(), "no release asset") || strings.ContainsAny(err.Error(), "\x1b\r") {
		t.Fatalf("err=%q", err)
	}
}

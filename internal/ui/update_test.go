package ui

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

type toServer struct{ target string }

func (s toServer) RoundTrip(r *http.Request) (*http.Response, error) {
	u, _ := url.Parse(s.target)
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = u.Scheme, u.Host
	return http.DefaultTransport.RoundTrip(r2)
}

const newCollector = "synthetic new collector archive"

// updateSetup: the shipped catalog over an empty data folder, and a fake GitHub
// on which only the tool Newer has a newer release.
func updateSetup(t *testing.T, input string) (*App, *toolmgr.Manager, *int) {
	t.Helper()
	a := testApp(t, input)
	a.Config.OfflineMode = false
	cat, err := catalog.Load(a.Paths.DataDir, false)
	if err != nil {
		t.Fatal(err)
	}
	a.Catalog = cat
	repo := func(id string) string { return cat.Tool(id).Source.Repo }
	latest := map[string]string{repo(shippedtest.Release): cat.Tool(shippedtest.Release).Source.Tag, repo(shippedtest.Newer): shippedtest.NewerTag,
		repo(shippedtest.Fixed): cat.Tool(shippedtest.Fixed).Source.Tag}
	asset := map[string]string{repo(shippedtest.Release): shippedtest.ReleaseAsset, repo(shippedtest.Newer): shippedtest.NewerAsset,
		repo(shippedtest.Fixed): shippedtest.FixedAsset}
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/dl" {
			_, _ = io.WriteString(w, newCollector)
			return
		}
		for repo, tag := range latest {
			if strings.HasPrefix(r.URL.Path, "/repos/"+repo+"/releases/") {
				fmt.Fprintf(w, `{"tag_name":%q,"assets":[{"name":%q,"browser_download_url":"https://github.example/dl"}]}`, tag, asset[repo])
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	tm := toolmgr.New(a.Paths.ToolsDir, a.Paths.CacheDir, false, nil)
	tm.HTTP = &http.Client{Transport: toServer{srv.URL}}
	return a, tm, &requests
}

// printed runs f and returns what it printed.
// plainText, when set, is applied to everything printed returns.
var plainText func(string) string

func printed(t *testing.T, f func()) string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = old }()
	f()
	os.Stdout = old
	file.Close()
	b, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	if plainText != nil {
		return plainText(string(b))
	}
	return string(b)
}

func written(dir string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, "*", "*"))
	return m
}

func row(t *testing.T, out, tool string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "  "+tool) {
			return line
		}
	}
	t.Fatalf("no row for %s:\n%s", tool, out)
	return ""
}

func TestUpdateCheckReportsEveryToolAndChangesNothing(t *testing.T) {
	a, tm, _ := updateSetup(t, "\n\n")
	before := map[string]model.Source{}
	for _, d := range a.Catalog.Tools {
		before[d.ID] = d.Source
	}
	out := printed(t, func() { a.checkUpdates(tm) })
	for id, want := range map[string][]string{
		shippedtest.Newer:       {before[shippedtest.Newer].Tag, shippedtest.NewerTag, "newer version available"},
		shippedtest.Release:     {before[shippedtest.Release].Tag, "up to date"},
		shippedtest.Address:     {before[shippedtest.Address].Tag[:len("commit ")+7], "manual check required"},
		shippedtest.Builtin:     {"N/A"},
		shippedtest.ByHand:      {"managed by its own import/build flow"},
		shippedtest.Interactive: {"managed by its own import/build flow"},
		shippedtest.Carried:     {before[shippedtest.Carried].Tag[:len("commit ")+7], "embedded, frozen at pinned commit"},
	} {
		line := row(t, out, trunc(a.Catalog.Tool(id).Name, 16))
		for _, w := range want {
			if !strings.Contains(line, w) {
				t.Errorf("%s: row lacks %q: %s", id, w, line)
			}
		}
	}
	for _, d := range a.Catalog.Tools {
		row(t, out, trunc(d.Name, 16))
		if d.Source != before[d.ID] {
			t.Errorf("%s: the check changed its definition", d.ID)
		}
	}
	if f := written(a.Paths.DataDir); len(f) != 0 {
		t.Fatalf("the check wrote %v", f)
	}
	if f, _ := filepath.Glob(filepath.Join(a.Paths.CacheDir, "*")); len(f) != 0 {
		t.Fatalf("the check downloaded %v", f)
	}
}

func TestAcceptingAnUpdateShowsBothPinsAndWritesTheNewOne(t *testing.T) {
	a, tm, _ := updateSetup(t, "1\ny\n\n")
	old := a.Catalog.Tool(shippedtest.Newer).Source
	// Parameters edited for one campaign and not saved must not slip into the file.
	args := a.Catalog.Tool(shippedtest.Newer).Tasks[0].Args
	a.Catalog.Tool(shippedtest.Newer).Tasks[0].Args = []string{"--only-for-this-campaign"}
	out := printed(t, func() { a.checkUpdates(tm) })
	newSum := fmt.Sprintf("%x", sha256.Sum256([]byte(newCollector)))
	for _, want := range []string{old.Tag, old.SHA256, shippedtest.NewerTag, newSum, shippedtest.NewerAsset, "publishes no digest", "not installed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if s := a.Catalog.Tool(shippedtest.Newer).Source; s.Tag != shippedtest.NewerTag || s.SHA256 != newSum || !s.ApprovedByOperator {
		t.Fatalf("in memory: %+v", s)
	}
	if got := a.Catalog.Tool(shippedtest.Newer).Tasks[0].Args; got[0] != "--only-for-this-campaign" {
		t.Fatalf("the session's parameter edit was lost: %v", got)
	}
	cat, err := catalog.Load(a.Paths.DataDir, false)
	if err != nil {
		t.Fatal(err)
	}
	disk := cat.Tool(shippedtest.Newer)
	if disk.Source != a.Catalog.Tool(shippedtest.Newer).Source || strings.Join(disk.Tasks[0].Args, " ") != strings.Join(args, " ") {
		t.Fatalf("on disk: %+v %v", disk.Source, disk.Tasks[0].Args)
	}
}

// Anything but an explicit yes leaves the pin where it was.
func TestNotConfirmingChangesNothing(t *testing.T) {
	for name, input := range map[string]string{
		"no":                 "1\nn\n\n\n",
		"just Enter":         "1\n\n\n\n",
		"input ends":         "1\n",
		"Back from the list": "\n\n",
	} {
		a, tm, _ := updateSetup(t, input)
		old := a.Catalog.Tool(shippedtest.Newer).Source
		printed(t, func() { a.checkUpdates(tm) })
		if a.Catalog.Tool(shippedtest.Newer).Source != old {
			t.Errorf("%s: the pin moved", name)
		}
		if f := written(a.Paths.DataDir); len(f) != 0 {
			t.Errorf("%s: wrote %v", name, f)
		}
		if f, _ := filepath.Glob(filepath.Join(a.Paths.CacheDir, "*")); len(f) != 0 {
			t.Errorf("%s: left %v in the cache", name, f)
		}
	}
}

func TestUpdateCheckSaysWhenTheInstalledCopyIsNotThePin(t *testing.T) {
	a, tm, _ := updateSetup(t, "\n\n")
	dir := filepath.Join(a.Paths.ToolsDir, shippedtest.Release)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".admuster-tool.json"), []byte(`{"tool_id":"`+shippedtest.Release+`","version":"3.0.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := printed(t, func() { a.checkUpdates(tm) })
	if !strings.Contains(out, "installed copy is not the pinned version") {
		t.Fatalf("output:\n%s", out)
	}
}

// A window opened before an approval holds the old pin: saving parameters from
// it must not put that pin back.
func TestSavingParametersDoesNotRevertAPinMovedMeanwhile(t *testing.T) {
	a, _, _ := updateSetup(t, "")
	def := a.Catalog.Tool(shippedtest.Newer)
	moved := strings.Repeat("cd", 32)
	if _, err := catalog.ApprovePin(a.Paths.DataDir, shippedtest.Newer, def.Source, shippedtest.NewerTag, moved, time.Now()); err != nil {
		t.Fatal(err)
	}
	def.Tasks[0].Args = []string{"-c", "less"}
	if err := a.saveToolDef(def); err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Load(a.Paths.DataDir, false)
	if err != nil {
		t.Fatal(err)
	}
	got := cat.Tool(shippedtest.Newer)
	if got.Source.Tag != shippedtest.NewerTag || got.Source.SHA256 != moved || got.Tasks[0].Args[1] != "less" {
		t.Fatalf("source=%+v args=%v", got.Source, got.Tasks[0].Args)
	}
}

func TestUpdateCheckIsDisabledOffline(t *testing.T) {
	a, tm, requests := updateSetup(t, "\n")
	a.Config.OfflineMode = true
	out := printed(t, func() { a.checkUpdates(tm) })
	if !strings.Contains(out, "Offline mode") || !strings.Contains(out, "disabled") || *requests != 0 {
		t.Fatalf("requests=%d\n%s", *requests, out)
	}
}

// A tool carried inside the program whose upstream file changed is told how to
// update and is never offered the review, which only a release download can
// complete. A release with a newer version still is.
func TestEmbeddedUpstreamChangeGivesAdviceNotAReview(t *testing.T) {
	a, tm, _ := updateSetup(t, "\n\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/"+a.Catalog.Tool(shippedtest.Watched).Executable):
			_, _ = io.WriteString(w, "# an upstream file that is not the carried one")
		case strings.HasPrefix(r.URL.Path, "/repos/"+a.Catalog.Tool(shippedtest.Newer).Source.Repo+"/releases/"):
			_, _ = io.WriteString(w, `{"tag_name":"`+shippedtest.NewerTag+`","assets":[{"name":"`+shippedtest.NewerAsset+`","browser_download_url":"https://github.example/dl"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	tm.HTTP = &http.Client{Transport: toServer{srv.URL}}
	if a.Catalog.Tool(shippedtest.Watched).Source.CheckURL == "" {
		t.Fatal("the definition has no check_url")
	}
	before := a.Catalog.Tool(shippedtest.Watched).Source

	out := printed(t, func() { a.checkUpdates(tm) })
	if line := row(t, out, trunc(a.Catalog.Tool(shippedtest.Watched).Name, 16)); !strings.Contains(line, string(toolmgr.UpdateReimport)) {
		t.Errorf("row: %s", line)
	}
	for _, want := range []string{"Import a portable copy", "Review " + a.Catalog.Tool(shippedtest.Newer).Name} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Review "+a.Catalog.Tool(shippedtest.Watched).Name) {
		t.Errorf("a review is offered for an embedded tool:\n%s", out)
	}
	if a.Catalog.Tool(shippedtest.Watched).Source != before {
		t.Error("the check changed the definition")
	}
	if f := written(a.Paths.DataDir); len(f) != 0 {
		t.Fatalf("the check wrote %v", f)
	}
	if f, _ := filepath.Glob(filepath.Join(a.Paths.CacheDir, "*")); len(f) != 0 {
		t.Fatalf("the check kept %v", f)
	}
}

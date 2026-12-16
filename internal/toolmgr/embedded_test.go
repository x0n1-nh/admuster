package toolmgr

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	assets "github.com/x0n1-nh/admuster"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

func init() { shippedtest.Use() }

type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("network used: %s", r.URL)
	return nil, errors.New("no network")
}

// embeddedFixture uses a stand-in script: writing a real carried one to disk
// in a test could be stopped by an antivirus on Windows.
func embeddedFixture(t *testing.T) (*Manager, *model.ToolDef, map[string]string) {
	t.Helper()
	root := t.TempDir()
	m := New(filepath.Join(root, "tools"), filepath.Join(root, "cache"), true, nil) // offline
	m.HTTP = &http.Client{Transport: noNetwork{t}}
	files := map[string]string{"india/IndiaScript.ps1": "# stand-in script", "india/LICENSE": "stand-in licence"}
	m.Embedded = func(id, name string) []byte {
		if s, ok := files[id+"/"+name]; ok {
			return []byte(s)
		}
		return nil
	}
	def := &model.ToolDef{ID: "india", Name: "IndiaScript", Executable: "IndiaScript.ps1", Interpreter: "powershell",
		Source: model.Source{Type: model.SourceEmbedded, Tag: "commit abc", SHA256: sum("# stand-in script")}}
	return m, def, files
}

func installedFile(t *testing.T, m *Manager, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(m.ToolsDir, "india", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallEmbeddedWritesTheCopyAndItsLicence(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	info, err := m.Install(context.Background(), def, false)
	if err != nil {
		t.Fatal(err)
	}
	if installedFile(t, m, "IndiaScript.ps1") != "# stand-in script" || installedFile(t, m, "LICENSE") != "stand-in licence" {
		t.Fatal("wrong content")
	}
	saved, ok := m.Installed("india")
	if !ok || saved.Version != "commit abc" || saved.Source != "embedded" || saved.SHA256 != def.Source.SHA256 ||
		saved.Integrity != "pinned-sha256" || saved.Pinned || info.ExeRelPath != "IndiaScript.ps1" {
		t.Fatalf("record=%+v", saved)
	}
}

func TestInstallEmbeddedRefusesAFileThatIsNotThePin(t *testing.T) {
	cases := map[string]struct {
		change func(def *model.ToolDef, files map[string]string)
		want   string
	}{
		"other content":    {func(_ *model.ToolDef, f map[string]string) { f["india/IndiaScript.ps1"] = "# altered" }, "INTEGRITY CHECK FAILED"},
		"other pin":        {func(d *model.ToolDef, _ map[string]string) { d.Source.SHA256 = sum("something else") }, "INTEGRITY CHECK FAILED"},
		"no pin":           {func(d *model.ToolDef, _ map[string]string) { d.Source.SHA256 = "" }, "no SHA-256"},
		"not in the build": {func(_ *model.ToolDef, f map[string]string) { delete(f, "india/IndiaScript.ps1") }, "carries no copy"},
		"no licence":       {func(_ *model.ToolDef, f map[string]string) { delete(f, "india/LICENSE") }, "licence"},
	}
	for name, c := range cases {
		m, def, files := embeddedFixture(t)
		c.change(def, files)
		_, err := m.Install(context.Background(), def, false)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v", name, err)
		}
		if _, statErr := os.Stat(filepath.Join(m.ToolsDir, "india")); statErr == nil {
			t.Errorf("%s: something was written", name)
		}
	}
}

// A refusal must leave an earlier good copy in place, and an imported copy is
// replaced only when forced, as for the other tools.
func TestInstallEmbeddedKeepsWhatIsThereUnlessAllowed(t *testing.T) {
	m, def, files := embeddedFixture(t)
	if _, err := m.Install(context.Background(), def, false); err != nil {
		t.Fatal(err)
	}
	files["india/IndiaScript.ps1"] = "# altered"
	if _, err := m.Install(context.Background(), def, false); err == nil {
		t.Fatal("accepted an altered file")
	}
	if installedFile(t, m, "IndiaScript.ps1") != "# stand-in script" {
		t.Fatal("the good copy was replaced")
	}
	files["india/IndiaScript.ps1"] = "# stand-in script"

	own := filepath.Join(t.TempDir(), "IndiaScript.ps1")
	if err := os.WriteFile(own, []byte("# operator's copy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ImportPortable(def, own, "mine"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Install(context.Background(), def, false); err == nil || installedFile(t, m, "IndiaScript.ps1") != "# operator's copy" {
		t.Fatalf("imported copy replaced without force: %v", err)
	}
	if _, err := m.Install(context.Background(), def, true); err != nil || installedFile(t, m, "IndiaScript.ps1") != "# stand-in script" {
		t.Fatalf("force: %v", err)
	}
}

func TestCheckUpdateSaysEmbeddedAndFrozen(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	m.Offline = false
	r := m.CheckUpdate(context.Background(), def)
	if r.State != "embedded, frozen at pinned commit" || r.Pinned != "commit abc" || r.Latest != "" || r.InstalledIsNotPin {
		t.Fatalf("%+v", r)
	}
	own := filepath.Join(t.TempDir(), "IndiaScript.ps1")
	if err := os.WriteFile(own, []byte("# operator's copy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ImportPortable(def, own, "mine"); err != nil {
		t.Fatal(err)
	}
	if r := m.CheckUpdate(context.Background(), def); !r.InstalledIsNotPin {
		t.Fatalf("an imported copy is not the pinned one: %+v", r)
	}
	if c, err := m.FetchCandidate(context.Background(), def, "v9"); err == nil {
		t.Fatalf("there is no update path: %+v", c)
	}
}

// The record must not go on saying "verified" about a file that was changed or
// removed afterwards (an antivirus, for one): it feeds the campaign evidence.
func TestAnEmbeddedCopyIsRecheckedWhenItsRecordIsRead(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	if _, err := m.Install(context.Background(), def, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(m.ToolsDir, "india", "IndiaScript.ps1")
	if err := os.WriteFile(path, []byte("# changed later"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, ok := m.Installed("india")
	if !ok || !strings.Contains(info.Integrity, "MODIFIED") || info.SHA256 != sum("# changed later") {
		t.Fatalf("after a change: ok=%v %+v", ok, info)
	}
	if r := m.CheckUpdate(context.Background(), def); !r.InstalledIsNotPin {
		t.Fatalf("changed copy not flagged: %+v", r)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if info, ok := m.Installed("india"); ok {
		t.Fatalf("removed copy still recorded as installed: %+v", info)
	}
}

// A write that fails half way (an antivirus blocking the script) leaves the
// previous folder exactly as it was.
func TestAFailedEmbeddedWriteKeepsThePreviousCopy(t *testing.T) {
	m, def, files := embeddedFixture(t)
	if _, err := m.Install(context.Background(), def, false); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 300) + ".ps1" // no file system accepts this name
	files["india/"+long] = "# stand-in script"
	files["india/LICENSE"] = "newer licence text"
	def.Executable = long
	_, err := m.Install(context.Background(), def, false)
	if err == nil || !strings.Contains(err.Error(), "antivirus") {
		t.Fatalf("err=%v", err)
	}
	if installedFile(t, m, "IndiaScript.ps1") != "# stand-in script" || installedFile(t, m, "LICENSE") != "stand-in licence" {
		t.Fatal("the previous copy changed")
	}
}

// The antivirus can act just after the new folder is in place. The earlier copy
// must come back, with its record, and the message must say so.
func TestAnEmbeddedCopyBlockedAfterTheSwapBringsThePreviousOneBack(t *testing.T) {
	for name, act := range map[string]func(path string) error{
		"removed": os.Remove,
		"changed": func(p string) error { return os.WriteFile(p, []byte("# cleaned"), 0o644) },
	} {
		m, def, files := embeddedFixture(t)
		if _, err := m.Install(context.Background(), def, false); err != nil {
			t.Fatal(err)
		}
		files["india/IndiaScript.ps1"], files["india/LICENSE"] = "# newer script", "newer licence text"
		def.Source.SHA256, def.Source.Tag = sum("# newer script"), "commit def"
		m.placed = func(dir string) {
			if err := act(filepath.Join(dir, "IndiaScript.ps1")); err != nil {
				t.Fatal(err)
			}
		}
		_, err := m.Install(context.Background(), def, false)
		if err == nil || !strings.Contains(err.Error(), "antivirus") || !strings.Contains(err.Error(), "the copy that was there before is back in place") {
			t.Errorf("%s: err=%v", name, err)
		}
		if installedFile(t, m, "IndiaScript.ps1") != "# stand-in script" || installedFile(t, m, "LICENSE") != "stand-in licence" {
			t.Errorf("%s: the previous copy changed", name)
		}
		if saved, ok := m.Installed("india"); !ok || saved.Version != "commit abc" || saved.Integrity != "pinned-sha256" {
			t.Errorf("%s: record=%+v", name, saved)
		}
		noLeftovers(t, m)
	}
}

// With no earlier copy, nothing may stay behind: a file that is not the pinned
// one would otherwise sit where the operator is told to load it from.
func TestAFirstEmbeddedCopyBlockedAfterTheSwapLeavesNothing(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	m.placed = func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "IndiaScript.ps1"), []byte("# cleaned"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err := m.Install(context.Background(), def, false)
	if err == nil || !strings.Contains(err.Error(), "nothing of it was left") {
		t.Errorf("err=%v", err)
	}
	if _, statErr := os.Stat(filepath.Join(m.ToolsDir, "india")); statErr == nil {
		t.Error("the folder was left in place")
	}
	if _, ok := m.Installed("india"); ok {
		t.Error("a refused copy is recorded as installed")
	}
	noLeftovers(t, m)
}

// lockFolder makes removing dir fail until the returned function is called, as an
// antivirus holding it does: a working folder on Windows, permissions elsewhere.
func lockFolder(t *testing.T, dir string) (unlock func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		home, err := os.Getwd()
		if err == nil {
			err = os.Chdir(dir)
		}
		if err != nil {
			t.Fatal(err)
		}
		unlock = func() { _ = os.Chdir(home) }
	} else {
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		unlock = func() { _ = os.Chmod(dir, 0o755) }
	}
	t.Cleanup(unlock)
	return unlock
}

// When the refused folder cannot be removed, the only good copy is the one set
// aside. Trying again must not delete it, and once the folder is free it comes back.
func TestARefusedFolderThatStaysLockedNeverCostsThePreviousCopy(t *testing.T) {
	m, def, files := embeddedFixture(t)
	if _, err := m.Install(context.Background(), def, false); err != nil {
		t.Fatal(err)
	}
	files["india/IndiaScript.ps1"], def.Source.SHA256, def.Source.Tag = "# newer script", sum("# newer script"), "commit def"
	dir := filepath.Join(m.ToolsDir, "india")
	var unlock func()
	m.placed = func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "IndiaScript.ps1"), []byte("# cleaned"), 0o644); err != nil {
			t.Fatal(err)
		}
		unlock = lockFolder(t, dir)
	}
	aside := func(when string) {
		t.Helper()
		if b, err := os.ReadFile(filepath.Join(dir+".old", "IndiaScript.ps1")); err != nil || string(b) != "# stand-in script" {
			t.Fatalf("%s: the previous copy is no longer in india.old: %v", when, err)
		}
	}
	_, err := m.Install(context.Background(), def, false)
	if err == nil || !strings.Contains(err.Error(), "could not be removed") || !strings.Contains(err.Error(), dir+".old") {
		t.Fatalf("err=%v", err)
	}
	aside("after the refusal")
	m.placed = nil
	if _, err := m.Install(context.Background(), def, false); err == nil || !strings.Contains(err.Error(), dir+".old") {
		t.Fatalf("retry while locked: err=%v", err)
	}
	aside("after a retry while locked")
	unlock()
	if err := m.swapIn("india", func(string) error { return errors.New("stopped") }, nil); err == nil {
		t.Fatal("the stand-in failure was not reported")
	}
	if saved, ok := m.Installed("india"); !ok || saved.Version != "commit abc" || installedFile(t, m, "IndiaScript.ps1") != "# stand-in script" {
		t.Fatalf("the previous copy did not come back: %+v", saved)
	}
	if _, err := m.Install(context.Background(), def, false); err != nil || installedFile(t, m, "IndiaScript.ps1") != "# newer script" {
		t.Fatalf("install once the folder is free: %v", err)
	}
	noLeftovers(t, m)
}

// The program can be closed between the two renames: the only copy is then the
// one set aside, and the next attempt must start from it.
func TestAnInterruptedSwapKeepsThePreviousCopy(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	if _, err := m.Install(context.Background(), def, false); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.ToolsDir, "india")
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	_ = m.swapIn("india", func(string) error { return errors.New("stopped") }, nil)
	if _, ok := m.Installed("india"); !ok {
		t.Fatal("the previous copy was lost")
	}
	noLeftovers(t, m)
}

func noLeftovers(t *testing.T, m *Manager) {
	t.Helper()
	for _, ext := range []string{".staging", ".old"} {
		if _, err := os.Stat(filepath.Join(m.ToolsDir, "india") + ext); err == nil {
			t.Errorf("india%s was left behind", ext)
		}
	}
}

// Every licence carried for a tool goes out beside its script: a folder passed on
// must hold them all. A licence file with a name the installer does not know
// would be carried but never written.
func TestEveryCarriedLicenceIsWrittenBesideTheScript(t *testing.T) {
	for _, id := range []string{shippedtest.Carried, shippedtest.Watched} {
		entries, err := fs.ReadDir(assets.FS, "data/scripts/"+id)
		if err != nil {
			t.Fatal(err)
		}
		m, def, files := embeddedFixture(t)
		delete(files, "india/LICENSE")
		var want []string
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "LICENSE") {
				files["india/"+e.Name()] = "text of " + e.Name()
				want = append(want, e.Name())
			}
		}
		if len(want) == 0 {
			t.Fatalf("%s: no licence is carried", id)
		}
		if _, err := m.Install(context.Background(), def, false); err != nil {
			t.Fatal(err)
		}
		for _, name := range want {
			if b, err := os.ReadFile(filepath.Join(m.ToolsDir, "india", name)); err != nil || string(b) != "text of "+name {
				t.Errorf("%s: %s was not written beside the script: %v", id, name, err)
			}
		}
	}
}

// The same guarantee for imports and downloads, which share the folder swap.
func TestAFailedImportKeepsThePreviousCopy(t *testing.T) {
	m, def, _ := embeddedFixture(t)
	if _, err := m.Install(context.Background(), def, false); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "broken.zip")
	if err := os.WriteFile(bad, []byte("not a zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ImportPortable(def, bad, "broken"); err == nil {
		t.Fatal("a broken archive was accepted")
	}
	if installedFile(t, m, "IndiaScript.ps1") != "# stand-in script" {
		t.Fatal("the previous copy changed")
	}
}

// A tool id from an edited definition must not reach outside the tools folder,
// which is replaced and removed during an install.
func TestInstallRefusesAToolIDThatLeavesTheToolsFolder(t *testing.T) {
	for _, id := range []string{"../victim/india", "..", ".", ""} {
		m, def, files := embeddedFixture(t)
		files[id+"/IndiaScript.ps1"], files[id+"/LICENSE"] = "# stand-in script", "stand-in licence"
		root := filepath.Dir(m.ToolsDir)
		keep := filepath.Join(root, "victim", "india", "keep.txt")
		if err := os.MkdirAll(filepath.Dir(keep), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keep, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		def.ID = id
		_, err := m.Install(context.Background(), def, false)
		if err == nil || !strings.Contains(err.Error(), "tool id") {
			t.Errorf("%q: err=%v", id, err)
		}
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("%q: a file outside the tools folder was destroyed", id)
		}
	}
}

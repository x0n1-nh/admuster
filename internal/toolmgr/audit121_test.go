package toolmgr

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/psenv"
)

// Confirmation tests for the 1.2.1 audit (version 1.2.1). Each test
// states the CORRECT behaviour, so it fails while the defect is present.

func referenceSignature(t *testing.T, path string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	t.Setenv("ADMUSTER_AUDIT_FILE", path)
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-AuthenticodeSignature -LiteralPath $env:ADMUSTER_AUDIT_FILE).Status.ToString()")
	cmd.Env = psenv.Environ() // the environment the product gives Windows PowerShell
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("control failed: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func signedSystemFile() string {
	// curl.exe carries an embedded Microsoft signature. (powershell.exe and
	// cmd.exe are signed through a catalog and read "NotSigned" for a standard
	// user, which would make the test vacuous.)
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe")
}

// The signature check must agree with Windows about a signed file.
func TestAuditSignatureStatusMatchesWindows(t *testing.T) {
	path := signedSystemFile()
	ref := referenceSignature(t, path)
	if ref != "Valid" {
		t.Skipf("reference signature of %s is %q, cannot judge", path, ref)
	}
	if got, _ := VerifyAuthenticode(path); got != ref {
		t.Fatalf("Windows says %q, the product says %q", ref, got)
	}
}

func TestAuditSignatureStatusWithSpaceInPath(t *testing.T) {
	b, err := os.ReadFile(signedSystemFile())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "dir with space")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "signed copy.exe")
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	ref := referenceSignature(t, p)
	if ref != "Valid" {
		t.Skipf("reference signature of the copy is %q, cannot judge", ref)
	}
	if got, _ := VerifyAuthenticode(p); got != ref {
		t.Fatalf("Windows says %q, the product says %q", ref, got)
	}
}

// Installing a new version must not leave files of the old one.
func TestAuditUpdateRemovesFilesOfPreviousVersion(t *testing.T) {
	tmp := t.TempDir()
	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), true, nil)
	def := &model.ToolDef{ID: "simtool", Archive: true, Executable: "Tool.exe"}
	v1, v2 := filepath.Join(tmp, "v1.zip"), filepath.Join(tmp, "v2.zip")
	makeZip(t, v1, map[string]string{"Tool.exe": "MZ-one", "old-helper.dll": "from version one"})
	makeZip(t, v2, map[string]string{"Tool.exe": "MZ-two"})
	if err := m.materialize(def, v1, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	if err := m.materialize(def, v2, "v2.zip"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.installDir("simtool"), "old-helper.dll")); err == nil {
		t.Fatal("a file of the previous version is still in the install folder")
	}
}

// A pinned release is looked up by its tag, never as
// "latest", and a file whose SHA-256 differs is refused and removed.
type hostRewrite struct{ target string }

func (h hostRewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	u, _ := url.Parse(h.target)
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = u.Scheme, u.Host
	return http.DefaultTransport.RoundTrip(r2)
}

func pinnedFixture(t *testing.T, pin string) (*Manager, *model.ToolDef, *[]string) {
	t.Helper()
	tmp := t.TempDir()
	asset := filepath.Join(tmp, "AlphaCheck-9.9.9.0.zip")
	makeZip(t, asset, map[string]string{"AlphaCheck.exe": "MZ-fake"})
	if pin == "auto" { // the real hash of the fixture file
		sum, err := sha256File(asset)
		if err != nil {
			t.Fatal(err)
		}
		pin = sum
	}
	paths := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*paths = append(*paths, r.URL.Path)
		if strings.HasPrefix(r.URL.Path, "/repos/") {
			fmt.Fprintf(w, `{"tag_name":"9.9.9.0","assets":[{"name":"AlphaCheck-9.9.9.0.zip","browser_download_url":"http://%s/asset.zip"}]}`, r.Host)
			return
		}
		http.ServeFile(w, r, asset)
	}))
	t.Cleanup(srv.Close)
	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), false, nil)
	m.HTTP = &http.Client{Transport: hostRewrite{srv.URL}}
	def := &model.ToolDef{ID: "pc", Archive: true, Executable: "AlphaCheck.exe",
		Source: model.Source{Type: model.SourceGitHubRelease, Repo: "owner/pc", AssetPattern: `AlphaCheck-.*\.zip$`, Tag: "9.9.9.0", SHA256: pin}}
	return m, def, paths
}

func TestAuditPinnedReleaseUsesItsTag(t *testing.T) {
	m, def, paths := pinnedFixture(t, "auto")
	if _, err := m.Install(context.Background(), def, false); err != nil {
		t.Fatalf("a pinned install with the right hash failed: %v", err)
	}
	found := false
	for _, p := range *paths {
		if strings.HasSuffix(p, "/releases/tags/9.9.9.0") {
			found = true
		}
		if strings.HasSuffix(p, "/releases/latest") {
			t.Fatalf("a pinned tool asked for the latest release: %s", p)
		}
	}
	if !found {
		t.Fatalf("the pinned tag was never asked for: %v", *paths)
	}
}

func TestAuditWrongHashIsRefusedAndRemoved(t *testing.T) {
	m, def, _ := pinnedFixture(t, strings.Repeat("0", 64))
	_, err := m.Install(context.Background(), def, false)
	if err == nil || !strings.Contains(err.Error(), "REFUSED") || !strings.Contains(err.Error(), "INTEGRITY CHECK FAILED") {
		t.Fatalf("a file with the wrong hash was not refused clearly: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(m.CacheDir, "pc__AlphaCheck-9.9.9.0.zip")); statErr == nil {
		t.Fatal("the refused file is still in the cache")
	}
	if _, ok := m.Installed("pc"); ok {
		t.Fatal("a refused tool was recorded as installed")
	}
	if _, statErr := os.Stat(filepath.Join(m.ToolsDir, "pc", "AlphaCheck.exe")); statErr == nil {
		t.Fatal("a refused tool was extracted")
	}
}

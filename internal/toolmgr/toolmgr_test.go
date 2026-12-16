package toolmgr

import (
	"archive/zip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

func makeZip(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUnzipNormal(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "a.zip")
	makeZip(t, zipPath, map[string]string{"tool.exe": "MZ", "sub/readme.txt": "hi"})
	dest := filepath.Join(tmp, "out")
	if err := unzip(zipPath, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "tool.exe")); err != nil {
		t.Fatalf("tool.exe missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "sub", "readme.txt")); err != nil {
		t.Fatalf("nested file missing: %v", err)
	}
}

func TestUnzipRejectsTraversal(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "evil.zip")
	// Craft an entry that tries to escape the destination.
	f, _ := os.Create(zipPath)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("../escape.txt")
	w.Write([]byte("pwned"))
	zw.Close()
	f.Close()

	if err := unzip(zipPath, filepath.Join(tmp, "out")); err == nil {
		t.Fatal("expected traversal to be rejected")
	}
}

func TestDownloadMaterializeResolve(t *testing.T) {
	tmp := t.TempDir()
	// Build a zip asset served by a local server.
	asset := filepath.Join(tmp, "asset.zip")
	makeZip(t, asset, map[string]string{"AlphaCheck.exe": "MZfake"})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, asset)
	}))
	defer srv.Close()

	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), false, nil)
	cached, sha, err := m.download(context.Background(), "alpha", "asset.zip", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if sha == "" {
		t.Fatal("empty sha")
	}
	if _, err := os.Stat(cached); err != nil {
		t.Fatalf("cache file missing: %v", err)
	}
	// Second call should be a cache hit (same sha).
	_, sha2, err := m.download(context.Background(), "alpha", "asset.zip", srv.URL)
	if err != nil || sha2 != sha {
		t.Fatalf("cache hit mismatch: %v %s", err, sha2)
	}

	def := &model.ToolDef{ID: "alpha", Archive: true, Executable: "AlphaCheck.exe"}
	if err := m.materialize(def, cached, "asset.zip"); err != nil {
		t.Fatal(err)
	}
	exe, err := m.ResolveExecutable(def)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(exe) != "AlphaCheck.exe" {
		t.Fatalf("resolved wrong exe: %s", exe)
	}
}

func TestImportPortablePinsAndBlocksInstall(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "EchoLookup.exe")
	os.WriteFile(src, []byte("MZ-echo"), 0o644)

	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), true, nil)
	def := &model.ToolDef{ID: "echo", Executable: "EchoLookup.exe", Source: model.Source{Type: model.SourceManual}}

	info, err := m.ImportPortable(def, src, "internal-1")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Pinned {
		t.Fatal("imported copy should be pinned")
	}
	if got, ok := m.Installed("echo"); !ok || got.Version != "internal-1" {
		t.Fatalf("installed info wrong: %+v", got)
	}
	// Install must refuse a pinned tool without force.
	if _, err := m.Install(context.Background(), def, false); err == nil {
		t.Fatal("expected install to refuse pinned tool")
	}
}

func TestVerifyHash(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "f.bin")
	os.WriteFile(p, []byte("hello"), 0o644)
	sum, err := FileSHA256(p)
	if err != nil {
		t.Fatal(err)
	}
	ok, got, err := VerifyHash(p, sum)
	if err != nil || !ok || got != sum {
		t.Fatalf("verify failed: ok=%v got=%s err=%v", ok, got, err)
	}
	ok, _, _ = VerifyHash(p, "deadbeef")
	if ok {
		t.Fatal("expected mismatch")
	}
}

func TestOfflineDownloadRefused(t *testing.T) {
	tmp := t.TempDir()
	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), true, nil)
	if _, _, err := m.download(context.Background(), "x", "a.zip", "http://example"); err == nil {
		t.Fatal("expected offline download to be refused")
	}
}

func TestDownloadHTTPErrorNoCache(t *testing.T) {
	tmp := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()
	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), false, nil)
	_, _, err := m.download(context.Background(), "x", "a.zip", srv.URL)
	if err == nil {
		t.Fatal("expected error on 404")
	}
	if _, serr := os.Stat(filepath.Join(tmp, "cache", "x__a.zip")); serr == nil {
		t.Fatal("no cache file should exist after a failed download")
	}
}

func TestDownloadInterruptedLeavesNoCache(t *testing.T) {
	tmp := t.TempDir()
	// Declare a large Content-Length but send fewer bytes, then close: the client
	// sees an unexpected EOF mid-stream (a truncated/interrupted download).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		w.WriteHeader(http.StatusOK)
		w.Write(make([]byte, 1000))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Handler returns â†’ connection closes with body far shorter than declared.
	}))
	defer srv.Close()

	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), false, nil)
	_, _, err := m.download(context.Background(), "x", "a.zip", srv.URL)
	if err == nil {
		t.Fatal("expected error on interrupted download")
	}
	// Neither the final nor the partial file should remain.
	if _, serr := os.Stat(filepath.Join(tmp, "cache", "x__a.zip")); serr == nil {
		t.Fatal("interrupted download must not leave a usable cache file")
	}
	if _, serr := os.Stat(filepath.Join(tmp, "cache", "x__a.zip.part")); serr == nil {
		t.Fatal("interrupted download must clean up its .part file")
	}
}

func TestInstallIntegrityMismatchRefused(t *testing.T) {
	tmp := t.TempDir()
	asset := filepath.Join(tmp, "asset.zip")
	makeZip(t, asset, map[string]string{"tool.exe": "data"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, asset)
	}))
	defer srv.Close()

	m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), false, nil)
	def := &model.ToolDef{
		ID: "pinned", Archive: true, Executable: "tool.exe",
		Source: model.Source{Type: model.SourceURL, URL: srv.URL, SHA256: "deadbeefdeadbeef"},
	}
	if _, err := m.Install(context.Background(), def, false); err == nil {
		t.Fatal("expected integrity mismatch to refuse install")
	}
	if _, ok := m.Installed("pinned"); ok {
		t.Fatal("tool must not be recorded as installed after integrity failure")
	}
}

// A bundled collector gets meaningful provenance, and a script that
// differs from the embedded copy is flagged â€” no signature is claimed.
func TestRecordBuiltinProvenance(t *testing.T) {
	dir := t.TempDir()
	m := New(dir, filepath.Join(dir, "_cache"), true, nil)
	def := &model.ToolDef{ID: "golf", Executable: "inv.ps1", Source: model.Source{Type: model.SourceBuiltin}}
	body := []byte("Write-Host 'synthetic collector'\r\n")
	p := filepath.Join(dir, "golf", "inv.ps1")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, body, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := m.RecordBuiltin(def, p, body, "9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := FileSHA256(p)
	if info.SHA256 != want || info.Integrity != "embedded-match" ||
		!strings.Contains(info.Version, "9.9.9") || !strings.HasPrefix(info.Source, "builtin") ||
		!strings.HasPrefix(info.Signature, "NotSigned") {
		t.Fatalf("unexpected provenance: %+v", info)
	}
	got, ok := m.Installed("golf")
	if !ok || got.SHA256 != want {
		t.Fatal("provenance not persisted")
	}
	// Tampered on disk -> flagged.
	if err := os.WriteFile(p, append(body, '#'), 0o644); err != nil {
		t.Fatal(err)
	}
	info, _ = m.RecordBuiltin(def, p, body, "9.9.9")
	if !strings.HasPrefix(info.Integrity, "MODIFIED") {
		t.Fatalf("modified script not flagged: %s", info.Integrity)
	}
}

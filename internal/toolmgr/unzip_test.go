package toolmgr

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeZipWith(t *testing.T, path string, entries map[string]int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, size := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			w.Write(make([]byte, size))
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUnzipRejectsTooManyEntries(t *testing.T) {
	old := maxZipEntries
	maxZipEntries = 3
	defer func() { maxZipEntries = old }()

	tmp := t.TempDir()
	zp := filepath.Join(tmp, "many.zip")
	makeZipWith(t, zp, map[string]int{"a": 1, "b": 1, "c": 1, "d": 1})
	err := unzip(zp, filepath.Join(tmp, "out"))
	if err == nil || !strings.Contains(err.Error(), "too many entries") {
		t.Fatalf("expected too-many-entries error, got %v", err)
	}
}

func TestUnzipRejectsOversizeEntry(t *testing.T) {
	old := maxZipEntry
	maxZipEntry = 8
	defer func() { maxZipEntry = old }()

	tmp := t.TempDir()
	zp := filepath.Join(tmp, "big.zip")
	makeZipWith(t, zp, map[string]int{"big.bin": 100}) // 100 > 8
	err := unzip(zp, filepath.Join(tmp, "out"))
	if err == nil || !strings.Contains(err.Error(), "per-entry size limit") {
		t.Fatalf("expected per-entry limit error, got %v", err)
	}
}

func TestUnzipRejectsOversizeTotal(t *testing.T) {
	oldT, oldE := maxZipTotal, maxZipEntry
	maxZipTotal = 20
	maxZipEntry = 100
	defer func() { maxZipTotal, maxZipEntry = oldT, oldE }()

	tmp := t.TempDir()
	zp := filepath.Join(tmp, "tot.zip")
	makeZipWith(t, zp, map[string]int{"a.bin": 15, "b.bin": 15}) // 30 > 20 total
	err := unzip(zp, filepath.Join(tmp, "out"))
	if err == nil || !strings.Contains(err.Error(), "total extraction limit") {
		t.Fatalf("expected total limit error, got %v", err)
	}
}

func TestUnzipCorruptArchive(t *testing.T) {
	tmp := t.TempDir()
	bad := filepath.Join(tmp, "bad.zip")
	os.WriteFile(bad, []byte("this is not a zip file at all"), 0o644)
	if err := unzip(bad, filepath.Join(tmp, "out")); err == nil {
		t.Fatal("expected error opening corrupt archive")
	}
}

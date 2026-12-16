package toolmgr

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func artifactFixture(t *testing.T) (*Manager, func(name string, b []byte) string) {
	t.Helper()
	base := t.TempDir()
	return New(filepath.Join(base, "tools"), filepath.Join(base, "cache"), true, nil), func(name string, b []byte) string {
		p := filepath.Join(base, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
}

func hashOf(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// The browser may have saved the file under another name: the hash decides, and
// the definition's name is used.
func TestInstallArtifactUsesTheNameOfTheDefinition(t *testing.T) {
	m, file := artifactFixture(t)
	body := []byte("synthetic script")
	info, err := m.InstallArtifact("demo-tool", file("tool (1).ps1", body), "tool.ps1", "1.0", hashOf(body), false)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(m.ToolsDir, "demo-tool", "tool.ps1")); !bytes.Equal(got, body) {
		t.Fatalf("installed %q", got)
	}
	if back, ok := m.Installed("demo-tool"); !ok || back.SHA256 != info.SHA256 || back.Source != "integration" || !back.Pinned {
		t.Fatalf("record = %+v", back)
	}
}

func TestInstallArtifactRefusesAnotherFileAndKeepsTheOldOne(t *testing.T) {
	m, file := artifactFixture(t)
	body := []byte("first")
	if _, err := m.InstallArtifact("demo-tool", file("a.ps1", body), "tool.ps1", "1.0", hashOf(body), false); err != nil {
		t.Fatal(err)
	}
	_, err := m.InstallArtifact("demo-tool", file("b.ps1", []byte("other")), "tool.ps1", "1.1", hashOf([]byte("second")), false)
	if err == nil || !strings.Contains(err.Error(), "not the file the definition names") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(m.ToolsDir, "demo-tool", "tool.ps1")); !bytes.Equal(got, body) {
		t.Fatalf("the previous copy is gone: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(m.ToolsDir, "demo-tool.*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestInstallArtifactArchive(t *testing.T) {
	m, file := artifactFixture(t)
	pack := func(name string) []byte {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("x"))
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	ok := pack("bin/tool.exe")
	if _, err := m.InstallArtifact("demo-tool", file("t.zip", ok), "t.zip", "1.0", hashOf(ok), true); err != nil {
		t.Fatal(err)
	}
	got, err := filepath.Glob(filepath.Join(m.ToolsDir, "*", "*"))
	if err != nil || len(got) != 2 { // bin and the program's record: not the ZIP
		t.Fatalf("installed %v (%v)", got, err)
	}
	evil := pack("../../evil.exe")
	if _, err := m.InstallArtifact("demo-tool", file("e.zip", evil), "t.zip", "1.0", hashOf(evil), true); err == nil {
		t.Fatal("an entry outside the folder was accepted")
	}
	if !fileExists(filepath.Join(m.ToolsDir, "demo-tool", "bin", "tool.exe")) {
		t.Fatal("the previous copy is gone")
	}
}

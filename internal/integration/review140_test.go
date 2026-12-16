package integration

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Findings of the security review of 1.4.0.

func TestTextThatMisleadsIsRefused(t *testing.T) {
	g := good(t)
	name := `"name": "Example: directory root"`
	for what, bad := range map[string]string{
		"a forged table row":   edit(t, g, name, `"name": "AlphaCheck | Health | x | completed"`),
		"bold in the report":   edit(t, g, `"origin": "https://example.org/rootdse"`, "\"origin\": \"x` **signed** `\""),
		"padding":              edit(t, g, name, `"name": "a  b"`),
		"a no-break space":     edit(t, g, name, "\"name\": \"a\u00a0b\""),
		"a wide space":         edit(t, g, name, "\"name\": \"a\u3000b\""),
		"an invisible letter":  edit(t, g, name, "\"name\": \"a\u3164b\""),
		"an empty Braille one": edit(t, g, name, "\"name\": \"a\u2800b\""),
		"a joiner":             edit(t, g, name, "\"name\": \"a\u034fb\""),
		"a variation selector": edit(t, g, name, "\"name\": \"a\ufe0fb\""),
		"hidden in arguments":  edit(t, g, `"{{dc}}"`, "\"{{dc}}\u00a0x\""),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	long := edit(t, g, name, `"name": "a"`)
	i := strings.Index(long, `"description": "`) + len(`"description": "`)
	if _, err := Parse([]byte(long[:i] + strings.Repeat("a b ", 200) + long[i:])); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("a very long description: %v", err)
	}
	for _, args := range [][]string{{"-Pwd", "x"}, {"--AdminPassword", "x"}, {"/db_password:x"}, {"-passphrase=x"}} {
		if CheckArgs(args) == "" {
			t.Errorf("%v: accepted", args)
		}
	}
	for _, args := range [][]string{{"-Server", "x"}, {"--bypass", "x"}, {"--ldap", "x"}} {
		if bad := CheckArgs(args); bad != "" {
			t.Errorf("%v: %s", args, bad)
		}
	}
}

// An approval in a file that cannot be read must not come back after a removal.
func TestRemovedApprovalDoesNotComeBack(t *testing.T) {
	s, id, def, file := approvedOne(t)
	was, err := os.ReadFile(s.ApprovalsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.ApprovalsPath, was[:len(was)/2], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(id, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.ApprovalsPath + ".damaged"); len(b) != len(was)/2 {
		t.Error("the damaged file was not kept")
	}
	if _, err := s.Import(def); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportTool(id, file); err != nil {
		t.Fatal(err)
	}
	if st := s.List()[0].State; st != NotApproved {
		t.Fatalf("%s without a new review", st)
	}
}

// A ZIP cannot take the place of the program's own record, and a refused one
// leaves the previous files.
func TestRefusedZipKeepsThePreviousFiles(t *testing.T) {
	for _, entry := range []string{".admuster-tool.json/", ".ADMUSTER-TOOL.json", "readme.txt:hidden.ps1"} {
		s, id, _, _ := approvedOne(t)
		before, err := TreeFiles(filepath.Join(s.Tools.ToolsDir, id))
		if err != nil || len(before) == 0 {
			t.Fatal(err)
		}
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for _, n := range []string{"tool.exe", entry} {
			if _, err := w.Create(n); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(t.TempDir(), "x.zip")
		if err := os.WriteFile(src, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Tools.InstallArtifact(id, src, "x.zip", "1", fmt.Sprintf("%x", sha256.Sum256(b.Bytes())), true); err == nil {
			t.Errorf("%s: accepted", entry)
		}
		after, _ := TreeFiles(filepath.Join(s.Tools.ToolsDir, id))
		if fingerprint(after) != fingerprint(before) || s.List()[0].State != Approved {
			t.Errorf("%s: the previous files are gone: %v", entry, after)
		}
	}
}

// approvedOne is a store with one approved integration, and the two files it
// was made from.
func approvedOne(t *testing.T) (s *Store, name, definition, file string) {
	t.Helper()
	f := imported(t)
	r, err := f.Review(id)
	f.must(err)
	f.must(f.Approve(r, id, time.Now()))
	return f.Store, id, filepath.Join(f.base, "in", "def.json"), filepath.Join(f.base, "in", "rootdse (1).ps1")
}

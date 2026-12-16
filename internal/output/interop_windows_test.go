//go:build windows

package output

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/psenv"
)

// Interoperability tests against INDEPENDENT extractors, using synthetic data
// only. They prove the archive formats work outside the orchestrator's own
// reader.

func syntheticTree(t *testing.T) (string, map[string]string) {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"summary.md":                    "# Synthetic summary\n\nàèìòù — UTF-8 check\n",
		"SHA256SUMS.txt":                "deadbeef  summary.md\n",
		"tools/golf/inv/accounts.csv":   "SamAccountName,Enabled\nsynthetic.user,True\n",
		"tools/golf/inv/inv.stderr.log": "",
		"logs/execution.jsonl":          `{"level":"INFO","message":"synthetic"}` + "\n",
		"tools/x/Report_Società.html":   "<html><body>synthetic</body></html>",
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, files
}

// diffTree compares dir with files, every file in name order, and returns the
// ones that are missing and the ones whose content differs.
func diffTree(dir string, files map[string]string) (missing, differ []string) {
	for _, name := range slices.Sorted(maps.Keys(files)) {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		switch {
		case err != nil:
			missing = append(missing, name)
		case !bytes.Equal(got, []byte(files[name])):
			differ = append(differ, name)
		}
	}
	return missing, differ
}

// present lists the files under dir (relative, slash-separated, sorted).
func present(dir string) []string {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		out = append(out, "(listing stopped: "+err.Error()+")")
	}
	slices.Sort(out)
	return out
}

// compareTree reports every missing or differing file, not only the first,
// with the files actually present. note is added to the failure message.
func compareTree(t *testing.T, dir string, files map[string]string, note string) {
	t.Helper()
	missing, differ := diffTree(dir, files)
	if len(missing)+len(differ) > 0 {
		t.Fatalf("extraction into %s: %d of %d files missing %q, %d differ %q; present (%d): %q%s",
			dir, len(missing), len(files), missing, len(differ), differ, len(present(dir)), present(dir), note)
	}
}

// powershell runs Windows PowerShell with the environment the product gives it.
func powershell(t *testing.T, timeout time.Duration, script string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = psenv.Environ()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func psq(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func mkdir(t *testing.T, name string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

// shellExtract copies the content of zipPath into dest with the component
// Explorer uses for ZIP files (zipfldr, through Shell.Application), with no
// UI. The copy runs asynchronously inside the PowerShell process, so the script
// waits until want files are there; after 20 s it fails with the count.
func shellExtract(t *testing.T, zipPath, dest string, want int) error {
	t.Helper()
	script := `$ErrorActionPreference='Stop'
$sh = New-Object -ComObject Shell.Application
$src = $sh.NameSpace(` + psq(zipPath) + `)
$dst = $sh.NameSpace(` + psq(dest) + `)
if ($src -eq $null -or $dst -eq $null) { throw 'namespace not available' }
$dst.CopyHere($src.Items(), 4 + 16 + 512 + 1024)
$want = ` + itoa(want) + `
$n = 0
for ($i = 0; $i -lt 100; $i++) {
  $n = @(Get-ChildItem -Recurse -File -LiteralPath ` + psq(dest) + `).Count
  if ($n -ge $want) { break }
  Start-Sleep -Milliseconds 200
}
Start-Sleep -Milliseconds 500
if ($n -lt $want) { throw ('after 20 s ' + $n + ' of ' + $want + ' files are present') }
'ok'`
	out, err := powershell(t, 90*time.Second, script)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// The standard archive must extract with Expand-Archive, built into Windows
// PowerShell 5.1. This test always runs.
func TestStandardZipExtractsWithExpandArchive(t *testing.T) {
	root, files := syntheticTree(t)
	zipPath := filepath.Join(t.TempDir(), "campaign.zip")
	res, err := CreateArchive(root, zipPath, "")
	if err != nil || !res.Verified || res.Encrypted {
		t.Fatalf("create: err=%v res=%+v", err, res)
	}
	expOut := filepath.Join(t.TempDir(), "expand")
	script := "$ErrorActionPreference='Stop'\n" +
		"'Expand-Archive from: ' + (Get-Command Expand-Archive).Module.Path\n" +
		"Expand-Archive -LiteralPath " + psq(zipPath) + " -DestinationPath " + psq(expOut) + " -Force"
	out, err := powershell(t, 60*time.Second, script)
	if err != nil {
		t.Fatalf("Expand-Archive failed: %v\n%s", err, out)
	}
	compareTree(t, expOut, files, "\nPowerShell output:\n"+out)
}

// The standard archive must extract with the shell component Windows Explorer
// uses. Its name is kept from when it also ran Expand-Archive, because the
// Windows check script of version 1.2.1 looks it up. A control comes first: the
// same copy of a ZIP that Windows itself made (Compress-Archive). Only when the control fails is the test skipped: the
// session has no working Explorer zip handler, so nothing can be judged here.
// When the control works, the product's archive must extract completely.
func TestStandardZipExtractsWithWindowsNativeTools(t *testing.T) {
	ctlRoot := t.TempDir()
	ctl := map[string]string{"a.txt": "control a\n", "sub/b.txt": "control b\n"}
	for name, body := range ctl {
		p := filepath.Join(ctlRoot, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctlZip := filepath.Join(t.TempDir(), "control.zip")
	if out, err := powershell(t, 60*time.Second, "$ErrorActionPreference='Stop'; Compress-Archive -Path "+psq(filepath.Join(ctlRoot, "*"))+" -DestinationPath "+psq(ctlZip)); err != nil {
		t.Fatalf("control could not be prepared: Compress-Archive failed: %v\n%s", err, out)
	}
	ctlOut := mkdir(t, "control")
	ctlErr := shellExtract(t, ctlZip, ctlOut, len(ctl))
	if missing, differ := diffTree(ctlOut, ctl); ctlErr != nil || len(missing)+len(differ) > 0 {
		t.Skipf("Explorer's zip handler does not work in this session: it did not extract a ZIP made by Windows itself "+
			"(Compress-Archive): %v; missing %q, differ %q, present %q. This half needs a Windows that allows it.",
			ctlErr, missing, differ, present(ctlOut))
	}

	root, files := syntheticTree(t)
	zipPath := filepath.Join(t.TempDir(), "campaign.zip")
	res, err := CreateArchive(root, zipPath, "")
	if err != nil || !res.Verified || res.Encrypted {
		t.Fatalf("create: err=%v res=%+v", err, res)
	}
	shellOut := mkdir(t, "shell")
	if err := shellExtract(t, zipPath, shellOut, len(files)); err != nil {
		t.Fatalf("Explorer's zip handler extracted the Windows-made control but not the product's archive: %v; present: %q", err, present(shellOut))
	}
	compareTree(t, shellOut, files, "")
}

func find7z() string {
	if p, err := exec.LookPath("7z.exe"); err == nil {
		return p
	}
	for _, env := range []string{"ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"} {
		if base := os.Getenv(env); base != "" {
			p := filepath.Join(base, "7-Zip", "7z.exe")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

// The optional AES-256 archive must be readable by an independent AES-capable
// extractor (7-Zip), and must reject a wrong password. Skipped when 7-Zip is
// not installed (it is not a runtime dependency of the orchestrator).
func TestAESArchiveInteropWith7Zip(t *testing.T) {
	sz := find7z()
	if sz == "" {
		t.Skip("7-Zip not installed on this host; AES interop not testable here")
	}
	root, files := syntheticTree(t)
	zipPath := filepath.Join(t.TempDir(), "campaign.aes256.zip")
	const pw = "Synthetic-Archive-Pass-42!"
	res, err := CreateArchive(root, zipPath, pw)
	if err != nil || !res.Verified || !res.Encrypted {
		t.Fatalf("create: err=%v res=%+v", err, res)
	}

	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, sz, args...).CombinedOutput()
		return string(out), err
	}
	// Technical listing must report AES-256.
	if out, err := run("l", "-slt", "-p"+pw, zipPath); err != nil || !strings.Contains(out, "AES-256") {
		t.Fatalf("7z listing does not report AES-256: %v\n%s", err, out)
	}
	if out, err := run("t", "-p"+pw, zipPath); err != nil {
		t.Fatalf("7z integrity test failed: %v\n%s", err, out)
	}
	dest := filepath.Join(t.TempDir(), "x")
	if out, err := run("x", "-y", "-p"+pw, "-o"+dest, zipPath); err != nil {
		t.Fatalf("7z extract failed: %v\n%s", err, out)
	}
	compareTree(t, dest, files, " (7-Zip)")

	if _, err := run("t", "-pWrong-Synthetic-Pass", zipPath); err == nil {
		t.Fatal("7z accepted a wrong password")
	}
}

// Our own verification must fail on a wrong password / tampered archive, so
// "verified" is meaningful for encrypted archives.
func TestAESVerifyRejectsWrongPasswordAndTampering(t *testing.T) {
	root, _ := syntheticTree(t)
	zipPath := filepath.Join(t.TempDir(), "c.aes256.zip")
	if _, err := CreateArchive(root, zipPath, "Synthetic-Pass-1"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := verifyZip(zipPath, "Synthetic-Pass-2"); ok {
		t.Fatal("verification passed with a wrong password")
	}
	b, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte inside the first entry's encrypted payload (after the local
	// header, name and extra fields) to simulate corruption.
	b[200] ^= 0xFF
	tampered := filepath.Join(t.TempDir(), "t.zip")
	if err := os.WriteFile(tampered, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, _ := verifyZip(tampered, "Synthetic-Pass-1"); ok {
		t.Fatal("verification passed on a tampered archive")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

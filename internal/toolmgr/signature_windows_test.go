package toolmgr

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/protection"
	"github.com/x0n1-nh/admuster/internal/psenv"
)

// The signature check is WinVerifyTrust, offline. These tests compare it with
// what Windows PowerShell's Get-AuthenticodeSignature says about the same file,
// on real files.

func withTrustCall(t *testing.T, limit time.Duration, call func(string, trustSetting) (trustAnswer, error)) {
	t.Helper()
	oldCall, oldLimit := trustCall, sigLimit
	trustCall, sigLimit = call, limit
	t.Cleanup(func() { trustCall, sigLimit = oldCall, oldLimit })
}

// windowsReading is Get-AuthenticodeSignature's status and signer subject.
func windowsReading(t *testing.T, path string) (status, subject string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	t.Setenv("ADMUSTER_AUDIT_FILE", path)
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$s = Get-AuthenticodeSignature -LiteralPath $env:ADMUSTER_AUDIT_FILE; $n = ''; "+
			"if ($s.SignerCertificate) { $n = $s.SignerCertificate.Subject }; "+
			"Write-Output (\"{0}|{1}\" -f $s.Status, $n)")
	cmd.Env = psenv.Environ()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("Windows reading of %s failed: %v", path, err)
	}
	status, subject, _ = strings.Cut(strings.TrimSpace(string(out)), "|")
	return status, subject
}

// embeddedSigner is the subject of the signature inside the file, as .NET
// reads it (X509Certificate.CreateFromSignedFile), or "" when the file carries
// none. Get-AuthenticodeSignature may report a catalog signature instead of
// the embedded one; the product reads only the embedded one, so the signer is
// compared with this.
func embeddedSigner(t *testing.T, path string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	t.Setenv("ADMUSTER_AUDIT_FILE", path)
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"try { [System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($env:ADMUSTER_AUDIT_FILE).Subject } "+
			"catch { Write-Output '' }")
	cmd.Env = psenv.Environ()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("embedded signer of %s: %v", path, err)
	}
	return strings.TrimSpace(string(out))
}

// signedFiles are files with an embedded signature on any test machine: curl.exe
// (Microsoft) and the Go toolchain's go.exe (another publisher), when present.
func signedFiles(t *testing.T) []string {
	files := []string{signedSystemFile()}
	if goExe, err := exec.LookPath("go.exe"); err == nil {
		files = append(files, goExe)
	}
	return files
}

func TestSignatureValidOfflineMatchesWindows(t *testing.T) {
	judged := 0
	for _, path := range signedFiles(t) {
		wantStatus, winSigner := windowsReading(t, path)
		wantSigner := embeddedSigner(t, path)
		begin := time.Now()
		status, signer, note := CheckAuthenticode(path)
		took := time.Since(begin)
		t.Logf("%s: product %q %q (%s) in %s; Windows %q %q; embedded signature %q", path, status, signer, note, took, wantStatus, winSigner, wantSigner)
		if wantStatus != "Valid" || wantSigner == "" {
			// Not valid for Windows, or valid only through a catalog: the
			// product, which reads the embedded signature, must not say Valid.
			if status == "Valid" {
				t.Errorf("%s: product Valid, Windows %q, embedded signature %q", path, wantStatus, wantSigner)
			}
			continue
		}
		judged++
		if status != "Valid" || signer != wantSigner {
			t.Errorf("%s: product %q %q, embedded signature %q (Windows %q %q)", path, status, signer, wantSigner, wantStatus, winSigner)
		}
		if !strings.HasPrefix(note, "verified offline; ") {
			t.Errorf("%s: note %q", path, note)
		}
		if took > 5*time.Second {
			t.Errorf("%s: the check took %s, far from offline speed", path, took)
		}
	}
	if judged == 0 {
		t.Skip("no file Windows reads as Valid on this computer")
	}
}

// A signed file with one byte changed, an unsigned program, and a file that is
// not a program are never Valid, and read as Windows reads them.
func TestSignatureNotValidOffline(t *testing.T) {
	signed, err := os.ReadFile(signedSystemFile())
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	tampered := append([]byte(nil), signed...)
	tampered[len(tampered)/3] ^= 0xff
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, want string
		data       []byte
	}{
		{"tampered.exe", "HashMismatch", tampered},
		{"unsigned.exe", "NotSigned", unsigned},
		{"not-a-program.exe", "UnknownError", []byte("MZ-example")},
		{"empty.exe", "UnknownError", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(dir, c.name)
			if err := os.WriteFile(p, c.data, 0o644); err != nil {
				t.Fatal(err)
			}
			winStatus, _ := windowsReading(t, p)
			status, signer, note := CheckAuthenticode(p)
			t.Logf("product %q %q (%s); Windows %q", status, signer, note, winStatus)
			if status == "Valid" || status == "Unavailable" {
				t.Fatalf("product %q", status)
			}
			if c.want != "" && (status != c.want || winStatus != c.want) {
				t.Errorf("product %q, Windows %q, want %q", status, winStatus, c.want)
			}
		})
	}
}

// The time limit is a backstop: a check that does not answer is stopped near
// it and recorded with its reason; one that cannot run says why.
func TestSignatureBackstopRecordsTheReason(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	withTrustCall(t, 300*time.Millisecond, func(string, trustSetting) (trustAnswer, error) {
		<-release
		return trustAnswer{Code: 0}, nil
	})
	begin := time.Now()
	status, signer, reason := CheckAuthenticode(signedSystemFile())
	took := time.Since(begin)
	t.Logf("%s %q %s (%s)", status, signer, reason, took)
	if status != "Unavailable" || signer != "" || took > 2*time.Second {
		t.Errorf("blocked check: %q %q after %s", status, signer, took)
	}
	for _, w := range []string{"no answer within the time limit", "time limit 300ms", "time limit fired: yes", "console input: ", "Windows session: "} {
		if !strings.Contains(reason, w) {
			t.Errorf("reason lacks %q", w)
		}
	}
	withTrustCall(t, 20*time.Second, func(string, trustSetting) (trustAnswer, error) {
		return trustAnswer{}, errors.New("synthetic failure")
	})
	status, _, reason = CheckAuthenticode(signedSystemFile())
	if status != "Unavailable" || !strings.Contains(reason, "could not run: synthetic failure") {
		t.Errorf("failed check: %q %q", status, reason)
	}
}

// The libraries come from the system folder, whatever lies next to the program.
func TestSignatureLibrariesFromSystemFolder(t *testing.T) {
	if err := loadTrust(); err != nil {
		t.Fatal(err)
	}
	sys := strings.ToLower(filepath.Join(os.Getenv("SystemRoot"), "System32"))
	for name, path := range trustLibPaths() {
		t.Logf("%s: %s", name, path)
		if !strings.HasPrefix(strings.ToLower(path), sys+`\`) {
			t.Errorf("%s loaded from %s", name, path)
		}
	}
	if len(trustLibPaths()) != 2 {
		t.Errorf("libraries %v", trustLibPaths())
	}
}

// The real check, as the product runs it, in the session the test runs in: the
// line logged is the evidence of what this session records.
func TestSignatureCheckRealInThisSession(t *testing.T) {
	path := signedSystemFile()
	if _, err := os.Stat(path); err != nil {
		t.Skip("no curl.exe in System32: " + err.Error())
	}
	begin := time.Now()
	status, signer, reason := CheckAuthenticode(path)
	t.Logf("real check of %s in this session: status %q, signer %q, note %q, %s", path, status, signer, reason, time.Since(begin))
	t.Logf("this session: Windows session %s, console input %s", orUnknown(sessionID()), yesNo(protection.StdinIsConsole()))
	if status == "Unavailable" {
		t.Errorf("no verdict: %s", reason)
	}
}

// The note is kept in the tool's record (.admuster-tool.json), next to the verdict:
// the reason when there is no verdict, the offline statement for Valid, and
// nothing for an unsigned file.
func TestImportKeepsTheSignatureReason(t *testing.T) {
	for _, c := range []struct {
		name, status, note string
		call               func(string, trustSetting) (trustAnswer, error)
	}{
		{"no verdict", "Unavailable", "could not run", func(string, trustSetting) (trustAnswer, error) {
			return trustAnswer{}, errors.New("synthetic failure")
		}},
		{"unsigned", "NotSigned", "", func(string, trustSetting) (trustAnswer, error) {
			return trustAnswer{Code: 0x800B0100}, nil
		}},
		{"valid", "Valid", "verified offline", func(string, trustSetting) (trustAnswer, error) {
			return trustAnswer{Code: 0, Signer: "CN=Example", HaveChain: true}, nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			withTrustCall(t, 20*time.Second, c.call)
			tmp := t.TempDir()
			src := filepath.Join(tmp, "Example.exe")
			os.WriteFile(src, []byte("MZ-example"), 0o644)
			m := New(filepath.Join(tmp, "tools"), filepath.Join(tmp, "cache"), true, nil)
			def := &model.ToolDef{ID: "example", Executable: "Example.exe", Source: model.Source{Type: model.SourceManual}}
			if _, err := m.ImportPortable(def, src, "1"); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(tmp, "tools", "example", metaFile))
			if err != nil {
				t.Fatal(err)
			}
			var rec map[string]any
			if err := json.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			if rec["signature"] != c.status {
				t.Errorf("signature %v, want %s", rec["signature"], c.status)
			}
			note, has := rec["signature_note"].(string)
			if has != (c.note != "") || !strings.Contains(note, c.note) {
				t.Errorf("signature_note %q (present %v), want %q", note, has, c.note)
			}
			t.Logf("%s", raw)
		})
	}
}

// Every call the product makes for a real file is cache-only: Windows may not
// fetch a revocation list or a certificate from the network for it.
func TestSignatureEveryCallIsCacheOnly(t *testing.T) {
	var seen []trustSetting
	real := trustCall
	withTrustCall(t, 20*time.Second, func(p string, s trustSetting) (trustAnswer, error) {
		seen = append(seen, s)
		return real(p, s)
	})
	status, _, note := CheckAuthenticode(signedSystemFile())
	t.Logf("%s (%s) after %d calls: %+v", status, note, len(seen), seen)
	if len(seen) == 0 {
		t.Fatal("no call of WinVerifyTrust")
	}
	for i, s := range seen {
		if s.ProvFlags&wtdCacheOnlyURLRetrieval == 0 {
			t.Errorf("call %d may go online: %+v", i+1, s)
		}
	}
}

// A program signed with a certificate no root vouches for (self-signed) is
// never Valid, and reads as Windows reads it.
func TestSignatureSelfSignedNotValid(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "self-signed.exe")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	t.Setenv("ADMUSTER_AUDIT_FILE", p)
	sign := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		// The key lives in memory only: nothing is written to a certificate store.
		"$ErrorActionPreference = 'Stop'; $x = 'System.Security.Cryptography'; "+
			"$rsa = New-Object \"$x.RSACng\" 2048; "+
			"$req = New-Object \"$x.X509Certificates.CertificateRequest\" ('CN=ADMuster test self-signed', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1); "+
			"$oids = New-Object \"$x.OidCollection\"; [void]$oids.Add((New-Object \"$x.Oid\" '1.3.6.1.5.5.7.3.3')); "+
			"$req.CertificateExtensions.Add((New-Object \"$x.X509Certificates.X509EnhancedKeyUsageExtension\" ($oids, $false))); "+
			"$c = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1)); "+
			"$s = Set-AuthenticodeSignature -LiteralPath $env:ADMUSTER_AUDIT_FILE -Certificate $c; Write-Output $s.Status $s.StatusMessage")
	sign.Env = psenv.Environ()
	out, err := sign.CombinedOutput()
	t.Logf("signing: %s", strings.TrimSpace(string(out)))
	if err != nil {
		t.Skipf("cannot sign on this computer: %v", err)
	}
	winStatus, winSigner := windowsReading(t, p)
	status, signer, note := CheckAuthenticode(p)
	t.Logf("product %q %q (%s); Windows %q %q", status, signer, note, winStatus, winSigner)
	if winSigner == "" {
		t.Fatalf("the copy carries no signature for Windows either (%q)", winStatus)
	}
	if status == "Valid" || winStatus == "Valid" {
		t.Fatalf("product %q, Windows %q", status, winStatus)
	}
	if status != winStatus || signer != winSigner {
		t.Errorf("product %q %q, Windows %q %q", status, signer, winStatus, winSigner)
	}
}

package toolmgr

import (
	"errors"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The signature check asks Windows (WinVerifyTrust) itself, offline. These tests
// pin the parts that decide the recorded result and need no Windows.

// Only Windows' "no error" answer is a valid signature. Every other answer,
// known or not, is something else.
func TestTrustStatusOnlyZeroIsValid(t *testing.T) {
	// Get-AuthenticodeSignature's words (GetSignatureStatusFromWin32Error):
	// any other answer is UnknownError, with the code in the note.
	want := map[uint32]string{
		0x00000000: "Valid",
		0x800B0100: "NotSigned",              // TRUST_E_NOSIGNATURE
		0x80096010: "HashMismatch",           // TRUST_E_BAD_DIGEST
		0x8009200D: "HashMismatch",           // CRYPT_E_BAD_MSG
		0x800B0001: "NotSupportedFileFormat", // TRUST_E_PROVIDER_UNKNOWN
		0x80090008: "Incompatible",           // NTE_BAD_ALGID
		0x800B0111: "NotTrusted",             // TRUST_E_EXPLICIT_DISTRUST
		0x800B0003: "UnknownError",           // TRUST_E_SUBJECT_FORM_UNKNOWN
		0x800B0109: "UnknownError",           // CERT_E_UNTRUSTEDROOT
		0x800B010A: "UnknownError",           // CERT_E_CHAINING
		0x800B0101: "UnknownError",           // CERT_E_EXPIRED
		0x80092010: "UnknownError",           // CRYPT_E_REVOKED
		0x800B010C: "UnknownError",           // CERT_E_REVOKED
		0x800B010E: "UnknownError",           // CERT_E_REVOCATION_FAILURE
		0x80092013: "UnknownError",           // CRYPT_E_REVOCATION_OFFLINE
		0x80092012: "UnknownError",           // CRYPT_E_NO_REVOCATION_CHECK
		0x00000001: "UnknownError",
		0x80004005: "UnknownError", // E_FAIL
		0xFFFFFFFF: "UnknownError",
	}
	for code, w := range want {
		if got := trustStatus(code); got != w {
			t.Errorf("0x%08X: %q, want %q", code, got, w)
		}
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 100000; i++ {
		code := rng.Uint32()
		if code != 0 && trustStatus(code) == "Valid" {
			t.Fatalf("0x%08X read as Valid", code)
		}
	}
}

// Every call the check makes is cache-only: Windows never fetches a revocation
// list or a certificate from the network for it. The second call is made only
// when the first could not decide revocation, and it never turns a decided
// answer (revoked, tampered, unsigned) into another one.
func TestVerifyOfflineCallsAreCacheOnly(t *testing.T) {
	const undecided = certTrustRevocationStatusUnknown | certTrustIsOfflineRevocation
	cases := []struct {
		name     string
		first    trustAnswer
		calls    int
		status   string
		fallback bool
	}{
		{"valid", trustAnswer{Code: 0, HaveChain: true}, 1, "Valid", false},
		{"unsigned", trustAnswer{Code: 0x800B0100}, 1, "NotSigned", false},
		{"tampered", trustAnswer{Code: 0x80096010, HaveChain: true}, 1, "HashMismatch", false},
		{"revoked in the cache", trustAnswer{Code: 0x80092010, HaveChain: true, ChainErrors: certTrustIsRevoked}, 1, "UnknownError", false},
		{"untrusted root", trustAnswer{Code: 0x800B0109, HaveChain: true}, 1, "UnknownError", false},
		{"revocation offline", trustAnswer{Code: 0x80092013, HaveChain: true, ChainErrors: undecided}, 2, "Valid", true},
		{"revocation failure", trustAnswer{Code: 0x800B010E, HaveChain: true, ChainErrors: undecided}, 2, "Valid", true},
		{"no revocation check", trustAnswer{Code: 0x80092012, HaveChain: true, ChainErrors: certTrustRevocationStatusUnknown}, 2, "Valid", true},
		{"revocation failure, chain records a revoked certificate", trustAnswer{Code: 0x800B010E, HaveChain: true, ChainErrors: undecided | certTrustIsRevoked}, 1, "UnknownError", false},
		{"revocation failure, chain not readable", trustAnswer{Code: 0x800B010E}, 1, "UnknownError", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var seen []trustSetting
			r := verifyOffline(func(s trustSetting) (trustAnswer, error) {
				seen = append(seen, s)
				if len(seen) == 1 {
					return c.first, nil
				}
				return trustAnswer{Code: 0, Signer: "CN=Example", HaveChain: true}, nil
			})
			if len(seen) != c.calls {
				t.Fatalf("%d calls, want %d", len(seen), c.calls)
			}
			for i, s := range seen {
				if s.ProvFlags&wtdCacheOnlyURLRetrieval == 0 {
					t.Errorf("call %d may go online: provider flags 0x%X", i+1, s.ProvFlags)
				}
			}
			if seen[0].RevocationChecks != wtdRevokeWholeChain {
				t.Errorf("first call revocation 0x%X, want whole chain", seen[0].RevocationChecks)
			}
			if c.calls == 2 && (seen[1].RevocationChecks != wtdRevokeNone || seen[1].ProvFlags&wtdRevocationCheckNone == 0) {
				t.Errorf("second call %+v, want revocation off", seen[1])
			}
			if (r.Fallback != nil) != c.fallback {
				t.Errorf("fallback %v, want %v", r.Fallback != nil, c.fallback)
			}
			r.Done = true
			if status, _, _ := trustOutcome(r); status != c.status {
				t.Errorf("status %q, want %q", status, c.status)
			}
		})
	}
	// A second call that fails keeps the first call's verdict, never Valid, and says so.
	r := verifyOffline(func(s trustSetting) (trustAnswer, error) {
		if s.RevocationChecks == wtdRevokeWholeChain {
			return trustAnswer{Code: 0x80092013, HaveChain: true, ChainErrors: undecided}, nil
		}
		return trustAnswer{}, errors.New("second call failed")
	})
	r.Done = true
	if status, _, note := trustOutcome(r); status == "Valid" || !strings.Contains(note, "second call failed") {
		t.Errorf("a failed second call read as %q (%s)", status, note)
	}
}

// The note says whether revocation was checked, from what the chain records.
func TestTrustOutcomeNotes(t *testing.T) {
	const undecided = certTrustRevocationStatusUnknown | certTrustIsOfflineRevocation
	cases := []struct {
		name   string
		run    trustRun
		status string
		want   []string
		none   []string
	}{
		{"valid, revocation checked from data on this computer",
			trustRun{Done: true, First: trustAnswer{Code: 0, Signer: "CN=A", HaveChain: true, RevocationChecked: true}},
			"Valid", []string{"verified offline", "revocation checked against data on this computer"}, []string{"not checked"}},
		{"valid, no usable revocation data",
			trustRun{Done: true, First: trustAnswer{Code: 0, Signer: "CN=A", HaveChain: true, ChainErrors: undecided}},
			"Valid", []string{"verified offline", "revocation not checked: no usable revocation data on this computer", "does not fetch"}, nil},
		{"valid, revocation not asked for (policy)",
			trustRun{Done: true, First: trustAnswer{Code: 0, Signer: "CN=A", HaveChain: true}},
			"Valid", []string{"verified offline", "revocation not checked"}, []string{"checked against"}},
		{"valid, chain not readable",
			trustRun{Done: true, First: trustAnswer{Code: 0, Signer: "CN=A"}},
			"Valid", []string{"verified offline", "revocation status not known"}, nil},
		{"valid on the second call",
			trustRun{Done: true, First: trustAnswer{Code: 0x80092013, HaveChain: true, ChainErrors: undecided}, Fallback: &trustAnswer{Code: 0, Signer: "CN=A", HaveChain: true}},
			"Valid", []string{"verified offline", "revocation not checked", "0x80092013"}, nil},
		{"answer 0 with a revoked certificate in the chain",
			trustRun{Done: true, First: trustAnswer{Code: 0, Signer: "CN=A", HaveChain: true, ChainErrors: certTrustIsRevoked, RevocationChecked: true}},
			"NotTrusted", []string{"revoked"}, []string{"verified offline"}},
		{"untrusted chain names the answer",
			trustRun{Done: true, First: trustAnswer{Code: 0x800B010A, Signer: "CN=A"}},
			"UnknownError", []string{"0x800B010A", "CERT_E_CHAINING", "only on this computer"}, nil},
		{"tampered names the answer",
			trustRun{Done: true, First: trustAnswer{Code: 0x80096010}},
			"HashMismatch", []string{"0x80096010", "TRUST_E_BAD_DIGEST"}, nil},
		{"unknown answer",
			trustRun{Done: true, First: trustAnswer{Code: 0x80004005}, Limit: 20 * time.Second, Session: "2"},
			"UnknownError", []string{"WinVerifyTrust answered 0x80004005"}, nil},
		{"could not run",
			trustRun{Done: true, Err: errors.New("wintrust.dll: not found"), Limit: 20 * time.Second, Session: "0 (no desktop)"},
			"Unavailable", []string{"could not run", "wintrust.dll: not found", "time limit fired: no", "Windows session: 0 (no desktop)"}, nil},
		{"time limit",
			trustRun{TimedOut: true, Elapsed: 20*time.Second + 3*time.Millisecond, Limit: 20 * time.Second},
			"Unavailable", []string{"no answer within the time limit", "elapsed 20.003s", "time limit 20s", "time limit fired: yes", "Windows session: unknown"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, signer, note := trustOutcome(c.run)
			t.Logf("%s | %s | %s", status, signer, note)
			if status != c.status {
				t.Errorf("status %q, want %q", status, c.status)
			}
			for _, w := range c.want {
				if !strings.Contains(note, w) {
					t.Errorf("note lacks %q:\n%s", w, note)
				}
			}
			for _, w := range c.none {
				if strings.Contains(note, w) {
					t.Errorf("note has %q:\n%s", w, note)
				}
			}
			if strings.ContainsAny(note, "\r\n") {
				t.Errorf("note not on one line: %q", note)
			}
		})
	}
	if _, _, note := trustOutcome(trustRun{Done: true, First: trustAnswer{Code: 0x800B0100}}); note != "" {
		t.Errorf("an unsigned file has the note %q", note)
	}
	if _, signer, _ := trustOutcome(trustRun{TimedOut: true, First: trustAnswer{Code: 0, Signer: "CN=late"}}); signer != "" {
		t.Errorf("a check past its limit gave the signer %q", signer)
	}
}

// The time limit is a backstop: a check that does not answer is reported as
// such near the limit, and a late answer is never used.
func TestRunWithinLimit(t *testing.T) {
	r := runWithin(30*time.Millisecond, func() trustRun {
		time.Sleep(2 * time.Second)
		return trustRun{First: trustAnswer{Code: 0}}
	})
	if !r.TimedOut || r.Done || r.Elapsed > time.Second {
		t.Fatalf("blocked check: %+v", r)
	}
	if status, _, _ := trustOutcome(r); status != "Unavailable" {
		t.Errorf("blocked check read as %q", status)
	}
	r = runWithin(5*time.Second, func() trustRun { return trustRun{First: trustAnswer{Code: 0x800B0100}} })
	if r.TimedOut || !r.Done || r.Limit != 5*time.Second {
		t.Fatalf("quick check: %+v", r)
	}
	if status, _, _ := trustOutcome(r); status != "NotSigned" {
		t.Errorf("quick check read as %q", status)
	}
}

func TestOneLineKeepsAtMost400(t *testing.T) {
	if got := oneLine(strings.Repeat("x", 1000)); len(got) != 403 {
		t.Errorf("long text kept at %d characters", len(got))
	}
}

// Windows keeps pointers to WINTRUST_DATA and WINTRUST_FILE_INFO between the
// call that verifies and the call that releases: they must live where Go never
// moves them (the heap), not on a goroutine's stack. The compiler says where.
func TestWintrustStructsLiveOnTheHeap(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool: " + err.Error())
	}
	cmd := exec.Command(goTool, "build", "-gcflags=-m", ".")
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, name := range []string{"&wintrustFileInfo{", "&wintrustData{"} {
		found := false
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "authenticode_windows.go") || !strings.Contains(line, name) {
				continue
			}
			found = true
			if !strings.Contains(line, "escapes to heap") {
				t.Errorf("%s", line)
			}
		}
		if !found {
			t.Errorf("the compiler said nothing about %s (output cached without diagnostics?)", name)
		}
	}
}

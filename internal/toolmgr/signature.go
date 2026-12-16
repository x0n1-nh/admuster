package toolmgr

import (
	"fmt"
	"strings"
	"time"
)

// The signature check asks Windows itself (WinVerifyTrust, the function behind
// Get-AuthenticodeSignature) and never lets it fetch certificates or revocation
// data: every call is cache-only, so Windows uses only what is already on this
// computer. On a computer without internet the check is as quick as on one
// with it, and the verdict does not depend on reaching a certificate authority.
// What it gives up: a certificate revoked after this computer last stored its
// revocation data reads as not revoked; a chain that needs a certificate the
// computer does not have is not trusted. The note says whether revocation was
// checked.

// Values of WINTRUST_DATA (wintrust.h).
const (
	wtdRevokeNone            = 0x0
	wtdRevokeWholeChain      = 0x1
	wtdRevocationCheckNone   = 0x10
	wtdCacheOnlyURLRetrieval = 0x1000
)

// Bits of CERT_TRUST_STATUS.dwErrorStatus (wincrypt.h): revocation was not
// decided, because there was no data for it.
const (
	certTrustRevocationStatusUnknown = 0x40
	certTrustIsOfflineRevocation     = 0x01000000
	certTrustIsRevoked               = 0x4
)

// trustSetting is one call of WinVerifyTrust: the revocation it asks for and
// its provider flags.
type trustSetting struct {
	RevocationChecks uint32 // fdwRevocationChecks
	ProvFlags        uint32 // dwProvFlags
}

var (
	// trustFirst checks revocation of the whole chain, from cached data only.
	trustFirst = trustSetting{RevocationChecks: wtdRevokeWholeChain, ProvFlags: wtdCacheOnlyURLRetrieval}
	// trustWithoutRevocation is asked only when trustFirst could not decide
	// revocation: the same check of signature, file and chain, without revocation.
	trustWithoutRevocation = trustSetting{RevocationChecks: wtdRevokeNone, ProvFlags: wtdCacheOnlyURLRetrieval | wtdRevocationCheckNone}
)

// trustAnswer is what one call of WinVerifyTrust gave.
type trustAnswer struct {
	Code        uint32 // its return value; 0 is the only valid signature
	Signer      string // subject of the signing certificate, as .NET writes it
	HaveChain   bool   // the signer's certificate chain could be read
	ChainErrors uint32 // the chain's CERT_TRUST_STATUS.dwErrorStatus
	// RevocationChecked: every certificate of the chain below its root carries
	// a revocation result, and each says "not revoked".
	RevocationChecked bool
}

// trustRun is what one signature check produced, plus the session it ran in.
type trustRun struct {
	First       trustAnswer
	Fallback    *trustAnswer  // the call without revocation, when there was one
	FallbackErr error         // that call could not be made; the first answer stands
	Err         error         // the check could not be made (library, call)
	Done        bool          // the check answered within its time limit
	TimedOut    bool          // the time limit fired first
	Elapsed     time.Duration // from start to end of the check
	Limit       time.Duration // the time limit of the check
	Console     bool          // the program's input is a console somebody can type into
	Session     string        // the Windows session the program runs in ("0" has no desktop)
}

// trustCodes names the answers of WinVerifyTrust the notes write out. The
// status words are those of Get-AuthenticodeSignature
// (GetSignatureStatusFromWin32Error): 0 is Valid, a few answers have a word of
// their own, every other answer is UnknownError, with the answer in the note.
var trustCodes = map[uint32]struct{ name, status string }{
	0x800B0100: {"TRUST_E_NOSIGNATURE", "NotSigned"},
	0x80096010: {"TRUST_E_BAD_DIGEST", "HashMismatch"},
	0x8009200D: {"CRYPT_E_BAD_MSG", "HashMismatch"},
	0x800B0001: {"TRUST_E_PROVIDER_UNKNOWN", "NotSupportedFileFormat"},
	0x80090008: {"NTE_BAD_ALGID", "Incompatible"},
	0x800B0111: {"TRUST_E_EXPLICIT_DISTRUST", "NotTrusted"},
	0x800B0003: {"TRUST_E_SUBJECT_FORM_UNKNOWN", "UnknownError"},
	0x800B0109: {"CERT_E_UNTRUSTEDROOT", "UnknownError"},
	0x800B010A: {"CERT_E_CHAINING", "UnknownError"},
	0x800B0101: {"CERT_E_EXPIRED", "UnknownError"},
	0x800B0110: {"CERT_E_WRONG_USAGE", "UnknownError"},
	0x80092010: {"CRYPT_E_REVOKED", "UnknownError"},
	0x800B010C: {"CERT_E_REVOKED", "UnknownError"},
	0x800B0004: {"TRUST_E_SUBJECT_NOT_TRUSTED", "UnknownError"},
	0x80096019: {"TRUST_E_BASIC_CONSTRAINTS", "UnknownError"},
	0x80096004: {"TRUST_E_CERT_SIGNATURE", "UnknownError"},
	0x800B010E: {"CERT_E_REVOCATION_FAILURE", "UnknownError"},
	0x80092013: {"CRYPT_E_REVOCATION_OFFLINE", "UnknownError"},
	0x80092012: {"CRYPT_E_NO_REVOCATION_CHECK", "UnknownError"},
	0x80096001: {"TRUST_E_SYSTEM_ERROR", "UnknownError"},
}

// trustStatus is the status word for an answer of WinVerifyTrust.
func trustStatus(code uint32) string {
	if code == 0 {
		return "Valid"
	}
	if c, ok := trustCodes[code]; ok {
		return c.status
	}
	return "UnknownError"
}

// codeText is an answer as the notes write it: "0x800B010A (CERT_E_CHAINING)".
func codeText(code uint32) string {
	if c, ok := trustCodes[code]; ok {
		return fmt.Sprintf("0x%08X (%s)", code, c.name)
	}
	return fmt.Sprintf("0x%08X", code)
}

// revocationUndecided is an answer that says only that revocation could not be
// checked: no revocation data was cached, and the call may not go online.
func revocationUndecided(code uint32) bool {
	return code == 0x80092013 || code == 0x800B010E || code == 0x80092012
}

// fallbackAllowed: the first answer says only that revocation could not be
// decided, and its chain, which could be read, records no revoked certificate.
// The call without revocation checks everything else again; the one thing it
// cannot see is a revocation, so a chain that records one never gets it.
func fallbackAllowed(a trustAnswer) bool {
	return revocationUndecided(a.Code) && a.HaveChain && a.ChainErrors&certTrustIsRevoked == 0
}

// verifyOffline makes the check with call: trustFirst, and trustWithoutRevocation
// only when trustFirst could not decide revocation. Any other answer of the
// first call is final.
func verifyOffline(call func(trustSetting) (trustAnswer, error)) trustRun {
	first, err := call(trustFirst)
	r := trustRun{First: first, Err: err}
	if err != nil || !fallbackAllowed(first) {
		return r
	}
	second, err := call(trustWithoutRevocation)
	if err != nil {
		r.FallbackErr = err // the first answer stands: not valid
		return r
	}
	r.Fallback = &second
	return r
}

// runWithin runs check with a time limit. The limit is a backstop: the check
// fetches nothing from the network, so it answers well within it. Past the limit the run reads
// as timed out, and a late answer is dropped.
func runWithin(limit time.Duration, check func() trustRun) trustRun {
	done := make(chan trustRun, 1)
	begin := time.Now()
	go func() { done <- check() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	var r trustRun
	select {
	case r = <-done:
		r.Done = true
	case <-timer.C:
		r = trustRun{TimedOut: true}
	}
	r.Elapsed, r.Limit = time.Since(begin), limit
	return r
}

// trustOutcome turns a run into the recorded result. note is empty for an
// unsigned file; for a verdict that rests on the certificate chain it says the
// check was made offline and whether revocation was checked; without a verdict
// it says why, how long the check took against its limit, and the session.
func trustOutcome(r trustRun) (status, signer, note string) {
	where := fmt.Sprintf("elapsed %s, time limit %s, time limit fired: %s, console input: %s, Windows session: %s",
		r.Elapsed.Round(time.Millisecond), r.Limit, yesNo(r.TimedOut), yesNo(r.Console), orUnknown(r.Session))
	if !r.Done || r.TimedOut {
		return "Unavailable", "", "the signature check (WinVerifyTrust, offline) gave no answer within the time limit; " + where
	}
	if r.Err != nil {
		return "Unavailable", "", "the signature check (WinVerifyTrust, offline) could not run: " + errText(r.Err) + "; " + where
	}
	a := r.First
	if r.Fallback != nil {
		a = *r.Fallback
	}
	status, signer = trustStatus(a.Code), a.Signer
	offline := "; checked offline: certificates and revocation data are looked for only on this computer"
	if r.FallbackErr != nil {
		offline += "; the second call, without revocation, could not be made: " + errText(r.FallbackErr)
	}
	switch {
	case status == "NotSigned":
		return status, signer, ""
	case status == "Valid" && a.HaveChain && a.ChainErrors&certTrustIsRevoked != 0:
		return "NotTrusted", signer, "WinVerifyTrust answered valid, but the certificate chain records a revoked certificate" + offline
	case status == "Valid":
		return status, signer, "verified offline; " + revocationText(r, a)
	}
	return status, signer, "WinVerifyTrust answered " + codeText(a.Code) + offline
}

// revocationText says whether a valid answer included revocation, from what
// the chain records.
func revocationText(r trustRun, a trustAnswer) string {
	const noData = "revocation not checked: no usable revocation data on this computer, and the check does not fetch any from the network"
	switch {
	case r.Fallback != nil:
		return noData + " (first answer " + codeText(r.First.Code) + ")"
	case !a.HaveChain:
		return "revocation status not known: the certificate chain could not be read"
	case a.RevocationChecked:
		return "revocation checked against data on this computer (the check does not fetch any from the network)"
	case a.ChainErrors&(certTrustRevocationStatusUnknown|certTrustIsOfflineRevocation) != 0:
		return noData
	}
	return "revocation not checked: Windows did not check it for this chain (its policy on this computer)"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func errText(err error) string {
	if err == nil {
		return "no error text"
	}
	return oneLine(err.Error())
}

// oneLine puts s on one line and keeps at most 400 characters of it.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "(none)"
	}
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "..."
	}
	return s
}

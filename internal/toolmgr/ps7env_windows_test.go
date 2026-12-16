//go:build windows

package toolmgr

import (
	"testing"

	"github.com/x0n1-nh/admuster/internal/psenv/psenvtest"
)

// Started from a PowerShell 7 window, the signature check must still answer:
// with the inherited module path Windows PowerShell cannot load
// Get-AuthenticodeSignature and the status would read "Unavailable". The test
// sets that path itself, so the condition holds whatever shell starts it.
func TestPS7ModulePathSignatureCheckStillAnswers(t *testing.T) {
	path := signedSystemFile()
	ref := referenceSignature(t, path)
	psenvtest.SetPowerShell7ModulePath(t)
	if got, _ := VerifyAuthenticode(path); got != ref || got == "Unavailable" {
		t.Fatalf("under a PowerShell 7 module path the product says %q, Windows says %q", got, ref)
	}
}

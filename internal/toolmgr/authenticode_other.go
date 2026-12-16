//go:build !windows

package toolmgr

// VerifyAuthenticode needs Windows. Elsewhere, where the program does not run,
// this keeps the package buildable so its other parts can be tested.
func VerifyAuthenticode(string) (status string, signer string) { return "Unavailable", "" }

// CheckAuthenticode: see the Windows version.
func CheckAuthenticode(string) (status, signer, reason string) {
	return "Unavailable", "", "the signature check needs Windows"
}

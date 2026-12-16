//go:build windows

package privilege

import (
	"fmt"
	"syscall"
	"unsafe"
)

const tokenElevationClass = 20 // TokenElevation

var procGetTokenInformation = syscall.NewLazyDLL("advapi32.dll").NewProc("GetTokenInformation")

// tokenElevation reads the elevation flag of the process token: the same answer
// Windows uses for UAC. A failure is returned, never turned into "not elevated".
func tokenElevation() (bool, error) {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return false, err
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &tok); err != nil {
		return false, fmt.Errorf("open process token: %w", err)
	}
	defer tok.Close()
	var elevated, n uint32
	r, _, callErr := procGetTokenInformation.Call(uintptr(tok), tokenElevationClass,
		uintptr(unsafe.Pointer(&elevated)), unsafe.Sizeof(elevated), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return false, fmt.Errorf("read token elevation: %w", callErr)
	}
	return elevated != 0, nil
}

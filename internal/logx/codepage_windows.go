//go:build windows

package logx

import (
	"syscall"
	"unsafe"
)

var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	procGetOEMCP   = kernel32.NewProc("GetOEMCP")
	procGetACP     = kernel32.NewProc("GetACP")
	procWideToByte = kernel32.NewProc("WideCharToMultiByte")
)

// codePages returns the machine's OEM and ANSI code pages: the encodings a
// console program uses when it writes accented letters to a redirected file.
func codePages() []uint32 {
	var out []uint32
	for _, p := range []*syscall.LazyProc{procGetOEMCP, procGetACP} {
		if cp, _, _ := p.Call(); cp != 0 {
			out = append(out, uint32(cp))
		}
	}
	return out
}

// encodeCodePage converts s to the given code page. ok is false when a
// character has no representation there (the form would not match real output).
func encodeCodePage(cp uint32, s string) ([]byte, bool) {
	w, err := syscall.UTF16FromString(s)
	if err != nil || len(w) < 2 {
		return nil, false
	}
	var used int32
	n, _, _ := procWideToByte.Call(uintptr(cp), 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)-1), 0, 0, 0, uintptr(unsafe.Pointer(&used)))
	if n == 0 || used != 0 {
		return nil, false
	}
	buf := make([]byte, n)
	n2, _, _ := procWideToByte.Call(uintptr(cp), 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)-1), uintptr(unsafe.Pointer(&buf[0])), n, 0, uintptr(unsafe.Pointer(&used)))
	if n2 == 0 || used != 0 {
		return nil, false
	}
	return buf, true
}

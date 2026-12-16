//go:build !windows

package logx

// codePages lists the extra single-byte code pages a console program may use.
// Only Windows has any.
func codePages() []uint32 { return nil }

func encodeCodePage(cp uint32, s string) ([]byte, bool) { return nil, false }

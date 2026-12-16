package console

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const enableEchoInput = 0x0004

// ReadPasswordFrom reads a line from the shared reader with console echo
// disabled, so secrets are not displayed. The value lives in memory only.
// If the console mode cannot be changed (redirected stdin), it falls back to a
// normal echoed read.
func ReadPasswordFrom(r *bufio.Reader, prompt string) (string, error) {
	fmt.Fprint(os.Stdout, prompt)
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	restored := false
	if procGetConsoleMode.Find() == nil {
		if rc, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode))); rc != 0 {
			procSetConsoleMode.Call(uintptr(h), uintptr(mode&^enableEchoInput))
			restored = true
		}
	}
	line, err := r.ReadString('\n')
	if restored {
		procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	}
	fmt.Fprintln(os.Stdout)
	return strings.TrimRight(line, "\r\n"), err
}

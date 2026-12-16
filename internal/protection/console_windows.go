package protection

import (
	"os"
	"syscall"
)

// StdinIsConsole reports whether input comes from a console somebody can type
// into. A pipe, a file and NUL are not.
func StdinIsConsole() bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(os.Stdin.Fd()), &mode) == nil
}

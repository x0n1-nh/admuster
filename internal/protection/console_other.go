//go:build !windows

package protection

import "os"

// StdinIsConsole is only meaningful on Windows, the supported platform; this
// keeps the package buildable and testable elsewhere.
func StdinIsConsole() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

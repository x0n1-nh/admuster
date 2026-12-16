// Package psenv builds the environment of a Windows PowerShell child process.
//
// A PowerShell 7 window gives its children a PSModulePath that puts PowerShell
// 7's own modules first. Windows PowerShell 5.1 started with that path finds
// PowerShell 7's Microsoft.PowerShell.Security first, cannot load it, and
// then fails on ConvertTo-SecureString, Get-AuthenticodeSignature and the other
// commands of that module. Without PSModulePath in its environment, Windows
// PowerShell builds its own from the machine and user settings, as it does
// when started from Explorer.
//
// Every Windows PowerShell child of this program takes its environment from
// Environ. Nothing else in the environment is changed.
package psenv

import (
	"os"
	"strings"
)

// Environ returns this process's environment without PSModulePath, followed by
// extra ("NAME=value" entries).
func Environ(extra ...string) []string {
	return append(WithoutModulePath(os.Environ()), extra...)
}

// WithoutModulePath returns env without any PSModulePath entry, whatever its
// letter case (Windows treats environment names case-insensitively).
func WithoutModulePath(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); !strings.EqualFold(name, "PSModulePath") {
			out = append(out, kv)
		}
	}
	return out
}

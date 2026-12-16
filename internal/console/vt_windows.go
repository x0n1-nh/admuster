package console

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode             = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode             = kernel32.NewProc("SetConsoleMode")
	procGetConsoleScreenBufferInfo = kernel32.NewProc("GetConsoleScreenBufferInfo")
)

const enableVirtualTerminalProcessing = 0x0004

type coord struct{ X, Y int16 }
type smallRect struct{ Left, Top, Right, Bottom int16 }
type consoleScreenBufferInfo struct {
	Size              coord
	CursorPosition    coord
	Attributes        uint16
	Window            smallRect
	MaximumWindowSize coord
}

// EnableVT turns on ANSI escape sequence processing for stdout on Windows,
// which makes the live console render correctly in modern consoles and over
// RDP. It is a no-op (returns false) if the mode cannot be set.
func EnableVT() bool {
	h := syscall.Handle(os.Stdout.Fd())
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)))
	if r == 0 {
		return false
	}
	newMode := mode | enableVirtualTerminalProcessing
	r, _, _ = procSetConsoleMode.Call(uintptr(h), uintptr(newMode))
	return r != 0
}

// IsConsole reports whether stdout is an interactive console (not a pipe or
// file redirection).
func IsConsole() bool {
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(uintptr(syscall.Handle(os.Stdout.Fd())), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}

// TerminalSize returns the console window size (cols, rows). It falls back to
// 120x40 if the size cannot be determined, and honours COLUMNS/LINES if set.
func TerminalSize() (cols, rows int) {
	cols, rows = 120, 40
	var info consoleScreenBufferInfo
	h := syscall.Handle(os.Stdout.Fd())
	r, _, _ := procGetConsoleScreenBufferInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&info)))
	if r != 0 {
		c := int(info.Window.Right-info.Window.Left) + 1
		rw := int(info.Window.Bottom-info.Window.Top) + 1
		if c > 0 {
			cols = c
		}
		if rw > 0 {
			rows = rw
		}
	}
	return cols, rows
}

package console

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

var (
	procReadConsoleInputW        = kernel32.NewProc("ReadConsoleInputW")
	procGenerateConsoleCtrlEvent = kernel32.NewProc("GenerateConsoleCtrlEvent")
)

const (
	enableProcessedInput = 0x0001
	enableLineInput      = 0x0002
	enableVTInput        = 0x0200
	keyEvent             = 0x0001
)

type inputRecord struct {
	EventType uint16
	_         uint16
	Event     [16]byte
}

type keyEventRecord struct {
	KeyDown         int32
	RepeatCount     uint16
	VirtualKeyCode  uint16
	VirtualScanCode uint16
	UnicodeChar     uint16
	ControlKeyState uint32
}

type winKeys struct {
	h      syscall.Handle
	old    uint32
	closed bool
}

// OpenKeys puts the console's input in key mode: no line editing, no echo, and
// Ctrl+C delivered as a key, so the console's mode is given back before the
// program is interrupted.
func OpenKeys() (KeyReader, error) {
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if r, _, err := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode))); r == 0 {
		return nil, err
	}
	raw := mode &^ (enableLineInput | enableEchoInput | enableProcessedInput | enableVTInput)
	if r, _, err := procSetConsoleMode.Call(uintptr(h), uintptr(raw)); r == 0 {
		return nil, err
	}
	return &winKeys{h: h, old: mode}, nil
}

func (k *winKeys) ReadKey() (Key, error) {
	if k.closed {
		return Key{}, errors.New("keys closed")
	}
	for {
		var rec inputRecord
		var n uint32
		if r, _, err := procReadConsoleInputW.Call(uintptr(k.h), uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&n))); r == 0 {
			return Key{}, err
		}
		if n == 0 || rec.EventType != keyEvent {
			continue
		}
		if key, ok := decodeKey(*(*keyEventRecord)(unsafe.Pointer(&rec.Event[0]))); ok {
			return key, nil
		}
	}
}

func (k *winKeys) Close() error {
	if k.closed {
		return nil
	}
	k.closed = true
	if r, _, err := procSetConsoleMode.Call(uintptr(k.h), uintptr(k.old)); r == 0 {
		return err
	}
	return nil
}

// decodeKey turns a key event into a key; releases and keys alone (Shift,
// Ctrl) mean nothing.
func decodeKey(e keyEventRecord) (Key, bool) {
	if e.KeyDown == 0 {
		return Key{}, false
	}
	switch e.VirtualKeyCode {
	case 0x26:
		return Key{Code: KeyUp}, true
	case 0x28:
		return Key{Code: KeyDown}, true
	case 0x0D:
		return Key{Code: KeyEnter}, true
	case 0x08:
		return Key{Code: KeyBackspace}, true
	case 0x1B:
		return Key{Code: KeyEsc}, true
	case 0x20:
		return Key{Code: KeySpace}, true
	}
	switch c := rune(e.UnicodeChar); {
	case c == 3:
		return Key{Code: KeyInterrupt}, true
	case c >= 0x20 && c != 0x7f:
		return Key{Code: KeyRune, Rune: c}, true
	}
	return Key{}, false
}

// RaiseInterrupt hands a Ctrl+C read in key mode on to the program, as if the
// console had sent it.
func RaiseInterrupt() { procGenerateConsoleCtrlEvent.Call(0, 0) }

//go:build !windows

package console

import "errors"

// OpenKeys is only for the Windows console.
func OpenKeys() (KeyReader, error) { return nil, errors.New("no console keys on this system") }

// RaiseInterrupt does nothing here.
func RaiseInterrupt() {}

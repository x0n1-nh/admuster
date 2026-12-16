//go:build !windows

package privilege

import "errors"

// tokenElevation cannot be answered off Windows; IsElevated then fails closed.
func tokenElevation() (bool, error) { return false, errors.New("not Windows") }

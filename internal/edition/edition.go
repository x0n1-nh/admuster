// Package edition reads data/EDITION, the file that says which edition of the
// program this is. Its first line is the edition's name. The other lines are a
// word and a value; package.ps1 reads the ones about the release package.
package edition

import (
	"io/fs"
	"strings"

	assets "github.com/x0n1-nh/admuster"
)

// DetectedAs is the name under which an antivirus product was seen to detect
// this edition, or "" if none was seen.
func DetectedAs() string {
	b, err := fs.ReadFile(assets.FS, "data/EDITION")
	if err != nil {
		return ""
	}
	return value(string(b), "detected-as")
}

func value(text, word string) string {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), word+" "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Name is this edition's name ("public", "internal"), or "" if it is not known.
func Name() string {
	b, err := fs.ReadFile(assets.FS, "data/EDITION")
	if err != nil {
		return ""
	}
	return name(string(b))
}

func name(text string) string {
	first, _, _ := strings.Cut(text, "\n")
	return strings.TrimSpace(first)
}

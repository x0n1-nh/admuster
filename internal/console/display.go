package console

import (
	"os"
	"strings"
)

// Display selects how the live view is rendered.
type Display struct {
	Dynamic bool // full-screen in-place redraw (VT); false = plain append-only
	ASCII   bool // ASCII-only decoration (always true in plain mode)
}

// Name returns a short label for the display.
func (d Display) Name() string {
	if !d.Dynamic {
		return "plain"
	}
	if d.ASCII {
		return "dynamic (ASCII)"
	}
	return "dynamic (Unicode)"
}

// SelectDisplay resolves the display from a preference ("auto", "dynamic",
// "plain"; empty = auto). The ADMUSTER_CONSOLE environment variable, when set,
// overrides the preference. It returns the display and the reason for it.
//
// auto chooses dynamic only when stdout is a real console that accepts VT
// sequences and is at least 60x20; otherwise plain. Unicode decoration is used
// only in Windows Terminal (WT_SESSION set) or when ADMUSTER_UNICODE=1, because
// legacy console fonts (including many RDP sessions) draw box/arrow glyphs at
// the wrong width.
func SelectDisplay(pref string) (Display, string) {
	if env := strings.TrimSpace(os.Getenv("ADMUSTER_CONSOLE")); env != "" {
		pref = env
	}
	unicode := os.Getenv("WT_SESSION") != "" || os.Getenv("ADMUSTER_UNICODE") == "1"
	switch strings.ToLower(strings.TrimSpace(pref)) {
	case "plain":
		return Display{Dynamic: false, ASCII: true}, "plain display selected"
	case "dynamic":
		if !EnableVT() {
			return Display{Dynamic: false, ASCII: true}, "dynamic requested but the console does not accept VT sequences: using plain"
		}
		return Display{Dynamic: true, ASCII: !unicode}, "dynamic display selected"
	}
	if !IsConsole() {
		return Display{Dynamic: false, ASCII: true}, "output is not an interactive console: using plain"
	}
	if !EnableVT() {
		return Display{Dynamic: false, ASCII: true}, "console does not accept VT sequences: using plain"
	}
	if cols, rows := TerminalSize(); cols < 60 || rows < 20 {
		return Display{Dynamic: false, ASCII: true}, "console window smaller than 60x20: using plain"
	}
	return Display{Dynamic: true, ASCII: !unicode}, "auto: interactive VT console"
}

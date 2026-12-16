package ui

import (
	"os"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/console"
)

// The start in the rich style: a clean screen, the title, the guard's lines
// with their bar, the machine card and the main menu, all within the width.
func TestRichStartShowsCards(t *testing.T) {
	for _, unicode := range []bool{true, false} {
		t.Chdir(t.TempDir())
		t.Setenv("NO_COLOR", "")
		keys := &fakeKeys{keys: []console.Key{r('6'), k(console.KeyEnter)}}
		p := richPrompter("", keys)
		p.theme = func() console.Theme { return console.Theme{On: true, Unicode: unicode, Width: 60} }
		calls := 0
		h := host(probeActive, true, &calls)
		h.colour = true
		out := printed(t, func() {
			h.out = os.Stdout
			a, err := newApp("9.9.9", "admuster.exe", StartOptions{ProtectionAck: true}, h, p)
			if err != nil {
				t.Fatal(err)
			}
			a.Run()
		})
		if !strings.HasPrefix(out, console.ClearScreen) {
			t.Errorf("the screen is not cleared first")
		}
		seen := console.StripEscapes(out)
		bar := map[bool]string{true: "▌", false: "|"}[unicode]
		for _, want := range []string{"Active Directory security assessment", "v9.9.9", bar + "   *** REAL-TIME PROTECTION IS ACTIVE",
			"This machine", "Folder", "Main menu", "Goodbye."} {
			if !strings.Contains(seen, want) {
				t.Errorf("unicode %v: %q missing:\n%s", unicode, want, seen)
			}
		}
		if !unicode && !strings.Contains(seen, "== ADMUSTER ==") {
			t.Errorf("no title on the basic level")
		}
		for _, l := range strings.Split(seen, "\n") {
			if console.Width(l) > 60 {
				t.Errorf("unicode %v: wider than 60: %q", unicode, l)
			}
		}
	}
}

// The start screen spells the product's name: in block letters where Unicode
// is shown and the screen is wide enough, in plain capitals elsewhere.
func TestStartTitleSpellsTheName(t *testing.T) {
	block := console.StripEscapes(strings.Join(startTitle(console.Theme{On: true, Unicode: true, Width: 80}, "1.0", "")[:2], "\n"))
	want := "  ▄▀█ █▀▄ █▀▄▀█ █ █ █▀  ▀█▀ █▀▀ █▀█\n  █▀█ █▄▀ █ ▀ █ █▄█ ▄█   █  ██▄ █▀▄"
	if block != want {
		t.Errorf("block title:\n%s\nwant:\n%s", block, want)
	}
	plain := console.StripEscapes(startTitle(console.Theme{On: true, Width: 80}, "1.0", "")[0])
	if plain != "  == ADMUSTER ==" {
		t.Errorf("plain title %q", plain)
	}
}

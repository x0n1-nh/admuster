package ui

import (
	"strconv"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/console"
)

// Ctrl+C at a key menu chooses nothing: the question is asked again as a line
// (where the program goes on, as during finalisation, the operator answers it).
func TestCtrlCAtAMenuChoosesNothing(t *testing.T) {
	keys := &fakeKeys{keys: []console.Key{k(console.KeyDown), k(console.KeyInterrupt)}}
	p := richPrompter("1\n", keys)
	passed := 0
	p.interrupt = func() { passed++ }
	got := -1
	printed(t, func() { got = p.choice("Archive format:", []string{"Standard ZIP", "AES-256", "Create no archive"}, 1) })
	if passed != 1 || keys.closed != 1 {
		t.Fatalf("passed on %d, closed %d", passed, keys.closed)
	}
	if got != 0 {
		t.Errorf("chose %d: want the typed answer 1, not an option picked for the operator", got+1)
	}

	items := []toggleItem{{ID: "a", Label: "A"}, {ID: "b", Label: "B"}}
	keys = &fakeKeys{keys: []console.Key{k(console.KeySpace), k(console.KeyInterrupt)}}
	p = richPrompter("\n", keys)
	p.interrupt = func() {}
	var list []toggleItem
	printed(t, func() { list = p.multiToggle("Select tools:", items) })
	if list[0].Enabled {
		t.Errorf("Ctrl+C kept a switch made before it: %+v", list)
	}
}

// A menu taller than the window cannot be redrawn in place: it is a list and
// a line, as on a plain console.
func TestMenuTallerThanTheWindowIsAList(t *testing.T) {
	var many []string
	for i := 1; i <= 12; i++ {
		many = append(many, "campaign "+strconv.Itoa(i))
	}
	keys := &fakeKeys{keys: []console.Key{k(console.KeyEnter)}}
	p := richPrompter("7\n", keys)
	p.theme = func() console.Theme { return console.Theme{On: true, Unicode: true, Width: 80, Rows: 10} }
	got := -1
	printed(t, func() { got = p.choice("Select a campaign to open:", many, 0) })
	if got != 6 || len(keys.keys) != 1 {
		t.Fatalf("chose %d, keys left %d: want the typed 7 and no key read", got+1, len(keys.keys))
	}
	var items []toggleItem
	for _, m := range many {
		items = append(items, toggleItem{ID: m, Label: m})
	}
	p = richPrompter("3\n\n", keys)
	p.theme = func() console.Theme { return console.Theme{On: true, Unicode: true, Width: 80, Rows: 10} }
	var list []toggleItem
	printed(t, func() { list = p.multiToggle("Select tasks:", items) })
	if !list[2].Enabled || len(keys.keys) != 1 {
		t.Fatalf("typed 3 not switched or keys read: %+v", list[2])
	}
}

// An empty list is confirmed as it is.
func TestEmptyToggleList(t *testing.T) {
	keys := &fakeKeys{keys: []console.Key{k(console.KeySpace), k(console.KeyDown), k(console.KeyEnter)}}
	p := richPrompter("\n", keys)
	printed(t, func() { p.multiToggle("Select tasks to re-run:", nil) })
}

// A question that starts on a new line has its arrow on the question's line.
func TestRichQuestionAfterABlankLine(t *testing.T) {
	plain := printed(t, func() { scripted("n\n").yesNo("\nView / edit tool parameters before running?", false) })
	rich := printed(t, func() { richPrompter("n\n", &fakeKeys{}).yesNo("\nView / edit tool parameters before running?", false) })
	want := strings.Replace(plain, "View /", "› View /", 1)
	if console.StripEscapes(rich) != want {
		t.Errorf("rich  %q\nwant  %q", console.StripEscapes(rich), want)
	}
}

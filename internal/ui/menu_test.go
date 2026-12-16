package ui

import (
	"bufio"
	"errors"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/console"
)

// fakeKeys plays keys back, then fails like a console that went away.
type fakeKeys struct {
	keys   []console.Key
	closed int
}

func (f *fakeKeys) ReadKey() (console.Key, error) {
	if len(f.keys) == 0 {
		return console.Key{}, errors.New("no more keys")
	}
	k := f.keys[0]
	f.keys = f.keys[1:]
	return k, nil
}
func (f *fakeKeys) Close() error { f.closed++; return nil }

func richPrompter(input string, keys *fakeKeys) *prompter {
	p := &prompter{r: bufio.NewReader(strings.NewReader(input))}
	p.theme = func() console.Theme { return console.Theme{On: true, Unicode: true, Width: 80} }
	p.interactive = true
	p.keys = func() (console.KeyReader, error) { return keys, nil }
	return p
}

func k(code console.KeyCode) console.Key { return console.Key{Code: code} }
func r(c rune) console.Key               { return console.Key{Code: console.KeyRune, Rune: c} }

var four = []string{"New campaign", "Resume", "Tool Manager", "Quit"}

func TestMenuArrowsAndEnter(t *testing.T) {
	keys := &fakeKeys{keys: []console.Key{k(console.KeyDown), k(console.KeyDown), k(console.KeyEnter)}}
	p := richPrompter("", keys)
	got := -1
	out := printed(t, func() { got = p.choice("\nMain menu:", four, 0) })
	if got != 2 {
		t.Fatalf("chose %d", got)
	}
	last := console.StripEscapes(out[strings.LastIndex(out, "Main menu"):])
	if !strings.Contains(last, "▶ 3 Tool Manager") || !strings.Contains(last, "Select [1]: 3") {
		t.Errorf("last frame:\n%s", last)
	}
	if keys.closed != 1 {
		t.Errorf("closed %d times", keys.closed)
	}
}

func TestMenuTypedNumber(t *testing.T) {
	keys := &fakeKeys{keys: []console.Key{r('9'), k(console.KeyEnter), r('4'), k(console.KeyEnter)}}
	p := richPrompter("", keys)
	got := -1
	out := printed(t, func() { got = p.choice("Pick:", four, 0) })
	if got != 3 {
		t.Fatalf("chose %d", got)
	}
	if !strings.Contains(console.StripEscapes(out), "invalid selection") {
		t.Errorf("no message for 9:\n%s", out)
	}
}

func TestMenuBackspaceEditsTheNumber(t *testing.T) {
	keys := &fakeKeys{keys: []console.Key{r('3'), k(console.KeyBackspace), r('2'), k(console.KeyEnter)}}
	got := -1
	printed(t, func() { got = richPrompter("", keys).choice("Pick:", four, 0) })
	if got != 1 {
		t.Fatalf("chose %d", got)
	}
}

// Text already typed (or pasted) is an answer: the menu reads it as a line.
func TestMenuFallsBackWhenInputWaits(t *testing.T) {
	keys := &fakeKeys{}
	p := richPrompter("2\n", keys)
	p.r.Peek(1)
	got := -1
	printed(t, func() { got = p.choice("Pick:", four, 0) })
	if got != 1 || keys.closed != 0 {
		t.Fatalf("chose %d, keys opened and closed %d times", got, keys.closed)
	}
}

// Input that is not a console never gets the key mode.
func TestMenuWithoutConsoleInput(t *testing.T) {
	keys := &fakeKeys{}
	p := richPrompter("3\n", keys)
	p.interactive = false
	got := -1
	printed(t, func() { got = p.choice("Pick:", four, 0) })
	if got != 2 || keys.closed != 0 {
		t.Fatalf("chose %d, keys %d", got, keys.closed)
	}
}

// Every way out of the key mode gives the console its mode back; a failing
// console leaves the question to the line reader.
func TestKeysClosedOnEveryReturn(t *testing.T) {
	keys := &fakeKeys{keys: []console.Key{k(console.KeyDown)}} // then an error
	p := richPrompter("4\n", keys)
	got := -1
	printed(t, func() { got = p.choice("Pick:", four, 0) })
	if keys.closed != 1 || got != 3 {
		t.Fatalf("closed %d, chose %d", keys.closed, got)
	}
	interrupted := 0
	keys = &fakeKeys{keys: []console.Key{k(console.KeyInterrupt)}}
	p = richPrompter("", keys)
	p.interrupt = func() { interrupted++ }
	printed(t, func() { p.choice("Pick:", four, 0) })
	if keys.closed != 1 || interrupted != 1 {
		t.Fatalf("Ctrl+C: closed %d, passed on %d", keys.closed, interrupted)
	}
}

func TestToggleListSpaceAndConfirm(t *testing.T) {
	items := []toggleItem{{ID: "a", Label: "A"}, {ID: "b", Label: "B"}, {ID: "c", Label: "C", Enabled: true, Locked: true}}
	keys := &fakeKeys{keys: []console.Key{k(console.KeyDown), k(console.KeySpace), k(console.KeyDown), k(console.KeySpace), r('1'), k(console.KeyEnter), k(console.KeyEnter)}}
	var got []toggleItem
	out := printed(t, func() { got = richPrompter("", keys).multiToggle("Select tools:", items) })
	if got[0].Enabled != true || got[1].Enabled != true || got[2].Enabled != true {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(console.StripEscapes(out), "that item is mandatory and cannot be disabled") {
		t.Errorf("no word for the locked item:\n%s", out)
	}
	if keys.closed != 1 {
		t.Errorf("closed %d", keys.closed)
	}
}

func TestToggleListAllAndNone(t *testing.T) {
	items := []toggleItem{{ID: "a"}, {ID: "b"}, {ID: "c", Enabled: true, Locked: true}}
	keys := &fakeKeys{keys: []console.Key{r('a'), r('n'), k(console.KeyEnter)}}
	var got []toggleItem
	printed(t, func() { got = richPrompter("", keys).multiToggle("Select tools:", items) })
	if got[0].Enabled || got[1].Enabled || !got[2].Enabled {
		t.Fatalf("%+v", got)
	}
}

// Off, choice is exactly what it was.
func TestPlainChoiceUnchanged(t *testing.T) {
	p := scripted("2\n")
	out := printed(t, func() { p.choice("\nPick:", []string{"One", "Two"}, 0) })
	if out != "\nPick:\n  1) One\n  2) Two\nSelect [1]: " {
		t.Errorf("%q", out)
	}
}

// A long option or a hostile one stays on its line.
func TestMenuRowsFitAndAreClean(t *testing.T) {
	keys := &fakeKeys{keys: []console.Key{k(console.KeyEnter)}}
	p := richPrompter("", keys)
	p.theme = func() console.Theme { return console.Theme{On: true, Unicode: true, Width: 40} }
	out := printed(t, func() { p.choice("Pick:", []string{strings.Repeat("long ", 30), "evil\x1b]0;x\x07\nname"}, 0) })
	for _, l := range strings.Split(out, "\n") {
		if console.Width(console.StripEscapes(l)) > 40 {
			t.Errorf("line wider than 40: %q", l)
		}
	}
	if strings.Contains(out, "\x1b]0") || strings.Contains(out, "\x07") {
		t.Errorf("hostile text printed raw")
	}
}

// A question in the rich style has the same words as the plain one, after an
// arrow.
func TestRichQuestionKeepsWords(t *testing.T) {
	plain := printed(t, func() { scripted("\nX\n").text("Client name", "", true) })
	got := ""
	rich := printed(t, func() { got = richPrompter("\nX\n", &fakeKeys{}).text("Client name", "", true) })
	want := strings.ReplaceAll(plain, "Client name", "› Client name")
	if got != "X" || console.StripEscapes(rich) != want {
		t.Errorf("got %q\nrich  %q\nwant  %q", got, console.StripEscapes(rich), want)
	}
	if rich == console.StripEscapes(rich) {
		t.Errorf("no colour in the rich question")
	}
	plain = printed(t, func() { scripted("maybe\ny\n").yesNo("Proceed", false) })
	rich = printed(t, func() { richPrompter("maybe\ny\n", &fakeKeys{}).yesNo("Proceed", false) })
	if console.StripEscapes(rich) != strings.ReplaceAll(plain, "Proceed", "› Proceed") {
		t.Errorf("yes/no: %q", console.StripEscapes(rich))
	}
	plain = printed(t, func() { scripted("\n").pause("") })
	rich = printed(t, func() { richPrompter("\n", &fakeKeys{}).pause("") })
	if console.StripEscapes(rich) != plain || rich == plain {
		t.Errorf("pause: %q", rich)
	}
}

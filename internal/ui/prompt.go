// Package ui implements the interactive CLI/TUI: the campaign setup wizard, the
// main menu, the tool manager screen and the live-run controller.
package ui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/x0n1-nh/admuster/internal/console"
)

// prompter wraps a shared buffered reader for all interactive input.
type prompter struct {
	r     *bufio.Reader
	eof   bool                 // set once stdin reaches EOF (Ctrl+Z / closed pipe)
	style func() console.Style // see st

	// The coloured screens with single keys (see rich): the theme of the
	// moment, whether input is the console, how to read its keys, and how a
	// Ctrl+C read as a key reaches the program (nil: console.RaiseInterrupt).
	theme       func() console.Theme
	interactive bool
	keys        func() (console.KeyReader, error)
	interrupt   func()

	trace func(label string) // tests: sees every question asked as a line
}

func newPrompter() *prompter {
	return &prompter{r: bufio.NewReader(os.Stdin)}
}

// line reads one line. On EOF it latches p.eof so callers can unwind cleanly
// instead of spinning on empty input (which would loop forever at a closed
// stdin). Interactive TTY sessions never hit this path.
func (p *prompter) line(label string) string {
	if p.trace != nil {
		p.trace(label)
	}
	fmt.Print(label)
	s, err := p.r.ReadString('\n')
	if err != nil && s == "" {
		p.eof = true
	}
	// Tolerate a UTF-8 BOM that some shells prepend to redirected input.
	return strings.TrimPrefix(strings.TrimRight(s, "\r\n"), "\ufeff")
}

// themed gives the theme when the screens are in the rich style.
func (p *prompter) themed() (console.Theme, bool) {
	if p.theme == nil {
		return console.Theme{}, false
	}
	t := p.theme()
	return t, t.On
}

// ask is the label of a question: "Label [default]: ", and in the rich style
// an arrow before it, the label grey and the default faint.
func (p *prompter) ask(label, suffix string) string {
	t, ok := p.themed()
	if !ok {
		return label + suffix + ": "
	}
	// Blank lines before the question come before the arrow.
	lead := label[:len(label)-len(strings.TrimLeft(label, "\n"))]
	return lead + t.Paint(console.ToneAccent, t.Glyph("arrow")) + " " + t.Paint(console.ToneInfo, label[len(lead):]) +
		t.Paint(console.ToneFaint, suffix) + ": "
}

// attention is a word about an answer, in the colour of the screens.
func (p *prompter) attention(s string) string {
	if t, ok := p.themed(); ok {
		return t.Paint(console.ToneAttention, s)
	}
	return p.st().Attention(s)
}

// text prompts with an optional default, re-prompting while required and empty.
func (p *prompter) text(label, def string, required bool) string {
	for {
		suffix := ""
		if def != "" {
			suffix = fmt.Sprintf(" [%s]", def)
		}
		v := strings.TrimSpace(p.line(p.ask(label, suffix)))
		if v == "" {
			v = def
		}
		if v == "" && required {
			if p.eof {
				return def // avoid infinite loop at closed stdin
			}
			fmt.Println(p.attention("  (required)"))
			continue
		}
		return v
	}
}

func (p *prompter) yesNo(label string, def bool) bool {
	d := "y/N"
	if def {
		d = "Y/n"
	}
	for {
		v := strings.ToLower(strings.TrimSpace(p.line(p.ask(label, " ["+d+"]"))))
		switch v {
		case "":
			return def
		case "y", "yes", "s", "si":
			return true
		case "n", "no":
			return false
		}
		if p.eof {
			return def
		}
		fmt.Println(p.attention("  please answer y or n"))
	}
}

// password reads a secret without echo. Returned value is in memory only.
func (p *prompter) password(label string) string {
	s, _ := console.ReadPasswordFrom(p.r, label+": ")
	return s
}

// choice presents a numbered menu and returns the selected index (0-based).
func (p *prompter) choice(title string, options []string, def int) int {
	if p.rich() {
		if n, ok := p.menu(title, options, def); ok {
			return n
		}
	}
	return p.plainChoice(title, options, def)
}

// plainChoice is the menu as a list and a line to type the number on.
func (p *prompter) plainChoice(title string, options []string, def int) int {
	fmt.Println(p.st().Title(title))
	for i, o := range options {
		fmt.Printf("  %d) %s\n", i+1, o)
	}
	for {
		raw := strings.TrimSpace(p.line(fmt.Sprintf("Select [%d]: ", def+1)))
		if raw == "" {
			if p.eof {
				// Unwind menus at closed stdin by choosing the last option,
				// which is conventionally Back/Quit.
				return len(options) - 1
			}
			return def
		}
		n, err := strconv.Atoi(raw)
		if err == nil && n >= 1 && n <= len(options) {
			return n - 1
		}
		if p.eof {
			return len(options) - 1
		}
		fmt.Println(p.st().Attention("  invalid selection"))
	}
}

// multiToggle lets the operator toggle a set of boolean items by number and
// returns the final enabled map keyed by item id. items are (id, label, enabled).
type toggleItem struct {
	ID      string
	Label   string
	Enabled bool
	Locked  bool   // cannot be changed (e.g. mandatory)
	Rich    string // the row in the rich style, already cleaned and coloured; "" uses Label
}

func (p *prompter) multiToggle(title string, items []toggleItem) []toggleItem {
	if p.rich() {
		var ok bool
		if items, ok = p.toggleList(title, items); ok {
			return items
		}
	}
	return p.plainToggle(title, items)
}

// plainToggle is the list with a line to type numbers on.
func (p *prompter) plainToggle(title string, items []toggleItem) []toggleItem {
	for {
		fmt.Println()
		st := p.st()
		fmt.Println(st.Title(title))
		for i, it := range items {
			mark := "[ ]"
			if it.Enabled {
				mark = st.Good("[x]")
			}
			lock := ""
			if it.Locked {
				lock = st.Info(" (mandatory)")
			}
			fmt.Printf("  %2d) %s %s%s\n", i+1, mark, it.Label, lock)
		}
		fmt.Println("  Enter a number to toggle, 'a' all, 'n' none, or press Enter to confirm.")
		raw := strings.TrimSpace(strings.ToLower(p.line("> ")))
		switch raw {
		case "":
			return items
		case "a":
			for i := range items {
				if !items[i].Locked {
					items[i].Enabled = true
				}
			}
		case "n":
			for i := range items {
				if !items[i].Locked {
					items[i].Enabled = false
				}
			}
		default:
			n, err := strconv.Atoi(raw)
			if err == nil && n >= 1 && n <= len(items) {
				if items[n-1].Locked {
					fmt.Println(st.Attention("  that item is mandatory and cannot be disabled"))
				} else {
					items[n-1].Enabled = !items[n-1].Enabled
				}
			} else {
				fmt.Println(st.Attention("  invalid input"))
			}
		}
	}
}

func (p *prompter) pause(msg string) {
	if msg == "" {
		msg = "Press Enter to continue..."
	}
	if t, ok := p.themed(); ok {
		msg = t.Paint(console.ToneFaint, msg)
	}
	p.line(msg)
}

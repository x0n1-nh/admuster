package ui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/model"
)

var campaignAnswers = []string{
	"99", "1", "", "Example Corp", "REF-1", "corp.example", "dc01.corp.example", "", "campaigns/ref",
	"maybe", "n", "y", "", "y", "", "99", "", "", "", "n", "3", "", "2", "1", "4", "", "6",
}

var folderClock = regexp.MustCompile(`_[0-9]{8}_[0-9]{6}`)

// asked runs the reference campaign and gives the questions in the order they
// were asked, without colour and without the arrow of the rich style.
func asked(t *testing.T, rich bool) ([]string, string) {
	a := referenceApp(t, campaignAnswers...)
	var labels []string
	a.p.trace = func(l string) {
		l = strings.Replace(console.StripEscapes(l), "› ", "", 1) // after any blank line
		// The default folder carries the clock: two runs may cross a second.
		labels = append(labels, folderClock.ReplaceAllString(l, "_DATE_TIME"))
	}
	if rich {
		a.p.theme = func() console.Theme { return console.Theme{On: true, Unicode: true, Width: 100} }
	}
	out := screen(t, func() {
		if err := a.Run(); err != nil {
			t.Error(err)
		}
	})
	return labels, out
}

func TestRichWizardSameQuestionsSameOrder(t *testing.T) {
	plain, _ := asked(t, false)
	rich, out := asked(t, true)
	if strings.Join(plain, "\n") != strings.Join(rich, "\n") {
		t.Errorf("questions differ:\nplain %q\nrich  %q", plain, rich)
	}
	if n := strings.Count(out, console.ClearScreen); n < 5 {
		t.Errorf("%d clean screens, want one per step (5 before the plan)", n)
	}
	seen := console.StripEscapes(out)
	for _, want := range []string{"New campaign", "Example Corp / REF-1", "Scope validation", "Parameters"} {
		if !strings.Contains(seen, want) {
			t.Errorf("%q missing", want)
		}
	}
}

func TestHostileToolNameInList(t *testing.T) {
	a := testApp(t, "")
	a.Catalog.Tools = append(a.Catalog.Tools, &model.ToolDef{ID: "evil", Name: "evil\x1b[2J\nname", Category: "one\x1b[31m", Executable: "evil.exe"})
	keys := &fakeKeys{keys: []console.Key{k(console.KeyEnter)}}
	a.p = richPrompter("", keys)
	out := printed(t, func() { a.selectTools(catalog.Profile{Name: "Custom"}) })
	if strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\x1b[31m") {
		t.Errorf("hostile text printed raw:\n%q", out)
	}
	found := false
	for _, l := range strings.Split(console.StripEscapes(out), "\n") {
		if strings.Contains(l, "evil?[2J?name") {
			found = true
		}
	}
	if !found {
		t.Errorf("the tool is not on one line, cleaned:\n%s", console.StripEscapes(out))
	}
}

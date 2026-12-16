package ui

import (
	"fmt"
	"strings"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
)

// The steps of a new campaign, as the bar on top of each of its screens names them.
var stepNames = []string{"Scope", "Rights", "Tools", "Parameters", "Plan", "Run"}

// step starts screen n of a new campaign in the rich style: a clean screen,
// the campaign, and where it is in the steps. Plain, it prints nothing.
func (a *App) step(n int, campaign string) {
	t, ok := a.p.themed()
	if !ok {
		return
	}
	head := "  " + t.Bold(t.Paint(console.ToneAccent, "New campaign"))
	if campaign != "" {
		head += "   " + t.Paint(console.ToneInfo, shown(campaign))
	}
	fmt.Print(console.ClearScreen + "\n")
	fmt.Println(t.Fit(head))
	fmt.Println(t.Fit("  " + t.Steps(stepNames, n)))
	fmt.Println()
}

func campaignLabel(c *model.Campaign) string { return c.Client + " / " + c.ID }

// paintState colours a readiness state by what it means.
func paintState(t console.Theme, s preflight.State, text string) string {
	switch s {
	case preflight.Ready:
		return t.Paint(console.ToneGood, text)
	case preflight.NotApplicable:
		return t.Paint(console.ToneInfo, text)
	}
	return t.Paint(console.ToneAttention, text)
}

// toolRow is a tool in the rich tool list: name, category in the category's
// colour, why it is offered, and whether it is ready. Text from a definition
// is shown cleaned.
func toolRow(t console.Theme, def *model.ToolDef, ready preflight.State) string {
	ell := t.Glyph("ellipsis")
	name := t.Bold(console.Pad(console.Fit(shown(def.Name), 18, ell), 18))
	cat := console.Fit(shown(def.Category), 12, ell)
	tag := console.Pad(t.Tag(def.Category, "["+cat+"]"), 14)
	why := t.Paint(console.ToneFaint, "optional   ")
	switch {
	case def.Integration != nil:
		why = t.Paint(console.ToneIntegration, "integration")
	case def.Mandatory:
		why = t.Paint(console.ToneInfo, "recommended")
	}
	return name + " " + tag + " " + why + "  " + paintState(t, ready, strings.ToLower(string(ready)))
}

// omittedNote is the note on recommended tools left out, in the rich style.
func (a *App) omittedNote(omitted []string) {
	t, ok := a.p.themed()
	if !ok || len(omitted) == 0 {
		return
	}
	fmt.Println(t.Paint(console.ToneAttention, t.Fit("  "+t.Glyph("warn")+" Recommended tool(s) not selected: "+shown(strings.Join(omitted, ", ")))))
	fmt.Println(t.Paint(console.ToneInfo, "  (recorded in the campaign summary)"))
	fmt.Println()
}

// scopeCard shows the scope warnings in the rich style; false when plain.
func (a *App) scopeCard(warns []string) bool {
	t, ok := a.p.themed()
	if !ok {
		return false
	}
	lines := make([]string, len(warns))
	for i, w := range warns {
		lines[i] = "- " + shown(w)
	}
	fmt.Println()
	for _, l := range t.Card("Scope validation", console.ToneAttention, lines) {
		fmt.Println(l)
	}
	return true
}

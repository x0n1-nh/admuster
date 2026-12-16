package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/output"
)

// At the basic level (a console without Windows Terminal) the rich screens
// use ASCII only: the campaign's own words aside, every mark has an ASCII form.
func TestRichASCIILevelHasOnlyASCII(t *testing.T) {
	a := testApp(t, "")
	a.p.theme = func() console.Theme { return console.Theme{On: true, Width: 100} }
	c := summaryCampaign(t, "access denied")
	c.Domain, c.DomainController, c.Profile = "corp.example", "dc01.corp.example", "Custom"
	start := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	c.Tasks[2].StartedAt, c.Tasks[2].FinishedAt = start, start.Add(90*time.Second)
	a.archive = &output.ArchiveResult{Path: c.OutputDir + ".zip", SHA256: strings.Repeat("ab", 32), Verified: true}
	for name, f := range map[string]func(){
		"summary": func() { a.printRunSummary(c, output.NewLayout(c.OutputDir)) },
		"resume":  func() { a.printTaskStatus(c) },
	} {
		seen := console.StripEscapes(printed(t, f))
		for _, l := range strings.Split(seen, "\n") {
			for _, r := range l {
				if r > 0x7e {
					t.Errorf("%s: %q in %q", name, r, l)
					break
				}
			}
		}
	}
}

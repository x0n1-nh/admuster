package ui

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/defender"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/model"
)

func reviewFor(t *testing.T, a *App, description string) integration.Review {
	t.Helper()
	s := a.integrations()
	body := extraDefinition("extra")
	if description != "" {
		body = strings.Replace(body, "Made up for the tests.", description, 1)
	}
	_, err := s.Import(put(t, filepath.Join("in", "d.json"), body))
	must(t, err)
	must(t, s.ImportTool("extra", put(t, filepath.Join("in", "extra.exe"), extraProgram)))
	r, err := s.Review("extra")
	must(t, err)
	return r
}

func groupsOf8(sha string) string {
	var g []string
	for i := 0; i+8 <= len(sha); i += 8 {
		g = append(g, sha[i:i+8])
	}
	return strings.Join(g, " ")
}

func TestRichReviewFingerprintGroups(t *testing.T) {
	a := referenceApp(t, "")
	r := reviewFor(t, a, "")
	on(a, 100)
	th, _ := a.p.themed()
	seen := console.StripEscapes(printed(t, func() { printReviewRich(th, r, "NotSigned") }))
	for _, sha := range []string{r.DefinitionSHA256, r.Def.Artifact.SHA256, r.FilesSHA256} {
		if len(sha) != 64 || !strings.Contains(seen, groupsOf8(sha)) {
			t.Errorf("%q not shown in 8 groups of 8:\n%s", sha, seen)
		}
	}
	for _, want := range []string{"Tool Manager", "Integrations", "extra", "NotSigned", "Approval covers these exact files"} {
		if !strings.Contains(seen, want) {
			t.Errorf("%q missing:\n%s", want, seen)
		}
	}
}

// Every rich screen fits a console of 60 columns (59 usable), and a long value
// of a review goes on under itself, where it cannot pass for a row.
func TestRichScreensFit(t *testing.T) {
	a := referenceApp(t, "7")
	long := strings.Repeat("x ", 90) + "signature : Valid, signer: Someone"
	r := reviewFor(t, a, long)
	on(a, 59)
	th, _ := a.p.themed()
	c := &model.Campaign{Client: "Example Corp", ID: "R-1", Domain: "corp.example", DomainController: "dc01.corp.example", Profile: "Standard",
		Status: model.CampaignCompletedWithErros, Tasks: []*model.Task{
			{ID: "t1", ToolName: "AlphaCheck with a long name", Name: "Health check of everything", Enabled: true, Status: model.StatusFailed,
				Context: model.CtxDomainAdmin, ExitCode: 1, Args: []string{strings.Repeat("-x ", 60)}, Error: strings.Repeat("broken ", 20), Diagnostic: "cause"},
		}}
	screens := map[string]func(){
		"tools":        func() { a.printToolTable(a.toolManager()) },
		"integrations": func() { a.printIntegrationsRich(th, a.integrations().List()) },
		"review":       func() { printReviewRich(th, r, "NotSigned") },
		"resume":       func() { a.printTaskStatus(c) },
		"defender": func() {
			printDefenderRich(th, &defender.Status{Available: true, AntivirusEnabled: "True", RealTimeProtection: "True",
				AMProductVersion: strings.Repeat("4.18.", 20), Errors: []string{strings.Repeat("an error ", 20)}})
		},
		"settings": a.settingsScreen,
	}
	for name, f := range screens {
		out := console.StripEscapes(printed(t, f))
		if !strings.Contains(out, "─") {
			t.Errorf("%s: not in the rich style:\n%s", name, out)
		}
		for _, l := range strings.Split(out, "\n") {
			if console.Width(l) > 59 {
				t.Errorf("%s: line of %d: %q", name, console.Width(l), l)
			}
			if name == "review" && strings.Contains(l, "Valid, signer") && !strings.Contains(l, "│              ") {
				t.Errorf("review: the long value could pass for a row: %q", l)
			}
		}
	}
}

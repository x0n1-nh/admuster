package ui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/model"
)

// integrations gives access to the integrations of this copy of the program, or
// nil in demo mode, which runs simulated tools only.
func (a *App) integrations() *integration.Store {
	if a.Config.DemoMode || a.Paths.PluginsDir == "" {
		return nil
	}
	taken := map[string]bool{} // in lower case, as Windows compares names
	for _, def := range a.Catalog.Own() {
		taken[strings.ToLower(def.ID)] = true
		for _, t := range def.Tasks {
			taken[strings.ToLower(t.ID)] = true
		}
	}
	return &integration.Store{
		PluginsDir:    a.Paths.PluginsDir,
		ApprovalsPath: filepath.Join(a.Paths.ConfigDir, "integrations.json"),
		Tools:         a.toolManager(),
		Taken:         func(id string) bool { return taken[strings.ToLower(id)] },
	}
}

// integrationChanged says why the files of an integration are not the approved
// ones now, or "" when they are.
func (a *App) integrationChanged(id string) string {
	s := a.integrations()
	if s == nil {
		return "not checked"
	}
	for _, e := range s.List() {
		if e.ID == id {
			if e.State == integration.Approved || e.State == integration.Disabled {
				return ""
			}
			return string(e.State) + ": " + e.Why
		}
	}
	return "not checked: its definition is not in this copy of the program"
}

// launchCheck is the gate the preflight and the engine ask. nil refuses every
// integration.
func (a *App) launchCheck() engine.LaunchCheck {
	if s := a.integrations(); s != nil {
		return s.Check
	}
	return nil
}

// refreshIntegrations puts in the catalog the integrations that are approved now,
// and remembers the others. It only reads.
func (a *App) refreshIntegrations() {
	a.unlisted = nil
	s := a.integrations()
	if s == nil {
		a.Catalog.SetIntegrations(nil)
		return
	}
	usable, others := s.Usable()
	a.Catalog.SetIntegrations(usable)
	a.unlisted = others
}

// printUnlisted says which integrations are missing from a list, and why.
func (a *App) printUnlisted() {
	if len(a.unlisted) == 0 {
		return
	}
	names := make([]string, len(a.unlisted))
	for i, e := range a.unlisted {
		names[i] = integration.Printable(e.ID) + " " + string(e.State)
	}
	fmt.Printf("\n  %d integration(s) not listed: %s (see Tool Manager > Integrations)\n", len(names), strings.Join(names, ", "))
}

// reconcile compares the integration tasks of a saved campaign with the approved
// definitions. campaign.json is a plain file: what differs is shown, and the
// operator decides. Only the tasks a run under opts touches are looked at: the
// record of what already ran is not rewritten. It returns false to go back
// without running anything.
func (a *App) reconcile(c *model.Campaign, opts engine.RunOptions) bool {
	for i, t := range c.Tasks {
		def := a.Catalog.Tool(t.ToolID)
		if def == nil || def.Integration == nil || !engine.WillVisit(t, opts) || !hasTask(def, t.ID) ||
			t.DefinitionSHA256 != def.Integration.DefinitionSHA256 {
			continue // not an integration, or one the checks will block with their reason
		}
		fresh, diff := engine.Rebuild(t, def, c, a.Config.DefaultTimeoutSecs)
		if len(diff) == 0 {
			continue
		}
		fmt.Printf("\n%s - %s: this saved campaign differs from the approved definition:\n", def.Name, fresh.Name)
		for _, d := range diff {
			fmt.Println("  - " + integration.Printable(d))
		}
		options := []string{"Use the approved definition"}
		kept := false
		if integration.CheckArgs(t.Args) == "" && t.Context.Valid() &&
			(t.Context != fresh.Context || !slices.Equal(t.Args, fresh.Args)) {
			options = append(options, "Keep the campaign's arguments and context (the rest comes from the definition)")
			kept = true
		}
		options = append(options, "Back (nothing is run)")
		switch choice := a.p.choice("\nWhich one is right?", options, 0); {
		case choice == len(options)-1:
			return false
		case kept && choice == 1:
			fresh.Args, fresh.Context = t.Args, t.Context
		}
		c.Tasks[i] = fresh
	}
	return true
}

func hasTask(def *model.ToolDef, id string) bool {
	for _, t := range def.Tasks {
		if t.ID == id {
			return true
		}
	}
	return false
}

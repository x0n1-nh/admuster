package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
	"github.com/x0n1-nh/admuster/internal/protection"
)

// newCampaign runs the campaign setup wizard end-to-end.
func (a *App) newCampaign() error {
	a.refreshIntegrations()
	if len(a.Catalog.Tools) == 0 {
		return fmt.Errorf("there are no tools to run: add one in Tool Manager > Integrations")
	}
	if _, rich := a.p.themed(); rich {
		a.step(1, "")
	} else {
		fmt.Println(a.p.st().Title("\n=== Campaign Setup ==="))
	}

	client := a.p.text("Client name", "", true)
	id := a.p.text("Campaign ID", defaultCampaignID(client), true)
	domain := a.p.text("Target domain (FQDN)", "", true)
	dc := a.p.text("Domain Controller (FQDN)", "", true)
	dcIP := a.p.text("Domain Controller IP (optional)", "", false)

	defOut := filepath.Join(a.Config.DefaultOutputRoot,
		sanitize(client)+"_"+sanitize(id)+"_"+time.Now().Format("20060102_150405"))
	outDir := a.p.text("Output directory", defOut, true)

	// Meaning of this answer (applied to the plan, not just recorded):
	//   Yes -> each tool keeps its recommended context, including Local
	//          Administrator (UAC prompt) and Domain Administrator (credentials).
	//   No  -> administrative contexts are planned as their non-admin
	//          equivalent (Local Admin -> Standard User, Domain Admin -> Domain
	//          User), flagged in the plan and in summary.md; admin contexts are
	//          not offered in the per-task context editor.
	a.step(2, client+" / "+id)
	hasAdmin := a.p.yesNo("Will administrative rights be available (local admin via UAC and/or Domain Admin credentials)?", a.Elevated)
	if !hasAdmin {
		note := []string{"  -> Tasks will run only as Standard User / Domain User. Tools whose recommended context is",
			"     administrative are downgraded and flagged (their results may be partial)."}
		if t, rich := a.p.themed(); rich {
			for i := range note {
				note[i] = t.Paint(console.ToneInfo, note[i])
			}
		}
		fmt.Println(note[0])
		fmt.Println(note[1])
	}
	// Asked only when the catalogue has such a tool, and by its name.
	addon := a.Catalog.AddonTool()
	withAddon := addon != nil &&
		a.p.yesNo("Enable "+addon.Name+"? (registered as a separate, non-automated task)", false)

	// Verbosity for the live console (Normal/Verbose/Debug) chosen up front and
	// stored in the campaign, so a later Resume uses the same verbosity.
	vmodes := []string{"Normal", "Verbose", "Debug"}
	vi := a.p.choice("Console verbosity:", vmodes, indexOfMode(a.Config.Verbosity))
	verbosity := []string{"normal", "verbose", "debug"}[vi]

	c := &model.Campaign{
		Client:           client,
		ID:               id,
		Domain:           domain,
		DomainController: dc,
		DCIPAddress:      dcIP,
		OutputDir:        outDir,
		HasAdmin:         hasAdmin,
		BruteforceAddon:  withAddon,
		Operator:         currentOperator(),
		CreatedAt:        time.Now(),
		Status:           model.CampaignPending,
		Simulated:        a.Config.DemoMode,
		Verbosity:        verbosity,
	}

	// Scope validation.
	if warns := validateScope(c, addon); len(warns) > 0 {
		if !a.scopeCard(warns) {
			fmt.Println(a.p.st().Attention("\nScope validation:"))
			for _, w := range warns {
				fmt.Println("  - " + w)
			}
		}
		// The default is NO: a scope warning is a reason to stop and check, not
		// something Enter should skip.
		if !a.p.yesNo("Continue despite the above?", false) {
			return fmt.Errorf("aborted at scope validation")
		}
	}

	// Profile selection.
	profNames := make([]string, len(a.Catalog.Profiles))
	for i, pr := range a.Catalog.Profiles {
		profNames[i] = fmt.Sprintf("%-10s — %s", pr.Name, pr.Description)
	}
	a.step(3, campaignLabel(c))
	pi := a.p.choice("\nSelect a campaign profile:", profNames, usualProfile(a.Catalog.Profiles))
	profile := a.Catalog.Profiles[pi]
	c.Profile = profile.Name
	// A profile is just a preset tool selection. "Offline mode" (whether the
	// orchestrator may download tools) is a separate setting; clarify both.
	fmt.Printf("  Profile '%s' selected (a preset tool list).\n", profile.Name)
	if a.Config.OfflineMode || profile.Offline {
		why := "the Offline profile"
		if a.Config.OfflineMode {
			why = "Offline mode is enabled in Settings"
		}
		fmt.Printf("  Downloads are DISABLED for this campaign (%s); only already-available tools are used.\n", why)
	}

	// Tool selection: exactly the profile's preset (Custom = empty), every
	// item toggleable. An empty selection re-prompts instead of discarding
	// everything entered so far.
	var selected []string
	for {
		selected, c.OmittedRecommended = a.selectTools(profile)
		if len(selected) > 0 {
			break
		}
		if a.p.eof || a.p.choice("\nNo tools selected.", []string{"Select tools again", "Discard campaign"}, 0) == 1 {
			return fmt.Errorf("no tools selected")
		}
	}

	// Optional: view / edit the supported parameters of the selected tasks.
	a.step(4, campaignLabel(c))
	a.omittedNote(c.OmittedRecommended)
	args := a.configureParameters(selected)

	// Per-task execution context configuration.
	contexts := a.configureContexts(selected, c)

	// Build the plan.
	tasks, err := engine.BuildPlan(engine.PlanInput{
		Campaign:       c,
		Catalog:        a.Catalog,
		SelectedTools:  selected,
		Contexts:       contexts,
		Args:           args,
		DefaultTimeout: a.Config.DefaultTimeoutSecs,
		RestrictAdmin:  !c.HasAdmin,
	})
	if err != nil {
		return fmt.Errorf("build plan: %w", err)
	}
	c.Tasks = tasks

	// Preview the plan.
	a.step(5, campaignLabel(c))
	a.printPlan(c)

	// Tool acquisition (only offered when something is actually acquirable).
	a.ensureToolsReady(context.Background(), selected, profile.Offline)

	// Preflight: tool presence, real prerequisites and context, per task.
	checks := a.preflightTasks(c, engine.RunOptions{})
	return a.proceedNew(c, checks)
}

// proceedNew offers the next action for a freshly planned campaign, adapted to
// the preflight result. Saving, dry-run and a diagnostic report are always
// possible, even when no task is executable.
func (a *App) proceedNew(c *model.Campaign, checks []preflight.TaskCheck) error {
	runnable, blocked := preflight.Counts(checks)
	blockedMap := preflight.BlockedReasons(checks)

	save := func() error {
		protection.Attach(c, a.protection, "save")
		if err := saveCampaign(c); err != nil {
			return err
		}
		fmt.Printf("Saved to %s (open it later from 'Resume / open existing campaign').\n", c.OutputDir)
		return nil
	}
	dry := func() error { return a.runCampaign(c, engine.RunOptions{DryRun: true, Blocked: blockedMap}) }
	// A real run is the last step of the new campaign.
	run := func(o engine.RunOptions) error { a.step(6, campaignLabel(c)); return a.runCampaign(c, o) }

	if runnable == 0 && blocked > 0 {
		fmt.Println("\n  NO EXECUTABLE TASKS: every task in this plan is blocked (see preflight above).")
		fmt.Println("  Running it would launch nothing. Fix the prerequisites and use Resume, or produce a")
		fmt.Println("  diagnostic report now (summary, validation and archive, with each task recorded as BLOCKED).")
		switch a.p.choice("\nProceed:", []string{
			"Save campaign and return to menu (fix prerequisites, then Resume)",
			"Dry-run (show resolved commands, execute nothing)",
			"Generate diagnostic report now (no tool is launched, no credentials asked)",
			"Discard",
		}, 0) {
		case 0:
			return save()
		case 1:
			return dry()
		case 2:
			return run(engine.RunOptions{Blocked: blockedMap})
		default:
			fmt.Println("Discarded.")
			return nil
		}
	}

	if blocked > 0 {
		switch a.p.choice("\nProceed:", []string{
			fmt.Sprintf("Run campaign now: %d ready task(s); %d not-ready task(s) recorded as BLOCKED", runnable, blocked),
			"Run campaign now and ATTEMPT the not-ready tasks anyway",
			"Dry-run (show resolved commands, execute nothing)",
			"Save campaign and return to menu",
			"Discard",
		}, 0) {
		case 0:
			return run(engine.RunOptions{Blocked: blockedMap})
		case 1:
			return run(engine.RunOptions{})
		case 2:
			return dry()
		case 3:
			return save()
		default:
			fmt.Println("Discarded.")
			return nil
		}
	}

	switch a.p.choice("\nProceed:", []string{
		"Run campaign now",
		"Dry-run (show resolved commands, execute nothing)",
		"Save campaign and return to menu",
		"Discard",
	}, 0) {
	case 0:
		return run(engine.RunOptions{})
	case 1:
		return dry()
	case 2:
		return save()
	default:
		fmt.Println("Discarded.")
		return nil
	}
}

// selectTools builds the toggle list from the catalog. Exactly the tools of the
// chosen profile are pre-selected (Custom starts EMPTY); every item can be
// toggled. Recommended tools left out are flagged afterwards.
func (a *App) selectTools(profile catalog.Profile) (selectedIDs, omittedRecommended []string) {
	inProfile := map[string]bool{}
	for _, id := range profile.Tools {
		inProfile[id] = true
	}
	recommended := map[string]string{}
	var items []toggleItem
	t, rich := a.p.themed()
	var ck *preflight.Checker
	if rich {
		ck = preflight.New(a.toolManager())
	}
	for _, def := range a.Catalog.Tools {
		tag := "(optional)"
		if def.Mandatory {
			tag = "(recommended)"
			recommended[def.ID] = def.Name
		}
		if def.Integration != nil {
			tag = "(integration)"
		}
		it := toggleItem{
			ID:    def.ID,
			Label: fmt.Sprintf("%-18s [%s] %s", def.Name, def.Category, tag),
			// The profile alone decides the preset, but never selects an integration.
			Enabled: inProfile[def.ID] && def.Integration == nil,
			Locked:  false, // recommended tools are deselectable
		}
		if rich {
			it.Rich = toolRow(t, def, ck.Tool(def).State)
		}
		items = append(items, it)
	}
	title := fmt.Sprintf("Select tools (profile '%s' preset; toggle any):", profile.Name)
	if len(profile.Tools) == 0 {
		title = fmt.Sprintf("Select tools (profile '%s' starts EMPTY; enable each tool you want):", profile.Name)
	}
	a.printUnlisted()
	items = a.p.multiToggle(title, items)

	selected := map[string]bool{}
	var out []string
	for _, it := range items {
		if it.Enabled {
			out = append(out, it.ID)
			selected[it.ID] = true
		}
	}
	// Flag recommended tools the operator chose not to run.
	var omitted []string
	for id, name := range recommended {
		if !selected[id] {
			omitted = append(omitted, name)
		}
	}
	sort.Strings(omitted)
	if len(omitted) > 0 && len(out) > 0 && !rich {
		fmt.Printf("\n  NOTE: recommended tool(s) not selected: %s\n", strings.Join(omitted, ", "))
		fmt.Println("  (recorded in the campaign summary)")
	}
	return out, omitted
}

// configureParameters lets the operator view and edit the supported parameters
// (args) of the selected tools' tasks, reset to the shipped defaults, save the
// edits as the on-disk default, and validate before confirming. What is edited
// for an integration holds for this campaign only: it is returned, by task id,
// and the approved definition stays as it is.
func (a *App) configureParameters(selected []string) map[string][]string {
	if !a.p.yesNo("\nView / edit tool parameters before running?", false) {
		return nil
	}
	forThisCampaign := map[string][]string{}
	// Pristine embedded defaults (for reset), independent of on-disk overrides.
	defaults := map[string][]string{}
	if pristine, err := catalog.Load("", a.Config.DemoMode); err == nil {
		for _, d := range pristine.Tools {
			for _, td := range d.Tasks {
				defaults[td.ID] = append([]string(nil), td.Args...)
			}
		}
	}
	sel := map[string]bool{}
	for _, id := range selected {
		sel[id] = true
	}
	for _, def := range a.Catalog.Tools {
		if !sel[def.ID] {
			continue
		}
		edited := false
		if def.Integration != nil {
			for _, td := range def.Tasks { // td is a copy
				changed := false
				a.editTaskArgs(def, &td, append([]string(nil), td.Args...), integration.CheckArgs, &changed)
				if changed {
					forThisCampaign[td.ID] = td.Args
				}
			}
			continue
		}
		for ti := range def.Tasks {
			td := &def.Tasks[ti]
			a.editTaskArgs(def, td, defaults[td.ID], catalog.ValidateArgs, &edited)
		}
		if edited {
			if a.p.yesNo(fmt.Sprintf("  Save edited parameters for %s as the on-disk default?", def.Name), false) {
				if err := a.saveToolDef(def); err != nil {
					fmt.Println("  save failed:", err)
				} else {
					fmt.Println("  saved to data/tools/" + def.ID + ".json")
				}
			}
		}
	}
	return forThisCampaign
}

func (a *App) editTaskArgs(def *model.ToolDef, td *model.TaskDef, deflt []string, check func([]string) string, edited *bool) {
	for {
		fmt.Printf("\n  %s — %s\n", def.Name, td.Name)
		fmt.Printf("    args: %s\n", strings.Join(td.Args, " "))
		fmt.Println("    [Enter]=keep · type new args · 'r'=reset to default")
		raw := strings.TrimSpace(a.p.line("    > "))
		switch raw {
		case "":
			return
		case "r":
			if deflt != nil {
				td.Args = append([]string(nil), deflt...)
				*edited = true
				fmt.Println("    reset to default")
			}
			return
		default:
			newArgs := strings.Fields(raw)
			if bad := check(newArgs); bad != "" {
				fmt.Println(a.p.st().Attention("    invalid: " + bad))
				continue
			}
			td.Args = newArgs
			*edited = true
			return
		}
	}
}

// argsForDisplay renders a task's arguments for the operator (empty list: "(none)").
func argsForDisplay(args []string) string {
	if len(args) == 0 {
		return "(none)"
	}
	return strings.Join(args, " ")
}

// saveToolDef persists a (possibly edited) tool definition to the on-disk
// override directory, so the edits become the default next time. The source (the
// version pin) is taken from disk, not from memory: it may have been moved by an
// approval since this program was started.
func (a *App) saveToolDef(def *model.ToolDef) error {
	onDisk, err := catalog.Load(a.Paths.DataDir, a.Config.DemoMode)
	if err != nil {
		return err
	}
	if kept, err := catalog.KeepToolFile(a.Paths.DataDir, def.ID, onDisk); err != nil {
		return err
	} else if kept != "" {
		fmt.Println("  the file held more than this program uses: it is kept as " + kept)
	}
	saved := *def
	if cur := onDisk.Tool(def.ID); cur != nil {
		saved.Source = cur.Source
	}
	dir := filepath.Join(a.Paths.DataDir, "tools")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(&saved, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, def.ID+".json"), b, 0o644)
}

// configureContexts optionally lets the operator set a per-task execution
// context, defaulting to each tool's recommended context.
func (a *App) configureContexts(selected []string, c *model.Campaign) map[string]model.ExecContext {
	contexts := map[string]model.ExecContext{}
	fmt.Println("\nExecution context = the Windows identity each task runs as:")
	if !c.HasAdmin {
		fmt.Println("  (no administrative rights declared: only Standard User and Domain User are available)")
	}
	fmt.Println("  Standard User        — your current, non-elevated account")
	fmt.Println("  Local Administrator  — elevated via a native UAC prompt")
	fmt.Println("  Domain User/Admin    — alternate domain credentials (entered at run time, never stored)")
	if a.Elevated {
		fmt.Println("  NOTE: this orchestrator is ELEVATED — Standard User tasks would run elevated and will be blocked.")
	}
	if !a.p.yesNo("Customize execution context per task? (otherwise each tool's recommended context is used)", false) {
		return contexts
	}
	ctxOptions := []model.ExecContext{
		model.CtxStandardUser, model.CtxLocalAdmin, model.CtxDomainUser, model.CtxDomainAdmin,
	}
	if !c.HasAdmin {
		ctxOptions = []model.ExecContext{model.CtxStandardUser, model.CtxDomainUser}
	}
	labels := make([]string, len(ctxOptions))
	for i, cx := range ctxOptions {
		labels[i] = cx.Label()
	}
	sel := map[string]bool{}
	for _, id := range selected {
		sel[id] = true
	}
	for _, def := range a.Catalog.Tools {
		if !sel[def.ID] {
			continue
		}
		for _, td := range def.Tasks {
			def := def
			cur := def.DefaultContext
			if !c.HasAdmin {
				cur = cur.NonAdminEquivalent()
			}
			deflt := indexOfContext(ctxOptions, cur)
			fmt.Printf("\nTask: %s (%s)\n", td.Name, def.Name)
			choice := a.p.choice("  Execution context:", labels, deflt)
			contexts[td.ID] = ctxOptions[choice]
		}
	}
	return contexts
}

func (a *App) printPlan(c *model.Campaign) {
	if a.richPlan(c) {
		return
	}
	fmt.Println(a.p.st().Title("\n=== Execution plan ==="))
	fmt.Printf("Client: %s   Campaign: %s   Domain: %s\n", c.Client, c.ID, c.Domain)
	fmt.Printf("Output: %s\n\n", c.OutputDir)
	fmt.Printf("  %-3s %-16s %-28s %-20s %-8s\n", "#", "Tool", "Task", "Context", "Type")
	fmt.Println("  " + strings.Repeat("-", 84))
	n := 0
	for _, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		n++
		typ := "auto"
		switch {
		case t.Manual:
			typ = "manual"
		case t.Interactive:
			typ = "interactive"
		}
		fmt.Printf("  %-3d %-16s %-28s %-20s %-8s\n",
			n, trunc(t.ToolName, 16), trunc(t.Name, 28), t.Context.Label(), typ)
		// What will really be started: the arguments as planned. {{password}}
		// stays a placeholder; the secret is never printed.
		if !t.Manual {
			fmt.Printf("        args: %s\n", argsForDisplay(t.Args))
		}
	}
	fmt.Printf("\n  %d task(s) enabled.\n", n)
	for _, t := range c.Tasks {
		if t.Enabled && t.PlanNote != "" {
			fmt.Printf("  note: %s: %s\n", t.Name, t.PlanNote)
		}
	}
}

// --- helpers ---

func defaultCampaignID(client string) string {
	return "ADMUSTER-" + time.Now().Format("20060102")
}

func currentOperator() string {
	// Avoid leaking identity to files beyond the local username already present
	// in the environment record.
	return ""
}

// validateScope returns what the operator should look at again. addon is the
// catalogue's separately agreed tool, or nil.
func validateScope(c *model.Campaign, addon *model.ToolDef) []string {
	var w []string
	if strings.TrimSpace(c.Domain) == "" {
		w = append(w, "domain is empty")
	}
	if !strings.Contains(c.Domain, ".") {
		w = append(w, "domain does not look like an FQDN")
	}
	if strings.TrimSpace(c.DomainController) == "" {
		w = append(w, "domain controller is empty")
	}
	if d, dc := strings.ToLower(strings.TrimSpace(c.Domain)), strings.ToLower(strings.TrimSpace(c.DomainController)); d != "" && dc != "" &&
		dc != d && !strings.HasSuffix(dc, "."+d) {
		w = append(w, "domain controller "+c.DomainController+" is not inside domain "+c.Domain+": the tools would query a different domain")
	}
	if addon != nil && c.BruteforceAddon && !c.HasAdmin && addon.DefaultContext.NeedsAdmin() {
		w = append(w, addon.Name+" enabled but no admin privileges declared (it requires "+addon.DefaultContext.Label()+")")
	}
	return w
}

// usualProfile is the answer Enter gives: the first profile that selects something.
func usualProfile(profiles []catalog.Profile) int {
	for i, p := range profiles {
		if len(p.Tools) > 0 {
			return i
		}
	}
	return 0
}

func indexOfMode(v string) int {
	switch strings.ToLower(v) {
	case "verbose":
		return 1
	case "debug":
		return 2
	default:
		return 0
	}
}

func indexOfContext(opts []model.ExecContext, c model.ExecContext) int {
	for i, o := range opts {
		if o == c {
			return i
		}
	}
	return 0
}

func sanitize(s string) string {
	s = strings.TrimSpace(s)
	repl := func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}
	return strings.Map(repl, s)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

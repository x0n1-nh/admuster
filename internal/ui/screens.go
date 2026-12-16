package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/defender"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
	"github.com/x0n1-nh/admuster/internal/preflight"
	"github.com/x0n1-nh/admuster/internal/protection"
)

func preflightBlocked(checks []preflight.TaskCheck) map[string]string {
	return preflight.BlockedReasons(checks)
}

// resumeCampaign opens an existing campaign and offers resume / selective rerun.
func (a *App) resumeCampaign() error {
	dirs := a.findCampaigns()
	var chosen string
	if len(dirs) > 0 {
		opts := make([]string, len(dirs)+1)
		for i, d := range dirs {
			opts[i] = d
		}
		opts[len(dirs)] = "Enter a path manually"
		idx := a.p.choice("\nSelect a campaign to open:", opts, 0)
		if idx < len(dirs) {
			chosen = dirs[idx]
		}
	}
	if chosen == "" {
		chosen = a.p.text("Campaign directory", "", true)
	}

	c, err := config.LoadCampaign(chosen)
	if err != nil {
		return fmt.Errorf("load campaign: %w", err)
	}
	c.OutputDir = chosen // normalize to the actual location
	// campaign.json is a plain file: its words must not move the cursor or hide.
	for _, s := range []*string{&c.Client, &c.ID, &c.Domain, &c.DomainController, &c.Profile} {
		*s = integration.Printable(*s)
	}
	c.Status = model.CampaignStatus(integration.Printable(string(c.Status)))
	c.Verbosity = integration.Printable(c.Verbosity)
	for _, t := range c.Tasks {
		for _, s := range []*string{&t.ToolName, &t.Name, &t.Error, &t.Diagnostic, &t.PlanNote, &t.ContextNote} {
			*s = integration.Printable(*s)
		}
		t.Status = model.Status(integration.Printable(string(t.Status)))
		t.Context = model.ExecContext(integration.Printable(string(t.Context)))
	}

	a.refreshIntegrations()
	a.printTaskStatus(c)

	for {
		action := a.p.choice("\nAction:", []string{
			"Resume (run pending/failed/blocked tasks)",
			"Selective rerun (choose tasks)",
			"Re-finalize outputs (manifest, archive, summary)",
			"Dry-run",
			fmt.Sprintf("Change console verbosity (current: %s)", campaignVerbosity(c, a.Config)),
			"Back",
		}, 0)
		if action == 4 {
			vi := a.p.choice("Console verbosity for this campaign:", []string{"Normal", "Verbose", "Debug"},
				indexOfMode(campaignVerbosity(c, a.Config)))
			c.Verbosity = []string{"normal", "verbose", "debug"}[vi]
			protection.Attach(c, a.protection, "save")
			if err := saveCampaign(c); err != nil {
				fmt.Println("save failed:", err)
			}
			continue
		}
		return a.resumeAction(c, action)
	}
}

// resumeAction runs the chosen resume-screen action.
func (a *App) resumeAction(c *model.Campaign, action int) error {
	switch action {
	case 0:
		if !a.reconcile(c, engine.RunOptions{Resume: true}) {
			return nil
		}
		opts, ok := a.resumeWithPreflight(c, engine.RunOptions{Resume: true})
		if !ok {
			return nil
		}
		return a.runCampaign(c, opts)
	case 1:
		ids := a.pickTasks(c)
		if len(ids) == 0 {
			fmt.Println("no tasks selected.")
			return nil
		}
		if !a.reconcile(c, engine.RunOptions{Only: ids}) {
			return nil
		}
		opts, ok := a.resumeWithPreflight(c, engine.RunOptions{Only: ids})
		if !ok {
			return nil
		}
		return a.runCampaign(c, opts)
	case 2:
		// Saved before finalising: the checksum manifest covers campaign.json.
		if a.protection != nil {
			protection.Attach(c, a.protection, "re-finalize")
			if err := saveCampaign(c); err != nil {
				return fmt.Errorf("save campaign: %w", err)
			}
		}
		layout := output.NewLayout(c.OutputDir)
		if err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor()); err != nil {
			a.sayArchiveLeft(c) // the plain style said it in finalize
			return err
		}
		a.printRunSummary(c, layout)
		a.p.pause("")
		a.offerPendingRemoval()
		return nil
	case 3:
		// A dry-run shows what would run. The saved campaign keeps its tasks.
		shown := *c
		shown.Tasks = slices.Clone(c.Tasks)
		if !a.reconcile(&shown, engine.RunOptions{Resume: true}) {
			return nil
		}
		checks := a.preflightTasks(&shown, engine.RunOptions{Resume: true})
		err := a.runCampaign(&shown, engine.RunOptions{DryRun: true, Resume: true, Blocked: preflightBlocked(checks)})
		c.Protection = shown.Protection
		return errors.Join(err, saveCampaign(c))
	default:
		return nil
	}
}

func (a *App) findCampaigns() []string {
	var out []string
	seen := map[string]bool{}
	roots := []string{a.Config.DefaultOutputRoot}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			dir := filepath.Join(root, e.Name())
			if _, err := os.Stat(config.CampaignStatePath(dir)); err == nil && !seen[dir] {
				out = append(out, dir)
				seen[dir] = true
			}
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

func (a *App) printTaskStatus(c *model.Campaign) {
	if a.richTaskStatus(c) {
		return
	}
	st := a.p.st()
	fmt.Println(st.Title(fmt.Sprintf("\n=== Campaign %s / %s ===", c.Client, c.ID)))
	fmt.Printf("Domain: %s   DC: %s   Profile: %s   Status: %s   Verbosity: %s\n\n",
		c.Domain, c.DomainController, c.Profile, orDefault(paintCampaign(st, c.Status), "-"), campaignVerbosity(c, a.Config))
	fmt.Printf("  %-3s %-16s %-26s %-16s %-10s %s\n", "#", "Tool", "Task", "Context", "Status", "Exit")
	fmt.Println("  " + strings.Repeat("-", 84))
	for i, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		fmt.Printf("  %-3d %-16s %-26s %-16s %s %d\n",
			i+1, trunc(t.ToolName, 16), trunc(t.Name, 26), t.Context.Label(), st.Status(t.Status, fmt.Sprintf("%-10s", t.Status)), t.ExitCode)
		if !t.Manual {
			fmt.Printf("        args: %s\n", trunc(integration.Printable(argsForDisplay(t.Args)), 100))
		}
		if t.Status != model.StatusCompleted && t.Error != "" {
			fmt.Printf("        %s\n", trunc(t.Error, 100))
			if t.Diagnostic != "" {
				fmt.Printf("        cause: %s\n", trunc(t.Diagnostic, 100))
			}
		}
	}
}

func (a *App) pickTasks(c *model.Campaign) []string {
	var items []toggleItem
	for _, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		it := toggleItem{
			ID:    t.ID,
			Label: fmt.Sprintf("%-16s %-26s [%s]", trunc(t.ToolName, 16), trunc(t.Name, 26), a.p.st().Status(t.Status, string(t.Status))),
		}
		if th, rich := a.p.themed(); rich {
			it.Rich = fmt.Sprintf("%-16s %-26s ", trunc(shown(t.ToolName), 16), trunc(shown(t.Name), 26)) + richTaskState(th, t.Status)
		}
		items = append(items, it)
	}
	items = a.p.multiToggle("Select tasks to rerun:", items)
	var ids []string
	for _, it := range items {
		if it.Enabled {
			ids = append(ids, it.ID)
		}
	}
	return ids
}

// defenderScreen runs the read-only Windows Defender check.
func (a *App) defenderScreen(ctx context.Context) {
	if t, rich := a.p.themed(); rich {
		fmt.Println(crumbs(t, "Windows Defender check"))
		fmt.Println(t.Paint(console.ToneFaint, "  Reading the state; nothing is changed."))
		printDefenderRich(t, defender.Check(ctx))
		a.p.pause("")
		return
	}
	fmt.Println(a.p.st().Title("\n=== Windows Defender status (read-only) ==="))
	st := defender.Check(ctx)
	printDefender(st)
	a.p.pause("")
}

func printDefender(st *defender.Status) {
	if st == nil {
		fmt.Println("  no data")
		return
	}
	if !st.Available && len(st.Errors) > 0 {
		fmt.Println("  Defender status unavailable:")
		for _, e := range st.Errors {
			fmt.Println("   - " + e)
		}
		return
	}
	fmt.Printf("  Antivirus enabled   : %s\n", st.AntivirusEnabled)
	fmt.Printf("  Real-time protection: %s\n", st.RealTimeProtection)
	fmt.Printf("  Tamper protection   : %s\n", st.TamperProtection)
	fmt.Printf("  Service state       : %s\n", st.ServiceState)
	fmt.Printf("  Engine version      : %s\n", st.AMEngineVersion)
	fmt.Printf("  Signature version   : %s\n", st.AMSignatureVersion)
	fmt.Printf("  Product version     : %s\n", st.AMProductVersion)
	fmt.Printf("  Signatures updated  : %s\n", st.SignatureLastUpdated)
	for _, e := range st.Errors {
		fmt.Println("  warning: " + e)
	}
}

// settingsScreen edits and persists application settings.
func (a *App) settingsScreen() {
	for {
		if !a.richSettings() {
			fmt.Println(a.p.st().Title("\n=== Settings ==="))
			fmt.Printf("  1) Offline mode        : %v\n", a.Config.OfflineMode)
			fmt.Printf("  2) Verbosity           : %s\n", orDefault(a.Config.Verbosity, "normal"))
			fmt.Printf("  3) Offer AES-256 archive option: %v  (the standard ZIP stays the default)\n", a.Config.ProtectArchives)
			fmt.Printf("  4) Default timeout (s) : %d\n", a.Config.DefaultTimeoutSecs)
			fmt.Printf("  5) Default output root : %s\n", a.Config.DefaultOutputRoot)
			fmt.Printf("  6) Tools directory     : %s\n", a.Config.ToolsDir)
			disp, why := console.SelectDisplay(a.Config.ConsoleMode)
			fmt.Printf("  7) Console display     : %s -> %s (%s)\n", orDefault(a.Config.ConsoleMode, "auto"), disp.Name(), why)
		}
		choice := a.p.choice("Edit:", []string{
			"Toggle offline mode",
			"Set verbosity",
			"Toggle AES-256 archive option",
			"Set default timeout",
			"Set default output root",
			"Set console display (auto / dynamic / plain)",
			"Save & back",
		}, 6)
		switch choice {
		case 0:
			a.Config.OfflineMode = !a.Config.OfflineMode
		case 1:
			m := a.p.choice("Verbosity:", []string{"normal", "verbose", "debug"}, 0)
			a.Config.Verbosity = []string{"normal", "verbose", "debug"}[m]
		case 2:
			a.Config.ProtectArchives = !a.Config.ProtectArchives
		case 3:
			v := a.p.text("Default timeout seconds", strconv.Itoa(a.Config.DefaultTimeoutSecs), true)
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				a.Config.DefaultTimeoutSecs = n
			}
		case 4:
			a.Config.DefaultOutputRoot = a.p.text("Default output root", a.Config.DefaultOutputRoot, true)
		case 5:
			fmt.Println("  auto    : dynamic redraw on an interactive VT console >= 60x20, else plain")
			fmt.Println("  dynamic : full-screen view redrawn in place")
			fmt.Println("  plain   : one line per event, no cursor control (best for RDP/Hyper-V sessions or logs)")
			m := a.p.choice("Console display:", []string{"auto", "dynamic", "plain"}, 0)
			a.Config.ConsoleMode = []string{"auto", "dynamic", "plain"}[m]
		default:
			if err := config.SaveAppConfig(a.Paths, a.Config); err != nil {
				fmt.Println("save failed:", err)
			} else {
				fmt.Println("settings saved.")
			}
			return
		}
	}
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

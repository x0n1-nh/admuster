package ui

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// ensureToolsReady offers to acquire selected tools that are MISSING (the
// preflight that follows reports every other readiness state). It asks only
// when at least one missing tool can actually be acquired now: manual-source
// tools can always be imported; downloads need online mode.
func (a *App) ensureToolsReady(ctx context.Context, selected []string, offline bool) {
	tm := a.toolManager()
	ck := preflight.New(tm)
	offline = offline || a.Config.OfflineMode
	var missing, acquirable []*model.ToolDef
	for _, id := range selected {
		def := a.Catalog.Tool(id)
		if def == nil || def.Integration != nil { // an integration's file has its own import
			continue
		}
		if ck.Tool(def).State != preflight.MissingTool {
			continue
		}
		missing = append(missing, def)
		switch def.Source.Type {
		case model.SourceManual, model.SourceEmbedded:
			acquirable = append(acquirable, def)
		case model.SourceGitHubRelease, model.SourceURL:
			if !offline {
				acquirable = append(acquirable, def)
			}
		}
	}
	if len(missing) == 0 {
		return
	}
	names := make([]string, len(missing))
	for i, d := range missing {
		names[i] = d.Name
	}
	if t, rich := a.p.themed(); rich {
		lines := []string{fmt.Sprintf("%d selected tool(s) missing:", len(missing))}
		for _, n := range names {
			lines = append(lines, "  "+t.Glyph("dot")+" "+shown(n))
		}
		if len(acquirable) == 0 {
			lines = append(lines, "", "None can be acquired now (offline: downloads disabled).", "They will be reported by the preflight.")
		}
		fmt.Println()
		for _, l := range t.Card("Tools to get", console.ToneAttention, lines) {
			fmt.Println(l)
		}
		if len(acquirable) == 0 {
			return
		}
	} else {
		fmt.Println(a.p.st().Title("\n=== Tool acquisition ==="))
		fmt.Printf("  %d selected tool(s) missing: %s\n", len(missing), strings.Join(names, ", "))
		if len(acquirable) == 0 {
			fmt.Println("  None can be acquired now (offline: downloads disabled). They will be reported by the preflight.")
			return
		}
	}
	if !a.p.yesNo(fmt.Sprintf("  Acquire %d of them now (download / import / unpack)?", len(acquirable)), true) {
		return
	}
	for _, def := range acquirable {
		a.acquireTool(ctx, tm, def, offline)
	}
}

// acquireTool downloads or imports a single tool based on its source type.
func (a *App) acquireTool(ctx context.Context, tm *toolmgr.Manager, def *model.ToolDef, offline bool) {
	switch def.Source.Type {
	case model.SourceManual:
		fmt.Printf("\n%s requires an approved portable copy.\n", def.Name)
		if def.Source.Notes != "" {
			fmt.Println("  note:", def.Source.Notes)
		}
		path := a.p.text("  Path to file or zip to import (blank to skip)", "", false)
		if path == "" {
			return
		}
		ver := a.p.text("  Version label", "imported", false)
		info, err := tm.ImportPortable(def, path, ver)
		if err != nil {
			fmt.Println("  import failed:", err)
			return
		}
		fmt.Printf("  imported %s (sha256 %s)\n", info.Version, short(info.SHA256))
	case model.SourceBuiltin:
		fmt.Printf("%s is bundled with the orchestrator; restart it to re-extract the script.\n", def.Name)
	case model.SourceEmbedded:
		if info, ok := tm.Installed(def.ID); ok && info.Pinned {
			fmt.Printf("\n%s: an imported copy (%s) is in place. To replace it use Tool Manager > Download / update.\n", def.Name, info.Version)
			return
		}
		if !a.confirmUnpack(tm, def) {
			return
		}
		info, err := tm.Install(ctx, def, false)
		if err != nil {
			fmt.Println("  not unpacked:", err)
			return
		}
		fmt.Printf("  unpacked %s (sha256 %s)\n", info.Version, short(info.SHA256))
	default:
		if offline || a.Config.OfflineMode {
			fmt.Printf("%s: offline mode, cannot download. Import a portable copy via the Tool Manager.\n", def.Name)
			return
		}
		fmt.Printf("Downloading %s ...\n", def.Name)
		info, err := tm.Install(ctx, def, false)
		if err != nil {
			fmt.Println("  install failed:", err)
			return
		}
		fmt.Printf("  installed %s (sha256 %s)\n", info.Version, short(info.SHA256))
	}
}

// confirmUnpack asks before a script carried inside the program is written to
// disk: doing so can raise alerts on the machine.
func (a *App) confirmUnpack(tm *toolmgr.Manager, def *model.ToolDef) bool {
	fmt.Printf("\n%s is carried inside the program. Writing it to %s\n", def.Name, filepath.Join(tm.ToolsDir, def.ID))
	fmt.Println("  is likely to raise an antivirus or EDR alert on this machine.")
	if !a.p.yesNo("  Write it to disk now?", false) {
		fmt.Println("  Not written.")
		return false
	}
	return true
}

// toolManagerScreen is the standalone Tool Manager menu.
func (a *App) toolManagerScreen() {
	tm := a.toolManager()
	for {
		a.refreshIntegrations()
		a.printToolTable(tm)
		choice := a.p.choice("\nTool Manager:", []string{
			"Check for updates (online)",
			"Download / update a tool",
			"Import a portable copy",
			"Pin / unpin a version",
			"Verify a file hash",
			"Integrations (local tools you add)",
			"Back",
		}, 6)
		switch choice {
		case 0:
			a.checkUpdates(tm)
		case 1:
			a.downloadTool(tm)
		case 2:
			a.importTool(tm)
		case 3:
			a.pinTool(tm)
		case 4:
			a.verifyHash(tm)
		case 5:
			a.integrationsScreen()
		default:
			return
		}
	}
}

func (a *App) printToolTable(tm *toolmgr.Manager) {
	if a.richToolTable(tm) {
		return
	}
	st := a.p.st()
	fmt.Println(st.Title("\n=== Supported tools ==="))
	// Separate concerns: local availability, known version, source, verification,
	// and readiness are distinct columns — not a single ambiguous "Installed".
	fmt.Printf("  %-16s %-9s %-13s %-6s %-14s %-12s %s\n",
		"Tool", "Required", "Source", "Local", "Version", "Verify", "Ready")
	fmt.Println("  " + strings.Repeat("-", 92))
	ck := preflight.New(tm)
	var details []string
	for _, def := range a.Catalog.Tools {
		req := "optional"
		if def.Mandatory {
			req = "MANDATORY"
		}
		// Local availability from resolution; readiness from the preflight
		// (tool present AND prerequisites such as a PowerShell module).
		local := "n/a"
		if def.Executable != "" || def.Interpreter != "" {
			if exe, err := tm.ResolveExecutable(def); err == nil && exe != "" {
				local = "yes"
			} else {
				local = "no"
			}
		}
		r := ck.Tool(def)
		ready := paintReady(st, r.State, string(r.State))
		if r.State != preflight.Ready && r.State != preflight.NotApplicable && r.State != preflight.MissingTool {
			details = append(details, fmt.Sprintf("  %s: %s — %s", def.Name, ready, r.Detail))
		}
		version, verify := "-", "-"
		if info, ok := tm.Installed(def.ID); ok {
			version = info.Version
			if info.Pinned {
				version += " (pinned)"
			}
			switch {
			case info.Signature == "N/A (simulated tool)":
				verify = "simulated"
			case info.Integrity != "":
				verify = info.Integrity
			case info.Signature != "":
				verify = info.Signature
			}
		}
		fmt.Printf("  %-16s %-9s %-13s %-6s %-14s %-12s %s\n",
			trunc(def.Name, 16), req, trunc(string(def.Source.Type), 13), local,
			trunc(version, 14), trunc(verify, 12), ready)
	}
	if len(details) > 0 {
		fmt.Println("\n  Readiness details:")
		for _, d := range details {
			fmt.Println(d)
		}
	}
}

// pickTool asks for one tool. It returns nil, after saying so, when there is none.
func (a *App) pickTool(prompt string) *model.ToolDef {
	// Integrations are not offered: these menus do not compare a file with the
	// definition the operator approved.
	tools := a.Catalog.Own()
	if len(tools) == 0 {
		a.noTools()
		return nil
	}
	names := make([]string, len(tools))
	for i, d := range tools {
		names[i] = d.Name
	}
	idx := a.p.choice(prompt, names, 0)
	return tools[idx]
}

func (a *App) noTools() {
	fmt.Println("\nNo tools in this program.")
	a.p.pause("")
}

// checkUpdates shows, for every catalog tool, its pin, what is installed and the
// latest upstream version, then lets the operator review newer ones one by one.
// Checking changes nothing.
func (a *App) checkUpdates(tm *toolmgr.Manager) {
	if a.Config.OfflineMode {
		fmt.Println("\nOffline mode is enabled: the update check is disabled and nothing is contacted.")
		fmt.Println("Turn offline mode off in Settings to check for newer versions.")
		a.p.pause("")
		return
	}
	if len(a.Catalog.Own()) == 0 {
		a.noTools()
		return
	}
	ctx := context.Background()
	t, rich := a.p.themed()
	note := func(tone console.Tone, s string) {
		if !rich {
			fmt.Printf("      %s\n", s)
			return
		}
		for _, l := range wrapKeepIndent("      "+shown(s), max(t.Width, 30)) {
			fmt.Println(t.Paint(tone, l))
		}
	}
	if rich {
		fmt.Println(crumbs(t, "Tool Manager", "Updates"))
		fmt.Println(t.Paint(console.ToneInfo, t.Fit("  Checking for newer releases. Checking changes nothing.")))
		fmt.Println()
		fmt.Println(t.Paint(console.ToneInfo, updateRow(t, "Tool", "Pinned", "Installed", "Latest", "Result")))
	} else {
		fmt.Println("\nChecking for newer releases. Checking changes nothing.")
		fmt.Printf("\n  %-16s %-15s %-14s %-12s %s\n", "Tool", "Pinned", "Installed", "Latest", "Result")
		fmt.Println("  " + strings.Repeat("-", 92))
	}
	var newer []toolmgr.UpdateReport
	for _, def := range a.Catalog.Own() {
		r := tm.CheckUpdate(ctx, def)
		if rich {
			fmt.Println(updateRow(t, r.Name, orDefault(r.Pinned, "-"), orDefault(r.Installed, "-"), orDefault(r.Latest, "-"), paintUpdateRich(t, r.State)))
		} else {
			fmt.Printf("  %-16s %-15s %-14s %-12s %s\n", trunc(r.Name, 16), trunc(orDefault(r.Pinned, "-"), 15),
				trunc(orDefault(r.Installed, "-"), 14), trunc(orDefault(r.Latest, "-"), 12), paintUpdate(a.p.st(), r.State))
		}
		// Only a release download can be reviewed here; anything else that has
		// news says what to do instead.
		if r.Reviewable() {
			newer = append(newer, r)
		} else if r.Detail != "" && r.State != toolmgr.UpdateUpToDate {
			note(console.ToneInfo, r.Detail)
		}
		if r.ApprovedAt != "" {
			note(console.ToneFaint, "this pin was approved by the operator on "+r.ApprovedAt)
		}
		if r.InstalledIsNotPin {
			if rich {
				note(console.ToneAttention, "the installed copy is not the pinned version: use 'Download / update a tool'")
			} else {
				fmt.Println(a.p.st().Attention("      the installed copy is not the pinned version: use 'Download / update a tool'"))
			}
		}
	}
	for len(newer) > 0 && !a.p.eof {
		options := make([]string, 0, len(newer)+1)
		for _, r := range newer {
			options = append(options, fmt.Sprintf("Review %s %s -> %s", r.Name, r.Pinned, r.Latest))
		}
		options = append(options, "Back")
		i := a.p.choice("\nNewer versions (each is shown in full before anything changes):", options, len(newer))
		if i >= len(newer) {
			break
		}
		if a.reviewUpdate(ctx, tm, newer[i]) {
			newer = slices.Delete(newer, i, i+1)
		}
	}
	a.p.pause("")
}

// reviewUpdate fetches one newer release, shows the old and the new pin and, only
// on an explicit yes, moves the pin. It reports whether the pin moved.
func (a *App) reviewUpdate(ctx context.Context, tm *toolmgr.Manager, r toolmgr.UpdateReport) bool {
	def := a.Catalog.Tool(r.ToolID)
	fmt.Printf("\nDownloading %s %s to compute its SHA-256. Nothing changes until you approve.\n", def.Name, r.Latest)
	c, err := tm.FetchCandidate(ctx, def, r.Latest)
	if err != nil {
		fmt.Println("  not fetched:", err)
		fmt.Println("  The pin is unchanged.")
		return false
	}
	defer c.Discard() // removes the download unless it was approved

	if t, rich := a.p.themed(); rich {
		in := inner(t)
		lines := kvLines(t, "current pin", def.Source.Tag, 13, in, false)
		lines = append(lines, kvLines(t, "  sha256", orDefault(def.Source.SHA256, "(none recorded)"), 13, in, true)...)
		lines = append(lines, kvLines(t, "new version", c.Version, 13, in, false)...)
		lines = append(lines, kvLines(t, "  sha256", c.SHA256, 13, in, true)...)
		lines = append(lines, kvLines(t, "  file", c.AssetName, 13, in, false)...)
		fmt.Println()
		printCard(t, "Update of "+def.Name, console.ToneAttention, lines)
	} else {
		fmt.Printf("\n  current pin : %s\n", def.Source.Tag)
		fmt.Printf("    sha256    : %s\n", orDefault(def.Source.SHA256, "(none recorded)"))
		fmt.Printf("  new version : %s\n", c.Version)
		fmt.Printf("    sha256    : %s\n", c.SHA256)
		fmt.Printf("    file      : %s\n", c.AssetName)
	}
	if c.PublishedSHA256 != "" {
		fmt.Println("  GitHub's digest for this file matches: the download is intact. That does not show")
		fmt.Println("  the release is trustworthy.")
	} else {
		fmt.Println("  GitHub publishes no digest for this file: the SHA-256 is simply what was received.")
	}
	fmt.Println("  Compare it with a value from the author, if one is published, before approving.")
	if !a.p.yesNo(fmt.Sprintf("  Approve %s %s as the pinned version?", def.Name, c.Version), false) {
		fmt.Println("  Not approved. Nothing changed.")
		return false
	}
	updated, err := tm.Approve(a.Paths.DataDir, def, c, time.Now())
	if err != nil {
		fmt.Println("  the pin was not changed:", err)
		return false
	}
	// Only the source: parameter edits made in this session stay as they are.
	def.Source = updated.Source
	fmt.Printf("  %s is now pinned at %s (data\\tools\\%s.json).\n", def.Name, c.Version, def.ID)
	fmt.Println("  It is not installed yet: use 'Download / update a tool'.")
	return true
}

func (a *App) downloadTool(tm *toolmgr.Manager) {
	def := a.pickTool("\nSelect a tool to download/update:")
	if def == nil {
		return
	}
	force := false
	if info, ok := tm.Installed(def.ID); ok && info.Pinned {
		force = a.p.yesNo(fmt.Sprintf("%s is pinned at %s. Override the pin?", def.Name, info.Version), false)
		if !force {
			return
		}
	}
	if def.Source.Type == model.SourceEmbedded && !a.confirmUnpack(tm, def) {
		a.p.pause("")
		return
	}
	info, err := tm.Install(context.Background(), def, force)
	if err != nil {
		fmt.Println("install failed:", err)
		if def.Source.Type == model.SourceManual {
			fmt.Println("  (this tool is manual-source; use 'Import a portable copy')")
		}
		a.p.pause("")
		return
	}
	fmt.Printf("installed %s %s (sha256 %s)\n", def.Name, info.Version, short(info.SHA256))
	a.p.pause("")
}

func (a *App) importTool(tm *toolmgr.Manager) {
	def := a.pickTool("\nSelect a tool to import a portable copy for:")
	if def == nil {
		return
	}
	path := a.p.text("Path to file or zip", "", true)
	ver := a.p.text("Version label", "imported", false)
	info, err := tm.ImportPortable(def, path, ver)
	if err != nil {
		fmt.Println("import failed:", err)
		a.p.pause("")
		return
	}
	fmt.Printf("imported %s %s (sha256 %s), pinned.\n", def.Name, info.Version, short(info.SHA256))
	a.p.pause("")
}

func (a *App) pinTool(tm *toolmgr.Manager) {
	def := a.pickTool("\nSelect a tool to pin/unpin:")
	if def == nil {
		return
	}
	info, ok := tm.Installed(def.ID)
	if !ok {
		fmt.Println("tool is not installed.")
		a.p.pause("")
		return
	}
	pin := !info.Pinned
	if err := tm.Pin(def.ID, pin); err != nil {
		fmt.Println("error:", err)
	} else {
		fmt.Printf("%s is now %s.\n", def.Name, map[bool]string{true: "pinned", false: "unpinned"}[pin])
	}
	a.p.pause("")
}

func (a *App) verifyHash(tm *toolmgr.Manager) {
	path := a.p.text("Path to file", "", true)
	expected := a.p.text("Expected SHA-256 (blank to just compute)", "", false)
	if expected == "" {
		sum, err := toolmgr.FileSHA256(path)
		if err != nil {
			fmt.Println("error:", err)
		} else {
			fmt.Println("SHA-256:", sum)
		}
		a.p.pause("")
		return
	}
	ok, got, err := toolmgr.VerifyHash(path, expected)
	if err != nil {
		fmt.Println("error:", err)
	} else if ok {
		fmt.Println("MATCH:", got)
	} else {
		fmt.Printf("MISMATCH\n  expected: %s\n  actual:   %s\n", expected, got)
	}
	a.p.pause("")
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

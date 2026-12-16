package ui

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/defender"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// crumbs is where a screen is: "Tool Manager › Integrations › extra".
func crumbs(t console.Theme, parts ...string) string {
	sep := map[bool]string{true: " › ", false: " > "}[t.Unicode]
	for i := range parts {
		parts[i] = shown(parts[i])
	}
	return "\n" + t.Rule(strings.Join(parts, sep))
}

// wrapValue breaks a value into lines of at most n characters: at spaces
// where it has them, anywhere where it has none.
func wrapValue(s string, n int) []string {
	n = max(n, 8)
	var out []string
	for _, l := range wrapKeepIndent(s, n) {
		out = append(out, chunks(l, n)...)
	}
	return out
}

// fingerprint is a SHA-256 in groups of eight characters, as many groups on a
// line as fit in n columns.
func fingerprint(sha string, n int) []string {
	if len(sha) != 64 {
		return wrapValue(sha, n)
	}
	per := max(1, (n+1)/9)
	var lines []string
	for i := 0; i < 8; i += per {
		var g []string
		for j := i; j < min(i+per, 8); j++ {
			g = append(g, sha[j*8:j*8+8])
		}
		lines = append(lines, strings.Join(g, " "))
	}
	return lines
}

// kvLines is a label and its value for a card: the value goes on under
// itself, never under the label, so a long value cannot pass for a row.
func kvLines(t console.Theme, key, value string, keyW, inner int, fp bool) []string {
	room := inner - keyW
	parts := wrapValue(shown(value), room)
	if fp {
		parts = fingerprint(value, room)
	}
	var out []string
	for i, p := range parts {
		k := ""
		if i == 0 {
			k = key
		}
		out = append(out, t.KV(k, p, keyW))
	}
	return out
}

func printCard(t console.Theme, title string, tone console.Tone, lines []string) {
	for _, l := range t.Card(shown(title), tone, lines) {
		fmt.Println(l)
	}
}

// inner is the room inside a card.
func inner(t console.Theme) int { return max(t.Width, 30) - 4 }

func glyphFor(t console.Theme, local string) string {
	switch local {
	case "yes":
		return t.Paint(console.ToneGood, t.Glyph("ok"))
	case "no":
		return t.Paint(console.ToneAttention, t.Glyph("ko"))
	}
	return t.Paint(console.ToneFaint, t.Glyph("dot"))
}

// richToolTable is the Tool Manager's table in a card. False when plain.
func (a *App) richToolTable(tm *toolmgr.Manager) bool {
	t, ok := a.p.themed()
	if !ok {
		return false
	}
	in := inner(t)
	wide := in >= 90
	nameW, verW := 14, 10
	if wide {
		nameW, verW = 18, 14
	}
	ell := t.Glyph("ellipsis")
	cell := func(s string, n int) string { return console.Pad(console.Fit(shown(s), n, ell), n) }
	head := cell("Tool", nameW) + " " + cell("Needed", 11) + " "
	if wide {
		head += cell("Source", 12) + " "
	}
	head += cell("Here", 4) + " " + cell("Version", verW) + " "
	if wide {
		head += cell("Verify", 12) + " "
	}
	lines := []string{t.Paint(console.ToneInfo, head+"Ready")}
	ck := preflight.New(tm)
	var details []string
	for _, def := range a.Catalog.Tools {
		need := t.Paint(console.ToneFaint, cell("optional", 11))
		if def.Mandatory {
			need = t.Paint(console.ToneInfo, cell("recommended", 11))
		}
		if def.Integration != nil {
			need = t.Paint(console.ToneIntegration, cell("integration", 11))
		}
		local := "n/a"
		if def.Executable != "" || def.Interpreter != "" {
			local = "no"
			if exe, err := tm.ResolveExecutable(def); err == nil && exe != "" {
				local = "yes"
			}
		}
		r := ck.Tool(def)
		if r.State != preflight.Ready && r.State != preflight.NotApplicable && r.State != preflight.MissingTool {
			details = append(details, shown(def.Name)+": "+strings.ToLower(string(r.State))+" - "+shown(r.Detail))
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
		row := t.Bold(cell(def.Name, nameW)) + " " + need + " "
		if wide {
			row += cell(string(def.Source.Type), 12) + " "
		}
		row += console.Pad(glyphFor(t, local), 4) + " " + cell(version, verW) + " "
		if wide {
			row += cell(verify, 12) + " "
		}
		lines = append(lines, row+paintState(t, r.State, strings.ToLower(string(r.State))))
	}
	fmt.Println(crumbs(t, "Tool Manager"))
	printCard(t, "Supported tools", console.ToneFaint, lines)
	for _, d := range details {
		for _, l := range wrapKeepIndent("  "+t.Glyph("warn")+" "+d, max(t.Width, 30)) {
			fmt.Println(t.Paint(console.ToneAttention, l))
		}
	}
	return true
}

// printIntegrationsRich is the list of integrations in a card.
func (a *App) printIntegrationsRich(t console.Theme, entries []integration.Entry) {
	fmt.Println(crumbs(t, "Tool Manager", "Integrations"))
	if len(entries) == 0 {
		fmt.Println(t.Paint(console.ToneInfo, t.Fit("  none. Importing a definition starts nothing and approves nothing.")))
		return
	}
	in := inner(t)
	ell := t.Glyph("ellipsis")
	nameW := max(in-16-1-8-1-1-9, 8)
	lines := []string{t.Paint(console.ToneInfo, console.Pad("Id", 16)+" "+console.Pad("Name", nameW)+" "+console.Pad("Version", 8)+" State")}
	for _, e := range entries {
		name, version := "-", "-"
		if e.Def != nil {
			name, version = e.Def.Name, e.Def.Version
		}
		tone := console.ToneAttention
		switch e.State {
		case integration.Approved:
			tone = console.ToneGood
		case integration.Disabled:
			tone = console.ToneInfo
		}
		lines = append(lines, t.Bold(console.Pad(console.Fit(shown(e.ID), 16, ell), 16))+" "+console.Pad(console.Fit(shown(name), nameW, ell), nameW)+" "+
			console.Pad(console.Fit(shown(version), 8, ell), 8)+" "+t.Paint(tone, strings.ToLower(string(e.State))))
		if e.Why != "" {
			for _, l := range wrapValue(shown(e.Why), in-4) {
				lines = append(lines, t.Paint(console.ToneInfo, "    "+l))
			}
		}
	}
	printCard(t, "Integrations", console.ToneIntegration, lines)
}

// printReviewRich is the review of an integration: what it is, what is
// approved, how it runs, each task. Nothing is cut; fingerprints are in groups.
func printReviewRich(t console.Theme, r integration.Review, signature string) {
	d := r.Def
	in := inner(t)
	const kw = 16
	kv := func(key, value string) []string { return kvLines(t, key, value, kw, in, false) }
	fp := func(key, value string) []string { return kvLines(t, key, value, kw, in, true) }
	fmt.Println(crumbs(t, "Tool Manager", "Integrations", d.ID))
	var def []string
	for _, l := range [][]string{kv("name", d.Name), kv("description", d.Description), kv("version", d.Version),
		kv("author", d.Provenance.Author), kv("origin", d.Provenance.Origin), kv("licence", d.Provenance.License),
		kv("reviewed by", orDefault(d.Provenance.ReviewedBy, "not stated")), fp("sha256", r.DefinitionSHA256)} {
		def = append(def, l...)
	}
	printCard(t, "Definition", console.ToneIntegration, def)

	names := make([]string, 0, len(r.Files))
	for n := range r.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	var file []string
	for _, l := range [][]string{kv("file", fmt.Sprintf("%s, version %s", d.Artifact.File, d.Artifact.Version)), fp("sha256", d.Artifact.SHA256),
		kv("signature", signature), kv("files approved", strconv.Itoa(len(names))), fp("files sha256", r.FilesSHA256)} {
		file = append(file, l...)
	}
	for i, n := range names {
		if i == maxFilesShown {
			file = append(file, kv("", fmt.Sprintf("and %d more NOT SHOWN: look in %s before you approve them", len(names)-i, filepath.Dir(r.Executable)))...)
			break
		}
		file = append(file, kv("", n)...)
	}
	if len(d.Run.WritesBeside) > 0 {
		file = append(file, kv("may write", strings.Join(d.Run.WritesBeside, ", ")+"   (NOT covered by the approval)")...)
		for _, n := range r.Allowed {
			file = append(file, kv("", "already there: "+n)...)
		}
	}
	printCard(t, "Tool file", console.ToneIntegration, file)

	start := r.Executable
	if d.Run.Interpreter != "none" {
		start = d.Run.Interpreter + " " + start
	}
	run := append(kv("starts", start), kv("as", d.Run.Context.Label())...)
	for _, q := range d.Requires {
		run = append(run, kv("needs", q.Kind+" "+q.Name)...)
		if q.Hint != "" {
			run = append(run, kv("its advice", q.Hint)...)
		}
	}
	if d.Parser != nil {
		run = append(run, kv("parser", *d.Parser+" (declared, not used)")...)
	}
	printCard(t, "How it runs", console.ToneIntegration, run)

	for _, task := range d.Tasks {
		how := "started by the program"
		if !d.ReadOnly() {
			how = "manual: the program never starts it"
		}
		lines := append(kv("how", how), kv("arguments", engine.ShowArgs(task.Args))...)
		lines = append(lines, kv("time limit", fmt.Sprintf("%d s", task.TimeoutSeconds))...)
		lines = append(lines, kv("exit code", map[bool]string{true: "must be 0", false: "any"}[task.ExpectExitZero])...)
		for _, o := range task.Outputs {
			need := "optional"
			if o.Required {
				need = "required"
			}
			lines = append(lines, kv("output", fmt.Sprintf("%s (%s, %s)", o.Glob, o.Format, need))...)
		}
		printCard(t, "Task "+task.ID+" ("+task.Name+")", console.ToneFaint, lines)
	}
	say := func(tone console.Tone, s string) {
		for _, l := range wrapKeepIndent("  "+s, max(t.Width, 30)) {
			fmt.Println(t.Paint(tone, l))
		}
	}
	if d.ReadOnly() {
		say(console.ToneInfo, "The author declares this tool read-only. The program cannot verify that.")
	} else {
		say(console.ToneAttention, fmt.Sprintf("The author declares effects: %s, category: %s. Its tasks stay manual.", shown(d.Effects), shown(d.Category)))
	}
	say(console.ToneAttention, "Approval covers these exact files. Any change asks for a new review.")
}

// richTaskStatus is a saved campaign and its tasks. False when plain.
func (a *App) richTaskStatus(c *model.Campaign) bool {
	t, ok := a.p.themed()
	if !ok {
		return false
	}
	W := max(t.Width, 40)
	tone := console.ToneAttention
	switch c.Status {
	case model.CampaignCompleted:
		tone = console.ToneGood
	case model.CampaignFailed:
		tone = console.ToneBad
	}
	fmt.Println(crumbs(t, "Resume", c.Client+" / "+c.ID))
	status := t.Badge(tone, strings.ReplaceAll(shown(orDefault(string(c.Status), "-")), "_", " "))
	dot := "  " + t.Glyph("dot") + "  "
	fmt.Println(t.Fit("  " + status + t.Paint(console.ToneFaint, "  "+shown(c.Domain)+dot+shown(c.DomainController)+dot+
		shown(c.Profile)+dot+campaignVerbosity(c, a.Config))))
	fmt.Println()
	cols := planColumns(W - 19)
	ell := t.Glyph("ellipsis")
	cellW := func(s string, n int) string { return console.Pad(console.Fit(shown(s), n, ell), n) }
	fmt.Println(t.Fit(t.Paint(console.ToneInfo, "  "+console.Pad("#", 3)+" "+cellW("Tool", cols[0])+" "+cellW("Task", cols[1])+" "+
		cellW("Runs as", cols[2])+" "+cellW("Status", cols[3])+" Exit")))
	fmt.Println("  " + t.Paint(console.ToneFaint, strings.Repeat(t.Glyph("h"), W-2)))
	under := func(tone console.Tone, s string) {
		for _, l := range wrapKeepIndent("      "+s, W) {
			fmt.Println(t.Paint(tone, t.Fit(l)))
		}
	}
	for i, task := range c.Tasks {
		if !task.Enabled {
			continue
		}
		st := taskTone(task.Status)
		fmt.Println(t.Fit("  " + console.Pad(strconv.Itoa(i+1), 3) + " " + t.Bold(cellW(task.ToolName, cols[0])) + " " + cellW(task.Name, cols[1]) + " " +
			cellW(task.Context.Label(), cols[2]) + " " + t.Paint(st, cellW(strings.ToLower(string(task.Status)), cols[3])) + " " + strconv.Itoa(task.ExitCode)))
		if !task.Manual {
			fmt.Println(t.Paint(console.ToneFaint, "      "+console.Fit(shown(argsForDisplay(task.Args)), W-6, ell)))
		}
		if task.Status != model.StatusCompleted && task.Error != "" {
			under(console.ToneAttention, shown(task.Error))
			if task.Diagnostic != "" {
				under(console.ToneInfo, "cause: "+shown(task.Diagnostic))
			}
		}
	}
	return true
}

// printDefenderRich is the read-only Defender state in a card.
func printDefenderRich(t console.Theme, st *defender.Status) {
	in := inner(t)
	if st == nil {
		printCard(t, "Windows Defender (read-only)", console.ToneFaint, []string{"no data"})
		return
	}
	var lines []string
	if !st.Available && len(st.Errors) > 0 {
		lines = append(lines, t.Paint(console.ToneAttention, "Defender status unavailable:"))
		for _, e := range st.Errors {
			for _, l := range wrapValue("- "+shown(e), in) {
				lines = append(lines, t.Paint(console.ToneAttention, l))
			}
		}
		printCard(t, "Windows Defender (read-only)", console.ToneAttention, lines)
		return
	}
	for _, kv := range [][2]string{{"Antivirus enabled", st.AntivirusEnabled}, {"Real-time protection", st.RealTimeProtection},
		{"Tamper protection", st.TamperProtection}, {"Service state", st.ServiceState}, {"Engine version", st.AMEngineVersion},
		{"Signature version", st.AMSignatureVersion}, {"Product version", st.AMProductVersion}, {"Signatures updated", st.SignatureLastUpdated}} {
		lines = append(lines, kvLines(t, kv[0], kv[1], 22, in, false)...)
	}
	for _, e := range st.Errors {
		for _, l := range wrapValue("warning: "+shown(e), in) {
			lines = append(lines, t.Paint(console.ToneAttention, l))
		}
	}
	printCard(t, "Windows Defender (read-only)", console.ToneFaint, lines)
}

// richSettings is the settings in a card, numbered as the menu under it.
// False when plain.
func (a *App) richSettings() bool {
	t, ok := a.p.themed()
	if !ok {
		return false
	}
	in := inner(t)
	onOff := func(v bool) string {
		if v {
			return t.Paint(console.ToneGood, "on")
		}
		return t.Paint(console.ToneFaint, "off")
	}
	disp, why := console.SelectDisplay(a.Config.ConsoleMode)
	var lines []string
	for i, kv := range [][2]string{
		{"Offline mode", onOff(a.Config.OfflineMode)},
		{"Verbosity", orDefault(a.Config.Verbosity, "normal")},
		{"AES-256 archive", onOff(a.Config.ProtectArchives) + t.Paint(console.ToneFaint, " (standard ZIP stays the default)")},
		{"Default timeout", fmt.Sprintf("%d s", a.Config.DefaultTimeoutSecs)},
		{"Output root", shown(a.Config.DefaultOutputRoot)},
		{"Tools directory", shown(a.Config.ToolsDir)},
		{"Console display", orDefault(a.Config.ConsoleMode, "auto") + " -> " + disp.Name() + t.Paint(console.ToneFaint, " ("+why+")")},
	} {
		lines = append(lines, console.Fit(t.KV(t.Paint(console.ToneAccent, strconv.Itoa(i+1))+" "+kv[0], kv[1], 18), in, t.Glyph("ellipsis")))
	}
	fmt.Println(crumbs(t, "Settings"))
	printCard(t, "Settings", console.ToneFaint, lines)
	return true
}

// updateRow is a line of the update check: tool, pin, installed, latest,
// result; the installed column only where there is room.
func updateRow(t console.Theme, name, pinned, installed, latest, result string) string {
	ell := t.Glyph("ellipsis")
	cell := func(s string, n int) string { return console.Pad(console.Fit(shown(s), n, ell), n) }
	row := "  " + t.Bold(cell(name, 14)) + " " + cell(pinned, 12) + " "
	if t.Width >= 80 {
		row += cell(installed, 12) + " "
	}
	return t.Fit(row + cell(latest, 12) + " " + result)
}

// paintUpdateRich colours an update check's result by what it means.
func paintUpdateRich(t console.Theme, s toolmgr.UpdateState) string {
	text := strings.ToLower(string(s))
	switch s {
	case toolmgr.UpdateUpToDate:
		return t.Paint(console.ToneGood, text)
	case toolmgr.UpdateFailed:
		return t.Paint(console.ToneBad, text)
	case toolmgr.UpdateAvailable:
		return t.Paint(console.ToneAccent, text)
	}
	return t.Paint(console.ToneAttention, text)
}

// taskTone is the colour of a task's state.
func taskTone(s model.Status) console.Tone {
	switch s {
	case model.StatusCompleted:
		return console.ToneGood
	case model.StatusFailed, model.StatusTimeout:
		return console.ToneBad
	case model.StatusCancelled, model.StatusSkipped, model.StatusBlocked, model.StatusManual:
		return console.ToneAttention
	}
	return console.ToneInfo
}

// richTaskState is a task's state in its colour.
func richTaskState(t console.Theme, s model.Status) string {
	return t.Paint(taskTone(s), strings.ToLower(string(s)))
}

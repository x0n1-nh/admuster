package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

// WriteChecklist writes manual-checklist.md listing every manual / interactive
// task so the operator has an explicit record of what must be done by hand.
func (l Layout) WriteChecklist(c *model.Campaign) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Manual activity checklist — %s / %s\n\n", c.Client, c.ID)
	writeOverrideLabel(&sb, c)
	fmt.Fprintf(&sb, "Domain: `%s`  ·  DC: `%s`  ·  Generated: %s\n\n",
		c.Domain, c.DomainController, time.Now().Format(time.RFC3339))

	var manual, interactive []*model.Task
	for _, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		switch {
		case t.Manual:
			manual = append(manual, t)
		case t.Interactive:
			interactive = append(interactive, t)
		}
	}

	sb.WriteString("## Interactive tasks (operator-driven, launched by the engine)\n\n")
	if len(interactive) == 0 {
		sb.WriteString("_None._\n\n")
	}
	for _, t := range interactive {
		writeChecklistItem(&sb, t)
	}

	sb.WriteString("## Manual tasks (performed entirely by hand)\n\n")
	if len(manual) == 0 {
		sb.WriteString("_None._\n\n")
	}
	for _, t := range manual {
		writeChecklistItem(&sb, t)
	}

	writeAddon(&sb, c)

	return os.WriteFile(l.ChecklistFile(), []byte(sb.String()), 0o644)
}

// writeAddon reminds the operator of the separately agreed tool, if the campaign
// has it. What it is called and the rights it needs come from its task.
func writeAddon(sb *strings.Builder, c *model.Campaign) {
	if !c.BruteforceAddon {
		return
	}
	for _, t := range c.Tasks {
		if !t.BruteforceAddon || !t.Enabled {
			continue
		}
		needs := "Requires " + t.Context.Label() + "."
		if t.PlanNote != "" {
			needs = "Note: " + t.PlanNote + "."
		}
		fmt.Fprintf(sb, "## %s\n\n- [ ] %s is enabled for this campaign. It is NOT executed automatically. %s See the notes of its task.\n\n", t.ToolName, t.ToolName, needs)
		return
	}
}

func writeChecklistItem(sb *strings.Builder, t *model.Task) {
	fmt.Fprintf(sb, "- [ ] **%s** (`%s`) — context: %s\n", t.Name, t.ToolName, t.Context.Label())
	fmt.Fprintf(sb, "      status: %s\n", t.Status)
	if t.Status == model.StatusBlocked && t.Error != "" {
		fmt.Fprintf(sb, "      %s\n", t.Error)
	}
	if len(t.OutputGlobs) > 0 {
		fmt.Fprintf(sb, "      expected output: `%s`\n", strings.Join(t.OutputGlobs, "`, `"))
	}
	sb.WriteString("\n")
}

// SummaryInput bundles everything needed for the final summary. The archive's
// own SHA-256 is deliberately NOT included (it would be a circular reference, as
// summary.md lives inside the archive); the hash is in the external .sha256
// sidecar.
type SummaryInput struct {
	Campaign    *model.Campaign
	Environment *Environment
	Versions    []ToolVersion
	Validation  []ValidationResult
	ArchiveName string // archive file name (not its hash)
	Partial     bool   // archive is partial (interrupted campaign)
	Encrypted   bool   // archive is AES-256 encrypted (not extractable by Explorer)
	LogsPath    string // absolute path to the logs directory
	StartedAt   time.Time
	FinishedAt  time.Time
}

// WriteSummary produces summary.md: a human-readable final report of the run.
func (l Layout) WriteSummary(in SummaryInput) error {
	c := in.Campaign
	var sb strings.Builder

	fmt.Fprintf(&sb, "# ADMuster Collection Summary — %s\n\n", c.Client)
	if c.Simulated {
		sb.WriteString("> **DEMO MODE — simulated tools, no real Active Directory. Not a real assessment.**\n\n")
	}
	writeOverrideLabel(&sb, c)
	fmt.Fprintf(&sb, "- Campaign ID: **%s**\n", c.ID)
	fmt.Fprintf(&sb, "- Final status: **%s**\n", orDash(string(c.Status)))
	fmt.Fprintf(&sb, "- Domain: `%s`  ·  Domain Controller: `%s`\n", c.Domain, c.DomainController)
	fmt.Fprintf(&sb, "- Profile: %s\n", c.Profile)
	if in.Environment != nil {
		fmt.Fprintf(&sb, "- Host: `%s` (%s/%s)  ·  Operator: `%s`  ·  Elevated: %v\n",
			in.Environment.Hostname, in.Environment.OS, in.Environment.Arch,
			in.Environment.User, in.Environment.Elevated)
	}
	if !in.StartedAt.IsZero() {
		fmt.Fprintf(&sb, "- Duration: %s (%s → %s)\n",
			in.FinishedAt.Sub(in.StartedAt).Round(time.Second),
			in.StartedAt.Format("15:04:05"), in.FinishedAt.Format("15:04:05"))
	}
	sb.WriteString("\n")

	// Counts over ALL planned (enabled, non-manual) tasks — the denominator is the
	// full plan, so an interrupted campaign is not misreported as complete.
	var total, done, failed, timeout, cancelled, blocked, pending, manual int
	verdictByTask := map[string]Verdict{}
	for _, v := range in.Validation {
		verdictByTask[v.TaskID] = v.Verdict
	}
	for _, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		if t.Manual {
			manual++
			continue
		}
		total++
		switch t.Status {
		case model.StatusCompleted:
			done++
		case model.StatusFailed:
			failed++
		case model.StatusTimeout:
			timeout++
		case model.StatusCancelled:
			cancelled++
		case model.StatusSkipped, model.StatusBlocked:
			blocked++
		case model.StatusPending, model.StatusRunning:
			pending++
		}
	}
	terminated := done + failed + timeout + cancelled + blocked
	pctProg, pctSucc := 0, 0
	if total > 0 {
		pctProg = terminated * 100 / total
		pctSucc = done * 100 / total
	}
	fmt.Fprintf(&sb, "## Result\n\n")
	fmt.Fprintf(&sb, "- **Campaign progress:** %d%% (%d/%d finished)\n", pctProg, terminated, total)
	fmt.Fprintf(&sb, "- **Success rate:** %d%% (%d/%d succeeded)\n", pctSucc, done, total)
	fmt.Fprintf(&sb, "- completed: %d · failed: %d · timeout: %d · cancelled: %d · skipped/blocked: %d · pending: %d · manual: %d\n\n",
		done, failed, timeout, cancelled, blocked, pending, manual)

	// Task table.
	sb.WriteString("## Tasks\n\n")
	sb.WriteString("| Tool | Task | Context (req→eff) | Status | Exit | Duration | Output |\n")
	sb.WriteString("|------|------|-------------------|--------|------|----------|--------|\n")
	for _, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		ctxCol := t.Context.Label()
		if t.EffectiveContext != "" && t.EffectiveContext != t.Context {
			ctxCol = t.Context.Label() + "→" + t.EffectiveContext.Label()
		}
		verdict := "—"
		if v, ok := verdictByTask[t.ID]; ok {
			verdict = string(v)
		}
		dur := "—"
		if t.Duration() > 0 {
			dur = t.Duration().Round(time.Second).String()
		}
		fmt.Fprintf(&sb, "| %s | %s | %s | %s | %d | %s | %s |\n",
			t.ToolName, t.Name, ctxCol, t.Status, t.ExitCode, dur, verdict)
	}
	sb.WriteString("\n")

	// Error reasons: classification, synthetic cause, and where the full
	// evidence is (the untouched stdout/stderr logs).
	var errs []*model.Task
	for _, t := range c.Tasks {
		if t.Enabled && t.Error != "" && IsIssue(t.Status) {
			errs = append(errs, t)
		}
	}
	if len(errs) > 0 {
		sb.WriteString("## Issues\n\n")
		for _, t := range errs {
			fmt.Fprintf(&sb, "- **%s** (%s): %s\n", t.Name, t.Status, t.Error)
			if t.Diagnostic != "" {
				fmt.Fprintf(&sb, "  - Cause (from tool output): %s\n", t.Diagnostic)
			}
			if ev := EvidencePaths(c.OutputDir, t); ev != "" {
				fmt.Fprintf(&sb, "  - Full evidence: %s\n", ev)
			}
		}
		sb.WriteString("\n")
	}

	// Plan-time adjustments (e.g. admin contexts downgraded at setup).
	var notes []*model.Task
	for _, t := range c.Tasks {
		if t.Enabled && t.PlanNote != "" {
			notes = append(notes, t)
		}
	}
	if len(notes) > 0 {
		sb.WriteString("## Plan adjustments\n\n")
		for _, t := range notes {
			fmt.Fprintf(&sb, "- **%s**: %s\n", t.Name, t.PlanNote)
		}
		sb.WriteString("\n")
	}

	// Recommended-but-not-run.
	var notRun []string
	for _, t := range c.Tasks {
		if t.Recommended && (!t.Enabled || t.Status != model.StatusCompleted) {
			notRun = append(notRun, t.Name)
		}
	}
	if len(c.OmittedRecommended) > 0 {
		fmt.Fprintf(&sb, "## Recommended tools NOT selected\n\n- %s\n\n", strings.Join(c.OmittedRecommended, "\n- "))
	}
	if len(notRun) > 0 {
		fmt.Fprintf(&sb, "## Recommended tasks NOT completed\n\n- %s\n\n", strings.Join(notRun, "\n- "))
	}

	writeProtection(&sb, c)

	// Locations.
	sb.WriteString("## Artifacts\n\n")
	fmt.Fprintf(&sb, "- Logs: `%s`\n", orDash(in.LogsPath))
	if in.ArchiveName != "" {
		label := in.ArchiveName
		if in.Partial {
			label += "  (PARTIAL — campaign was interrupted; not a final deliverable)"
		}
		fmt.Fprintf(&sb, "- Archive: `%s` (SHA-256 in the external `%s.sha256` sidecar)\n", label, in.ArchiveName)
		if in.Encrypted {
			sb.WriteString("  - Format: AES-256 encrypted ZIP (WinZip AE-2). Windows Explorer cannot extract it; use 7-Zip, WinZip or another AES-capable extractor.\n")
		} else {
			sb.WriteString("  - Format: standard ZIP, extractable natively by Windows Explorer.\n")
		}
	}
	if c.Status == model.CampaignInterrupted {
		sb.WriteString("- Resume: available — reopen the campaign and choose Resume to run the remaining tasks.\n")
	}
	sb.WriteString("\n")

	// Versions.
	sb.WriteString("## Tool versions used\n\n")
	sb.WriteString("Integrity = how the SHA-256 was established (pinned vs trust-on-first-use); ")
	sb.WriteString("Signature = Authenticode authenticity (many AD tools are legitimately unsigned).\n\n")
	sb.WriteString("| Tool | Version | Source | SHA-256 | Integrity | Signature |\n")
	sb.WriteString("|------|---------|--------|---------|-----------|-----------|\n")
	for _, v := range in.Versions {
		sha := v.SHA256
		if len(sha) > 16 {
			sha = sha[:16] + "…"
		}
		if sha == "" {
			sha = "—"
		}
		fmt.Fprintf(&sb, "| %s | %s | %s | `%s` | %s | %s |\n",
			v.ToolName, orDash(v.Version), orDash(v.Source), sha, orDash(v.Integrity), orDash(v.Signature))
	}
	sb.WriteString("\n")

	writeIntegrations(&sb, c)

	sb.WriteString("## Notes\n\n")
	sb.WriteString("- Output verdicts: VALID (present, non-empty, format-ok), PARTIAL, EMPTY, INVALID, UNVERIFIED (no declared outputs / manual), NOT_RUN (task never launched). Exit code 0 alone does not mean VALID.\n")
	sb.WriteString("- Credential-acquisition / cracking tasks are kept separate from the automatic engine and must be reviewed manually.\n")
	sb.WriteString("- See `manual-checklist.md` for tasks performed by hand and `validation.json` for per-task details.\n")

	return os.WriteFile(l.SummaryFile(), []byte(sb.String()), 0o644)
}

// writeIntegrations lists the tools that are not part of the program, with what
// the operator approved.
func writeIntegrations(sb *strings.Builder, c *model.Campaign) {
	if len(c.Integrations) == 0 {
		return
	}
	sb.WriteString("## Integrations\n\n")
	sb.WriteString("These tools are not part of this program. The operator added them and approved exactly the files named here.\n\n")
	for _, u := range c.Integrations {
		how := "started by the program"
		if !u.Started {
			how = "not started by the program"
		}
		fmt.Fprintf(sb, "- **%s** (`%s`): %s\n", u.ToolName, u.ToolID, how)
		fmt.Fprintf(sb, "  - Origin (declared by the definition): `%s`\n", u.Origin)
		fmt.Fprintf(sb, "  - Definition version %s, SHA-256 `%s`\n", u.Version, u.DefinitionSHA256)
		fmt.Fprintf(sb, "  - Tool SHA-256 `%s`\n", u.ToolSHA256)
		fmt.Fprintf(sb, "  - Approved: %s\n", orDash(u.ApprovedAt))
	}
	sb.WriteString("\n")
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

// IsIssue reports whether a task status should be listed with its reason.
func IsIssue(s model.Status) bool {
	switch s {
	case model.StatusFailed, model.StatusTimeout, model.StatusCancelled, model.StatusBlocked, model.StatusSkipped:
		return true
	}
	return false
}

// EvidencePaths returns the task's stderr/stdout log paths, relative to the
// campaign directory, when they exist.
func EvidencePaths(campaignDir string, t *model.Task) string {
	var parts []string
	for _, suffix := range []string{".stderr.log", ".stdout.log"} {
		p := filepath.Join(t.WorkingDir, t.ID+suffix)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			if rel, err := filepath.Rel(campaignDir, p); err == nil && !strings.HasPrefix(rel, "..") {
				p = rel
			}
			parts = append(parts, "`"+filepath.ToSlash(p)+"`")
		}
	}
	return strings.Join(parts, ", ")
}

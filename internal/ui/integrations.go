package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/integration"
)

// integrationsScreen is the only place where integrations are imported and
// approved.
func (a *App) integrationsScreen() {
	s := a.integrations()
	if s == nil {
		fmt.Println("\nNot available in demo mode.")
		a.p.pause("")
		return
	}
	for {
		entries := s.List()
		if t, rich := a.p.themed(); rich {
			a.printIntegrationsRich(t, entries)
		} else {
			printIntegrations(a.p.st(), entries)
		}
		choice := a.p.choice("\nIntegrations:", []string{
			"Import a definition",
			"Import the tool's file",
			"Review and approve",
			"Enable / disable",
			"Export an approved definition",
			"Remove",
			"Back",
		}, 6)
		var done string
		var err error
		switch choice {
		case 0:
			done, err = a.importDefinition(s)
		case 1:
			done, err = a.importIntegrationFile(s, entries)
		case 2:
			done, err = a.reviewIntegration(s, entries)
		case 3:
			done, err = a.switchIntegration(s, entries)
		case 4:
			done, err = a.exportIntegration(s, entries)
		case 5:
			done, err = a.removeIntegration(s, entries)
		default:
			return
		}
		// Both can carry text from a file or a path typed by the operator.
		if err != nil {
			fmt.Println("  " + integration.Printable(err.Error()))
		} else if done != "" {
			fmt.Println("  " + integration.Printable(done))
		}
		a.p.pause("")
	}
}

func printIntegrations(st console.Style, entries []integration.Entry) {
	fmt.Println(st.Title("\n=== Integrations: local tools added by the operator ==="))
	if len(entries) == 0 {
		fmt.Println("  none. Importing a definition starts nothing and approves nothing.")
		return
	}
	fmt.Printf("  %-24s %-28s %-10s %s\n", "Id", "Name", "Version", "State")
	fmt.Println("  " + strings.Repeat("-", 80))
	for _, e := range entries {
		name, version := "-", "-"
		if e.Def != nil {
			name, version = e.Def.Name, e.Def.Version
		}
		fmt.Printf("  %-24s %-28s %-10s %s\n", trunc(integration.Printable(e.ID), 24), trunc(name, 28), trunc(version, 10), paintIntegration(st, e.State))
		if e.Why != "" {
			fmt.Printf("      %s\n", e.Why)
		}
	}
}

// pickIntegration returns the id of one entry that fits, or "".
func (a *App) pickIntegration(prompt string, entries []integration.Entry, fits func(integration.Entry) bool) string {
	var ids, labels []string
	for _, e := range entries {
		if fits(e) {
			ids = append(ids, e.ID)
			labels = append(labels, fmt.Sprintf("%s (%s)", integration.Printable(e.ID), e.State))
		}
	}
	if len(ids) == 0 {
		fmt.Println("\n  There is none for this.")
		return ""
	}
	i := a.p.choice("\n"+prompt, append(labels, "Back"), len(ids))
	if i >= len(ids) {
		return ""
	}
	return ids[i]
}

// path asks for a file or folder. Explorer's "Copy as path" puts it in quotes.
func (a *App) path(label string) string {
	return strings.Trim(a.p.text(label+" (blank to go back)", "", false), `"`)
}

func usable(e integration.Entry) bool { return e.Def != nil }

func (a *App) importDefinition(s *integration.Store) (string, error) {
	p := a.path("  Path to the definition (.json)")
	if p == "" {
		return "", nil
	}
	e, err := s.Import(p)
	if err != nil {
		return "", fmt.Errorf("not imported: %w", err)
	}
	return fmt.Sprintf("Imported %s. It is %s: import the tool's file, then review it.", e.ID, e.State), nil
}

func (a *App) importIntegrationFile(s *integration.Store, entries []integration.Entry) (string, error) {
	id := a.pickIntegration("Which integration is the file for?", entries, usable)
	if id == "" {
		return "", nil
	}
	p := a.path("  Path to the tool's file")
	if p == "" {
		return "", nil
	}
	if err := s.ImportTool(id, p); err != nil {
		return "", fmt.Errorf("not imported: %w", err)
	}
	return "The file is the one its definition names. It is not approved by this: review it.", nil
}

func (a *App) reviewIntegration(s *integration.Store, entries []integration.Entry) (string, error) {
	id := a.pickIntegration("Which integration do you want to review?", entries, usable)
	if id == "" {
		return "", nil
	}
	r, err := s.Review(id)
	if err != nil {
		return "", fmt.Errorf("it cannot be reviewed: %w", err)
	}
	if t, rich := a.p.themed(); rich {
		printReviewRich(t, r, s.Tools.Signature(r.Executable))
	} else {
		printReview(r, s.Tools.Signature(r.Executable))
	}
	typed := a.p.line(fmt.Sprintf("\n  Type the id (%s) to approve exactly this, or press Enter to refuse: ", id))
	if err := s.Approve(r, typed, time.Now()); errors.Is(err, integration.ErrNotTyped) {
		return "Not approved. Nothing changed.", nil
	} else if err != nil {
		return "", err
	}
	return id + " is approved and enabled. It is never selected by itself: choose it in a campaign.", nil
}

// maxFilesShown keeps the rest of the review in reach of the screen's history.
const maxFilesShown = 200

func printReview(r integration.Review, signature string) {
	d := r.Def
	row := reviewRow
	fmt.Printf("\n=== Review of %s ===\n", d.ID)
	row("name", d.Name)
	row("description", d.Description)
	row("definition version", d.Version)
	row("author", d.Provenance.Author)
	row("origin", d.Provenance.Origin)
	row("licence", d.Provenance.License)
	row("reviewed by", orDefault(d.Provenance.ReviewedBy, "not stated"))
	row("definition sha256", r.DefinitionSHA256)
	fmt.Println()
	row("tool file", fmt.Sprintf("%s, version %s", d.Artifact.File, d.Artifact.Version))
	row("tool sha256", d.Artifact.SHA256)
	row("signature", signature)
	names := make([]string, 0, len(r.Files))
	for n := range r.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	row("files approved", strconv.Itoa(len(names)))
	row("files sha256", r.FilesSHA256)
	for i, n := range names {
		if i == maxFilesShown {
			fmt.Printf("      and %d more NOT SHOWN: look in %s before you approve them\n", len(names)-i, filepath.Dir(r.Executable))
			break
		}
		row("", integration.Printable(n))
	}
	if len(d.Run.WritesBeside) > 0 {
		row("may write beside", strings.Join(d.Run.WritesBeside, ", ")+"   (NOT covered by the approval)")
		for _, n := range r.Allowed {
			fmt.Println("      already there: " + integration.Printable(n))
		}
	}
	fmt.Println()
	start := r.Executable
	if d.Run.Interpreter != "none" {
		start = d.Run.Interpreter + " " + start
	}
	row("starts", start)
	row("as", d.Run.Context.Label())
	for _, q := range d.Requires {
		row("needs", q.Kind+" "+q.Name)
		if q.Hint != "" {
			row("  its advice", q.Hint)
		}
	}
	for _, t := range d.Tasks {
		how := "started by the program"
		if !d.ReadOnly() {
			how = "manual: the program never starts it"
		}
		fmt.Printf("\n  task %s (%s)\n", t.ID, t.Name)
		row("  how", how)
		row("  arguments", engine.ShowArgs(t.Args))
		row("  time limit", fmt.Sprintf("%d s", t.TimeoutSeconds))
		row("  exit code", map[bool]string{true: "must be 0", false: "any"}[t.ExpectExitZero])
		for _, o := range t.Outputs {
			need := "optional"
			if o.Required {
				need = "required"
			}
			row("  output", fmt.Sprintf("%s (%s, %s)", o.Glob, o.Format, need))
		}
	}
	if d.Parser != nil {
		row("parser", *d.Parser+" (declared, not used)")
	}
	fmt.Println()
	if d.ReadOnly() {
		fmt.Println("  The author declares this tool read-only. The program cannot verify that.")
	} else {
		fmt.Printf("  The author declares effects: %s, category: %s. Its tasks stay manual.\n", d.Effects, d.Category)
	}
	fmt.Println("  Approval covers these exact files. Any change asks for a new review.")
}

// reviewWidth is the room for a value beside its label, with the last column left
// free: writing there makes some consoles wrap.
func reviewWidth(cols int) int { return max(20, min(80, cols-25)) }

// reviewRow prints one line of the review. A long value goes on under itself:
// wrapped by the console it could pass for a row of its own, so it is cut to what
// the window shows.
func reviewRow(label, value string) {
	cols, _ := console.TerminalSize()
	width := reviewWidth(cols)
	r := []rune(value)
	fmt.Printf("  %-20s: %s\n", label, string(r[:min(width, len(r))]))
	for r = r[min(width, len(r)):]; len(r) > 0; r = r[min(width, len(r)):] {
		fmt.Printf("  %-20s  %s\n", "", string(r[:min(width, len(r))]))
	}
}

func (a *App) switchIntegration(s *integration.Store, entries []integration.Entry) (string, error) {
	id := a.pickIntegration("Enable or disable which one?", entries, func(e integration.Entry) bool {
		return e.State == integration.Approved || e.State == integration.Disabled
	})
	if id == "" {
		return "", nil
	}
	on := false
	for _, e := range entries {
		on = on || (e.ID == id && e.State == integration.Disabled)
	}
	if err := s.SetEnabled(id, on); err != nil {
		return "", err
	}
	return id + map[bool]string{true: " is enabled.", false: " is disabled."}[on], nil
}

func (a *App) exportIntegration(s *integration.Store, entries []integration.Entry) (string, error) {
	id := a.pickIntegration("Export which one?", entries, func(e integration.Entry) bool { return e.State == integration.Approved })
	if id == "" {
		return "", nil
	}
	dir := a.path("  Folder to write it to")
	if dir == "" {
		return "", nil
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "", errors.New("that folder does not exist: nothing was written")
	}
	p, err := s.Export(id, dir)
	if err != nil {
		return "", fmt.Errorf("not exported: %w", err)
	}
	return fmt.Sprintf("Written %s and its .sha256. The tool and your approval are not in it.", p), nil
}

func (a *App) removeIntegration(s *integration.Store, entries []integration.Entry) (string, error) {
	id := a.pickIntegration("Remove which one?", entries, func(integration.Entry) bool { return true })
	if id == "" {
		return "", nil
	}
	if !a.p.yesNo(fmt.Sprintf("  Remove the definition and the approval of %s?", integration.Printable(id)), false) {
		return "Nothing was removed.", nil
	}
	files := false
	if _, err := os.Stat(filepath.Join(s.Tools.ToolsDir, id)); err == nil && s.OwnsToolFiles(id) {
		files = a.p.yesNo("  Also delete the tool's files?", false)
	}
	if err := s.Remove(id, files); err != nil {
		return "", err
	}
	return integration.Printable(id) + " was removed." + map[bool]string{true: "", false: " Its tool files, if any, were kept."}[files], nil
}

// Package engine builds the execution plan for a campaign and runs it.
package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
)

// PlanInput configures plan construction.
type PlanInput struct {
	Campaign       *model.Campaign
	Catalog        *catalog.Catalog
	SelectedTools  []string                     // tool ids to include
	Contexts       map[string]model.ExecContext // taskID -> context override
	Args           map[string][]string          // taskID -> arguments for this campaign only
	DefaultTimeout int
	// RestrictAdmin is set when the campaign declared that NO administrative
	// rights are available: administrative contexts are then planned as their
	// non-admin equivalent (Local Admin -> Standard User, Domain Admin ->
	// Domain User) and the change is recorded in Task.PlanNote.
	RestrictAdmin bool
}

// BuildPlan resolves selected tools into an ordered list of campaign Tasks with
// placeholders substituted (except run-time-only {{username}}/{{password}}).
func BuildPlan(in PlanInput) ([]*model.Task, error) {
	c := in.Campaign
	selected := map[string]bool{}
	for _, id := range in.SelectedTools {
		selected[id] = true
	}

	var tasks []*model.Task
	for _, def := range in.Catalog.Tools {
		if !selected[def.ID] {
			continue
		}
		for i := range def.Tasks {
			td := def.Tasks[i]
			ctx := contextOf(def)
			if override, ok := in.Contexts[td.ID]; ok && override.Valid() {
				ctx = override
			}
			if args, ok := in.Args[td.ID]; ok {
				td.Args = args
			}
			planNote := ""
			if in.RestrictAdmin && ctx.NeedsAdmin() {
				planNote = fmt.Sprintf("planned as %s instead of %s: no administrative rights declared at setup (results may be partial)",
					ctx.NonAdminEquivalent().Label(), ctx.Label())
				ctx = ctx.NonAdminEquivalent()
			}

			t := planTask(c, def, td, ctx, in.DefaultTimeout)
			t.PlanNote = planNote
			// The separately agreed tool is enabled only if the campaign opted in,
			// and even then they remain manual (never executed by the engine).
			if def.BruteforceAddon {
				t.Enabled = c.BruteforceAddon
			}
			tasks = append(tasks, t)
		}
	}

	ordered, err := topoSort(tasks)
	if err != nil {
		return nil, err
	}
	return ordered, nil
}

// contextOf is the context a tool's tasks have when nobody chose another.
func contextOf(def *model.ToolDef) model.ExecContext {
	if !def.DefaultContext.Valid() {
		return model.CtxStandardUser
	}
	return def.DefaultContext
}

// planTask is one task of def for the campaign c, with nothing run yet.
func planTask(c *model.Campaign, def *model.ToolDef, td model.TaskDef, ctx model.ExecContext, defaultTimeout int) *model.Task {
	workdir := output.NewLayout(c.OutputDir).TaskWorkDir(def.ID, td.ID)
	vars := planVars(c, workdir)
	timeout := td.TimeoutSeconds
	if timeout == 0 {
		timeout = defaultTimeout
	}
	t := &model.Task{
		ID:              td.ID,
		ToolID:          def.ID,
		ToolName:        def.Name,
		Name:            td.Name,
		Enabled:         true,
		Recommended:     def.Mandatory,
		Context:         ctx,
		Args:            resolveArgs(td.Args, vars),
		WorkingDir:      workdir,
		Interactive:     td.Interactive,
		Manual:          manualMark(def, td),
		BruteforceAddon: def.BruteforceAddon,
		TimeoutSecs:     timeout,
		DependsOn:       append([]string(nil), td.DependsOn...),
		OutputGlobs:     resolveArgs(td.OutputGlobs, vars),
		ExpectExitZero:  td.ExpectExitZero,
		Status:          model.StatusPending,
	}
	if def.Integration != nil {
		t.DefinitionSHA256 = def.Integration.DefinitionSHA256
	}
	return t
}

// manualMark reports whether the program must not start this task by itself:
// the task says so, or it belongs to the add-on, or its script is carried inside
// the program.
func manualMark(def *model.ToolDef, td model.TaskDef) bool {
	return td.Manual || def.BruteforceAddon || def.Source.Type == model.SourceEmbedded
}

// planVars returns the placeholder map resolvable at plan time.
func planVars(c *model.Campaign, workdir string) map[string]string {
	return map[string]string{
		"domain":     c.Domain,
		"dc":         c.DomainController,
		"dc_ip":      c.DCIPAddress,
		"client":     sanitizeToken(c.Client),
		"campaign":   sanitizeToken(c.ID),
		"workdir":    workdir,
		"output_dir": c.OutputDir,
	}
}

func resolveArgs(args []string, vars map[string]string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = resolveString(a, vars)
	}
	return out
}

// resolveString substitutes {{key}} placeholders present in vars; unknown
// placeholders (e.g. {{username}}, {{password}}) are left intact for run-time
// resolution.
func resolveString(s string, vars map[string]string) string {
	for k, v := range vars {
		s = strings.ReplaceAll(s, "{{"+k+"}}", v)
	}
	return s
}

// sanitizeToken makes a value safe for filenames/zip names.
func sanitizeToken(s string) string {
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

// topoSort orders tasks so dependencies precede dependents, preserving the
// catalog order among independent tasks. Returns an error on cycles or unknown
// dependency ids.
func topoSort(tasks []*model.Task) ([]*model.Task, error) {
	byID := map[string]*model.Task{}
	index := map[string]int{}
	for i, t := range tasks {
		byID[t.ID] = t
		index[t.ID] = i
	}
	// Validate deps.
	for _, t := range tasks {
		// A dependency on a non-selected task is dropped (not fatal), so a tool
		// can be run without its optional predecessor. A new slice is built:
		// editing the list while walking it skipped the item after a dropped one.
		kept := make([]string, 0, len(t.DependsOn))
		for _, d := range t.DependsOn {
			if _, ok := byID[d]; ok {
				kept = append(kept, d)
			}
		}
		t.DependsOn = kept
	}

	visited := map[string]int{} // 0=unvisited,1=visiting,2=done
	var order []*model.Task
	var visit func(id string) error
	visit = func(id string) error {
		switch visited[id] {
		case 1:
			return fmt.Errorf("dependency cycle involving task %q", id)
		case 2:
			return nil
		}
		visited[id] = 1
		t := byID[id]
		deps := append([]string(nil), t.DependsOn...)
		sort.SliceStable(deps, func(i, j int) bool { return index[deps[i]] < index[deps[j]] })
		for _, d := range deps {
			if err := visit(d); err != nil {
				return err
			}
		}
		visited[id] = 2
		order = append(order, t)
		return nil
	}

	// Visit in original order for determinism.
	for _, t := range tasks {
		if err := visit(t.ID); err != nil {
			return nil, err
		}
	}
	return order, nil
}

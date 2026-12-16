package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/privilege"
)

// Findings of the security review of 1.4.0.

// A context this program does not know was started with the program's own rights.
func TestAnUnknownContextIsNeverStarted(t *testing.T) {
	for _, ctx := range []model.ExecContext{"Standard User", "Domain User", "STANDARD_USER", ""} {
		for _, elevated := range []bool{false, true} {
			e, c, launches := countingEngine(t, plainTool("ours"))
			e.Elevated = elevated
			c.Tasks[0].Context = ctx
			run(t, e, RunOptions{})
			if *launches != 0 || c.Tasks[0].Status != model.StatusFailed {
				t.Errorf("%q, elevated %v: %d launches, %s", ctx, elevated, *launches, c.Tasks[0].Status)
			}
		}
		if _, err := privilege.Run(context.Background(), privilege.Spec{Context: ctx, Exe: "x.exe"}, nil); !privilege.IsLaunchError(err) {
			t.Errorf("%q: Run answers %v", ctx, err)
		}
	}
}

// "Started by the program" is said only of what was started.
func TestStartedIsRecordedOnlyAfterTheStart(t *testing.T) {
	allow := func(*model.Task, *model.ToolDef) error { return nil }
	for name, c := range map[string]struct {
		res  privilege.Result
		err  error
		want bool
	}{
		"ran":            {privilege.Result{Mode: "direct"}, nil, true},
		"timed out":      {privilege.Result{Mode: "direct", ExitCode: -1}, context.DeadlineExceeded, true},
		"wrong password": {privilege.Result{Mode: "credentialed"}, &privilege.LaunchError{Message: "x"}, false},
		"no such file":   {privilege.Result{}, errors.New("not found"), false},
	} {
		e, camp, _ := countingEngine(t, integrationTool("extra"))
		e.Check = allow
		e.Runner = func(context.Context, privilege.Spec, privilege.LineFunc) (privilege.Result, error) {
			return c.res, c.err
		}
		run(t, e, RunOptions{})
		if len(camp.Integrations) != 1 || camp.Integrations[0].Started != c.want {
			t.Errorf("%s: %+v", name, camp.Integrations)
		}
	}
}

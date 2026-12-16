package privilege

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

// elevationProbe asks Windows whether the process token is elevated. It is a
// variable so a test can make it fail.
var elevationProbe = tokenElevation

// IsElevated reports whether the current process holds an elevated (admin)
// token. It fails CLOSED: when the question cannot be answered, the process is
// treated as elevated, so a task declared for a standard user is blocked
// instead of running with administrator rights unnoticed.
func IsElevated() bool {
	elevated, err := elevationProbe()
	if err != nil {
		return true
	}
	return elevated
}

// VerifyContext computes the EFFECTIVE execution context a task will run under,
// given the requested context and whether the orchestrator process is elevated,
// and reports whether that is compatible with what was requested.
//
// The critical safety case: a task declared Standard User, run by an elevated
// orchestrator through the direct path, would inherit the elevated token and
// actually run with administrative privileges — a context DIFFERENT from the one
// declared. That is reported as incompatible so the engine can block it, rather
// than silently running a "standard user" task elevated.
func VerifyContext(requested model.ExecContext, elevated bool) (effective model.ExecContext, ok bool, note string) {
	switch requested {
	case model.CtxStandardUser:
		if elevated {
			return model.CtxLocalAdmin, false,
				"orchestrator is ELEVATED: a Standard User task would run with administrative privileges. " +
					"Run the orchestrator as a standard user for this task, or set its context to Local Administrator."
		}
		return model.CtxStandardUser, true, "runs in the current non-elevated token"
	case model.CtxLocalAdmin:
		// Either already elevated (direct) or elevated via UAC RunAs — effective is elevated.
		return model.CtxLocalAdmin, true, "runs elevated (current elevated token or via UAC)"
	case model.CtxDomainUser, model.CtxDomainAdmin:
		// Runs under the supplied alternate credentials; domain-group membership
		// (DA vs DU) is not independently verified here.
		return requested, true, "runs under the supplied alternate credentials (group membership not independently verified)"
	default:
		// Never guessed: the caller would start it with the program's own rights.
		return requested, false, fmt.Sprintf("the execution context %q is not one this program knows", string(requested))
	}
}

// CurrentUser returns DOMAIN\User for the current process, best-effort.
func CurrentUser() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "whoami").Output()
	if err != nil {
		if d := os.Getenv("USERDOMAIN"); d != "" {
			return d + "\\" + os.Getenv("USERNAME")
		}
		return os.Getenv("USERNAME")
	}
	return strings.TrimSpace(string(out))
}

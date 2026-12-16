package protection

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

const (
	// ExitRefused is the process exit code when the guard stops the program.
	ExitRefused = 20
	// ConfirmPhrase must be typed exactly to continue with protection on.
	ConfirmPhrase = "I ACCEPT THE QUARANTINE RISK"
	// AckFlag is the command-line flag with the same effect, for scripted runs.
	AckFlag = "protection-ack"
	// MethodTyped and MethodFlag are the override methods written to evidence.
	MethodTyped = "typed-confirmation"
	MethodFlag  = "--" + AckFlag
)

// ErrRefused means the program must stop without doing any work.
var ErrRefused = errors.New("startup refused: antivirus protection is active or could not be determined")

// Options is how the gate talks to the operator.
type Options struct {
	Demo        bool          // simulated tools only: report, never block
	Ack         bool          // --protection-ack was given
	DetectedAs  string        // how Microsoft Defender was seen to detect this edition, or ""
	Interactive bool          // stdin is a console an operator can type into
	ReadLine    func() string // reads the answer; Gate writes the question itself
	Out         io.Writer
	Warn        func(string) string // paints the warning line; nil leaves it as it is
	Bar         func(string) string // goes before every line, the question too; nil: nothing
	Now         func() time.Time    // nil means time.Now
}

// Gate reports the state and decides. It returns the record to keep as
// evidence, with the override filled in when one was used, or ErrRefused.
// Only an "inactive" state passes by itself.
func Gate(rec model.ProtectionRecord, o Options) (model.ProtectionRecord, error) {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	rec.DemoMode, rec.Override = o.Demo, nil
	bar := func(line string) string {
		if o.Bar != nil {
			return o.Bar(line)
		}
		return line
	}
	say := func(format string, args ...any) { fmt.Fprintln(o.Out, bar(fmt.Sprintf(format, args...))) }
	warn := func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		if o.Warn != nil {
			line = o.Warn(line)
		}
		fmt.Fprintln(o.Out, bar(line))
	}

	report(say, rec)
	if rec.State == model.ProtectionInactive {
		say("  Protection state: inactive. Continuing; the state is recorded in each campaign.")
		return rec, nil
	}
	if o.Demo {
		say("  Not blocked: demo mode runs simulated tools only.")
		return rec, nil
	}

	say("")
	if rec.State == model.ProtectionActive {
		warn("  *** REAL-TIME PROTECTION IS ACTIVE: %s ***", strings.Join(activeProducts(rec), ", "))
		if o.DetectedAs != "" {
			say("  This program is likely to be quarantined while it runs, and a run cut off that")
			say("  way can lose its own evidence. Microsoft Defender detects it as")
			say("  %s; other products may detect it too.", o.DetectedAs)
		} else {
			sayMayBeStopped(say)
		}
	} else {
		warn("  *** PROTECTION DETECTION WAS INCONCLUSIVE: treated as possibly active ***")
		if o.DetectedAs != "" {
			say("  This program may be quarantined while it runs (Microsoft Defender detects it")
			say("  as %s), and a run cut off that way can lose its evidence.", o.DetectedAs)
		} else {
			sayMayBeStopped(say)
		}
	}
	say("")
	say("  Your options:")
	say("    1. Quit. Have real-time protection turned off by whoever is authorised to,")
	say("       as the rules of the engagement say, then start the program again.")
	say("    2. Continue at this risk: in an interactive console type exactly")
	say("       %s", ConfirmPhrase)
	say("    3. Scripted runs: start the program with %s", MethodFlag)
	say("  2 and 3 are recorded in every campaign this session touches. An exclusion agreed")
	say("  with the client does not show in this check. This program changes no protection")
	say("  setting and no exclusion.")
	say("")

	if o.Ack {
		rec.Override = &model.ProtectionOverride{Method: MethodFlag, At: now()}
		say("  Continuing because %s was given. This is recorded as an override.", MethodFlag)
		return rec, nil
	}
	if o.Interactive && o.ReadLine != nil {
		fmt.Fprint(o.Out, bar("  Type the phrase to continue, or press Enter to quit: "))
		typed := strings.TrimSpace(o.ReadLine())
		if typed == ConfirmPhrase {
			rec.Override = &model.ProtectionOverride{Method: MethodTyped, At: now(), Phrase: typed}
			say("  Confirmed. This is recorded as an override.")
			return rec, nil
		}
	} else {
		say("  The input is not an interactive console, so no phrase is asked.")
	}
	say("  Stopped. No tool was touched and nothing was written. Exit code %d.", ExitRefused)
	return rec, ErrRefused
}

// sayMayBeStopped is the warning of an edition nobody has seen detected.
func sayMayBeStopped(say func(string, ...any)) {
	say("  This program, or a tool it starts, may be quarantined while it runs, and a run")
	say("  cut off that way can lose its own evidence.")
}

func report(say func(string, ...any), r model.ProtectionRecord) {
	say("Antivirus protection check (read-only)")
	if len(r.Products) == 0 {
		say("  Security Center products: none listed")
	}
	for _, p := range r.Products {
		say("  %s: real-time %s, signatures %s", p.Name, p.Realtime, p.Signatures)
	}
	say("  Defender cmdlet: module %s, real-time %s, antivirus %s, tamper protection %s",
		r.Defender.Module, r.Defender.RealtimeEnabled, r.Defender.AntivirusEnabled, r.Defender.TamperProtected)
	for _, e := range r.Errors {
		say("  could not determine: %s", e)
	}
}

// Attach writes this session's record into the campaign, once per session, and
// notes what the session did with it. Records of earlier sessions are kept.
func Attach(c *model.Campaign, rec *model.ProtectionRecord, action string) {
	if rec == nil {
		return
	}
	for i := range c.Protection {
		if s := &c.Protection[i]; s.CheckedAt.Equal(rec.CheckedAt) {
			if !slices.Contains(s.Actions, action) {
				s.Actions = append(s.Actions, action)
			}
			return
		}
	}
	c.Protection = append(c.Protection, model.ProtectionSession{ProtectionRecord: *rec, Actions: []string{action}})
}

// LogOverride appends the record of an overridden start to a file at once, so
// that the confirmation survives even if the program is removed before any
// campaign is saved. Without an override it writes nothing.
func LogOverride(path string, rec model.ProtectionRecord) error {
	if rec.Override == nil {
		return nil
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(line, '\n'))
	return errors.Join(werr, f.Sync(), f.Close())
}

package output

import (
	"fmt"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

// writeOverrideLabel marks a report of a campaign touched by a session that was
// started over the startup protection check.
func writeOverrideLabel(sb *strings.Builder, c *model.Campaign) {
	if c.ProtectionOverridden() {
		sb.WriteString("> **PROTECTION OVERRIDE — antivirus protection was active or could not be determined, " +
			"and the operator chose to continue.** Results may be incomplete if a file was blocked or quarantined.\n\n")
	}
}

// writeProtection lists what each program session read at startup.
func writeProtection(sb *strings.Builder, c *model.Campaign) {
	if len(c.Protection) == 0 {
		return
	}
	sb.WriteString("## Protection state at startup\n\n")
	sb.WriteString("The state is read when the program starts, not during the run.\n\n")
	for _, s := range c.Protection {
		fmt.Fprintf(sb, "- %s — **%s** (session: %s)\n", s.CheckedAt.Format(time.RFC3339), s.State, strings.Join(s.Actions, ", "))
		switch o := s.Override; {
		case o != nil:
			fmt.Fprintf(sb, "  - Override: %s", o.Method)
			if o.Phrase != "" {
				fmt.Fprintf(sb, " (typed: \"%s\")", o.Phrase)
			}
			fmt.Fprintf(sb, " at %s\n", o.At.Format(time.RFC3339))
		case s.DemoMode:
			sb.WriteString("  - Not blocked: demo mode (simulated tools only)\n")
		}
		if len(s.Products) == 0 {
			sb.WriteString("  - Security Center products: none listed\n")
		}
		for _, p := range s.Products {
			fmt.Fprintf(sb, "  - %s: real-time %s, signatures %s\n", p.Name, p.Realtime, p.Signatures)
		}
		d := s.Defender
		fmt.Fprintf(sb, "  - Defender cmdlet: module %s, real-time %s, antivirus %s, tamper protection %s\n",
			d.Module, d.RealtimeEnabled, d.AntivirusEnabled, d.TamperProtected)
		for _, e := range s.Errors {
			fmt.Fprintf(sb, "  - Could not determine: %s\n", e)
		}
	}
	sb.WriteString("\n")
}

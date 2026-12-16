// Package protection is the startup guard: it reads the antivirus state of the
// host and decides whether the program may start. It only reads. It never
// changes, pauses or configures a protection product, never touches an
// exclusion, the registry or a policy, and does nothing to avoid detection.
package protection

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/x0n1-nh/admuster/internal/model"
)

const (
	valueOn      = "on"
	valueOff     = "off"
	valueUnknown = "unknown"
)

// DecodeProductState reads the productState value of Windows Security Center's
// AntiVirusProduct class. Microsoft does not document the encoding; these are
// the commonly observed fields: bits 12-15 the product state (0 off, 1 on,
// 2 snoozed, 3 expired) and bits 4-7 the signatures (0 current, 1 out of date).
// Only a plain "off" counts as off here: snoozed, expired and anything else is
// unknown. So is a value of zero or wider than 24 bits, which is no reading.
// evaluateSecurityCenter makes one exception, for Microsoft Defender at
// "snoozed" when Defender itself says real-time protection is off.
func DecodeProductState(v uint32) (realtime, signatures string) {
	realtime, signatures = valueUnknown, valueUnknown
	if v == 0 || v > 0xFFFFFF {
		return
	}
	switch v & 0xF000 {
	case 0x0000:
		realtime = valueOff
	case 0x1000:
		realtime = valueOn
	}
	switch v & 0x00F0 {
	case 0x00:
		signatures = "current"
	case 0x10:
		signatures = "stale"
	}
	return
}

// probeOutput mirrors the JSON written by probeScript.
type probeOutput struct {
	WSCOK    bool   `json:"wsc_ok"`
	WSCError string `json:"wsc_error"`
	Products []struct {
		DisplayName  string `json:"displayName"`
		ProductState *int64 `json:"productState"`
	} `json:"products"`
	MPModule  *bool  `json:"mp_module"`
	MPOK      bool   `json:"mp_ok"`
	MPError   string `json:"mp_error"`
	Realtime  *bool  `json:"realtime"`
	Antivirus *bool  `json:"antivirus"`
	Tamper    *bool  `json:"tamper"`
}

// Evaluate turns the probe's output into a record and a verdict. Anything that
// is missing or cannot be interpreted is listed in Errors and, unless some
// product is seen to be on, makes the state unknown.
func Evaluate(out []byte, runErr error) model.ProtectionRecord {
	r := model.ProtectionRecord{
		CheckedAt: time.Now(),
		Products:  []model.ProtectionProduct{},
		Defender: model.DefenderState{Module: valueUnknown, RealtimeEnabled: valueUnknown,
			AntivirusEnabled: valueUnknown, TamperProtected: valueUnknown},
	}
	problem := func(format string, args ...any) {
		r.Errors = append(r.Errors, clean(fmt.Sprintf(format, args...)))
	}
	if runErr != nil {
		problem("the protection query did not complete: %v", runErr)
	}

	var p probeOutput
	text := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(out), []byte{0xEF, 0xBB, 0xBF}))
	switch {
	case len(text) == 0:
		problem("the protection query returned nothing")
	case json.Unmarshal(text, &p) != nil:
		problem("the answer of the protection query could not be read")
	default:
		evaluateSecurityCenter(&r, p, problem)
		evaluateDefender(&r, p, problem)
	}

	switch {
	case anyOn(r):
		r.State = model.ProtectionActive
	case len(r.Errors) > 0:
		r.State = model.ProtectionUnknown
	default:
		r.State = model.ProtectionInactive
	}
	return r
}

func evaluateSecurityCenter(r *model.ProtectionRecord, p probeOutput, problem func(string, ...any)) {
	if !p.WSCOK {
		problem("Windows Security Center (root\\SecurityCenter2) could not be queried: %s", orNoDetail(p.WSCError))
		return
	}
	if p.Products == nil {
		problem("Windows Security Center gave no product list")
		return
	}
	for _, in := range p.Products {
		prod := model.ProtectionProduct{Name: clean(in.DisplayName), Realtime: valueUnknown, Signatures: valueUnknown}
		if prod.Name == "" {
			prod.Name = "(unnamed product)"
		}
		if v := in.ProductState; v != nil && *v >= 0 && *v <= 0xFFFFFFFF {
			raw := uint32(*v)
			prod.ProductState = &raw
			prod.Realtime, prod.Signatures = DecodeProductState(raw)
			// Windows Security reports Microsoft Defender switched off by hand as
			// "snoozed" (seen in the lab: 0x062100). Only when Defender's own
			// reading agrees that real-time protection is off does that count as
			// off; a snoozed third-party product stays unknown (decided
			// 2026-12-09).
			if raw <= 0xFFFFFF && raw&0xF000 == 0x2000 && isDefender(prod.Name) && defenderReadsOff(p) {
				prod.Realtime = valueOff
			}
		}
		if prod.Realtime == valueUnknown {
			problem("%s: Security Center does not say whether real-time protection is on", prod.Name)
		}
		r.Products = append(r.Products, prod)
	}
}

// defenderReadsOff says whether Get-MpComputerStatus ran and reported
// real-time protection off.
func defenderReadsOff(p probeOutput) bool {
	return p.MPModule != nil && *p.MPModule && p.MPOK && p.Realtime != nil && !*p.Realtime
}

func evaluateDefender(r *model.ProtectionRecord, p probeOutput, problem func(string, ...any)) {
	switch {
	case p.MPModule == nil:
		problem("could not tell whether Get-MpComputerStatus is available: %s", orNoDetail(p.MPError))
	case !*p.MPModule:
		r.Defender.Module = "absent"
		// Without the module a registered Defender cannot be confirmed to be off.
		for _, prod := range r.Products {
			if isDefender(prod.Name) {
				problem("%s is registered but Get-MpComputerStatus is not available", prod.Name)
				return
			}
		}
	default:
		r.Defender.Module = "present"
		if !p.MPOK {
			problem("Get-MpComputerStatus failed: %s", orNoDetail(p.MPError))
			return
		}
		r.Defender.RealtimeEnabled = tri(p.Realtime)
		r.Defender.AntivirusEnabled = tri(p.Antivirus)
		r.Defender.TamperProtected = tri(p.Tamper)
		if p.Realtime == nil {
			problem("Get-MpComputerStatus did not report RealTimeProtectionEnabled")
		}
	}
}

func anyOn(r model.ProtectionRecord) bool {
	return len(activeProducts(r)) > 0
}

// activeProducts names what reports real-time protection on.
func activeProducts(r model.ProtectionRecord) []string {
	var names []string
	defenderListed := false
	for _, p := range r.Products {
		if p.Realtime == valueOn {
			names = append(names, p.Name)
			defenderListed = defenderListed || isDefender(p.Name)
		}
	}
	if r.Defender.RealtimeEnabled == "true" && !defenderListed {
		names = append(names, "Microsoft Defender (Get-MpComputerStatus)")
	}
	return names
}

// isDefender matches Microsoft's product only ("Bitdefender" is not it).
func isDefender(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "windows defender") || strings.Contains(n, "microsoft defender")
}

func tri(b *bool) string {
	if b == nil {
		return valueUnknown
	}
	return fmt.Sprint(*b)
}

func orNoDetail(s string) string {
	if strings.TrimSpace(s) == "" {
		return "no detail"
	}
	return s
}

// clean removes control characters from text that came from the host and will be
// printed and written into reports, and bounds its length.
func clean(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) {
			return ' '
		}
		return c
	}, s)), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "..."
	}
	return s
}

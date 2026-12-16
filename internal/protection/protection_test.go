package protection

import (
	"errors"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

func TestDecodeProductState(t *testing.T) {
	cases := []struct {
		name           string
		v              uint32
		realtime, sigs string
	}{
		{"defender on, current", 0x061100, "on", "current"},
		{"defender on, stale", 0x061110, "on", "stale"},
		{"defender off", 0x060100, "off", "current"},
		{"third party on", 0x041000, "on", "current"},
		{"third party off, stale", 0x040010, "off", "stale"},
		{"snoozed is not off", 0x042000, "unknown", "current"},
		{"expired is not off", 0x043000, "unknown", "current"},
		{"undocumented state nibble", 0x04F000, "unknown", "current"},
		{"undocumented signature nibble", 0x041020, "on", "unknown"},
		{"zero is not a reading", 0, "unknown", "unknown"},
		{"wider than 24 bits", 0x01000000, "unknown", "unknown"},
	}
	for _, c := range cases {
		rt, sig := DecodeProductState(c.v)
		if rt != c.realtime || sig != c.sigs {
			t.Errorf("%s (0x%06X): got %q/%q, want %q/%q", c.name, c.v, rt, sig, c.realtime, c.sigs)
		}
	}
}

// probeJSON builds the probe's output: wsc is the products JSON array, mp the
// Defender part.
func probeJSON(wsc, mp string) []byte {
	return []byte(`{"wsc_ok":true,"products":` + wsc + `,` + mp + `}`)
}

const (
	mpOff    = `"mp_module":true,"mp_ok":true,"realtime":false,"antivirus":true,"tamper":true`
	mpOn     = `"mp_module":true,"mp_ok":true,"realtime":true,"antivirus":true,"tamper":false`
	mpAbsent = `"mp_module":false,"mp_ok":false,"realtime":null,"antivirus":null,"tamper":null`
	mpFailed = `"mp_module":true,"mp_ok":false,"mp_error":"0x800106ba"`

	defOn    = `{"displayName":"Windows Defender","productState":397568}`
	defOff   = `{"displayName":"Windows Defender","productState":393472}`
	otherOn  = `{"displayName":"Acme Endpoint","productState":266240}`
	otherOff = `{"displayName":"Acme Endpoint","productState":262144}`
)

func TestEvaluateState(t *testing.T) {
	cases := []struct {
		name string
		out  []byte
		err  error
		want model.ProtectionState
	}{
		{"defender on", probeJSON("["+defOn+"]", mpOn), nil, model.ProtectionActive},
		{"third party on, defender off", probeJSON("["+otherOn+","+defOff+"]", mpOff), nil, model.ProtectionActive},
		{"everything off", probeJSON("["+otherOff+","+defOff+"]", mpOff), nil, model.ProtectionInactive},
		{"none registered, no module", probeJSON("[]", mpAbsent), nil, model.ProtectionInactive},
		{"cmdlet says on, security center says off", probeJSON("["+defOff+"]", mpOn), nil, model.ProtectionActive},
		{"security center says on, cmdlet says off", probeJSON("["+defOn+"]", mpOff), nil, model.ProtectionActive},
		{"cmdlet on, none registered", probeJSON("[]", mpOn), nil, model.ProtectionActive},
		{"cmdlet failed", probeJSON("["+defOff+"]", mpFailed), nil, model.ProtectionUnknown},
		{"cmdlet failed, third party on", probeJSON("["+otherOn+"]", mpFailed), nil, model.ProtectionActive},
		{"defender registered but no module", probeJSON("["+defOff+"]", mpAbsent), nil, model.ProtectionUnknown},
		{"Bitdefender is not Defender", probeJSON(`[{"displayName":"Bitdefender Antivirus","productState":262144}]`, mpAbsent), nil, model.ProtectionInactive},
		{"module presence not reported", probeJSON("[]", `"mp_ok":false`), nil, model.ProtectionUnknown},
		{"cmdlet answered without a real-time value", probeJSON("[]", `"mp_module":true,"mp_ok":true,"realtime":null`), nil, model.ProtectionUnknown},
		{"security center failed", []byte(`{"wsc_ok":false,"wsc_error":"Invalid namespace",` + mpOff + `}`), nil, model.ProtectionUnknown},
		{"security center failed, cmdlet on", []byte(`{"wsc_ok":false,` + mpOn + `}`), nil, model.ProtectionActive},
		{"null product list", probeJSON("null", mpOff), nil, model.ProtectionUnknown},
		{"null productState", probeJSON(`[{"displayName":"Acme","productState":null}]`, mpOff), nil, model.ProtectionUnknown},
		{"snoozed product", probeJSON(`[{"displayName":"Acme","productState":270336}]`, mpOff), nil, model.ProtectionUnknown},
		{"negative productState", probeJSON(`[{"displayName":"Acme","productState":-1}]`, mpOff), nil, model.ProtectionUnknown},
		{"probe did not run", nil, errors.New("executable file not found"), model.ProtectionUnknown},
		{"probe exited badly after printing off", probeJSON("[]", mpOff), errors.New("exit status 1"), model.ProtectionUnknown},
		{"no output", []byte("  \r\n"), nil, model.ProtectionUnknown},
		{"not JSON", []byte("Access is denied."), nil, model.ProtectionUnknown},
		{"empty object", []byte("{}"), nil, model.ProtectionUnknown},
		{"JSON null", []byte("null"), nil, model.ProtectionUnknown},
	}
	for _, c := range cases {
		r := Evaluate(c.out, c.err)
		if r.State != c.want {
			t.Errorf("%s: state %q, want %q (errors %v)", c.name, r.State, c.want, r.Errors)
		}
		if r.State == model.ProtectionUnknown && len(r.Errors) == 0 {
			t.Errorf("%s: an unknown state must say why", c.name)
		}
		if r.CheckedAt.IsZero() {
			t.Errorf("%s: no check time", c.name)
		}
	}
}

// "Module absent" must be reported as unknown, never as off.
func TestEvaluateAbsentModuleIsUnknownNotOff(t *testing.T) {
	r := Evaluate(probeJSON("[]", mpAbsent), nil)
	want := model.DefenderState{Module: "absent", RealtimeEnabled: "unknown", AntivirusEnabled: "unknown", TamperProtected: "unknown"}
	if r.Defender != want {
		t.Fatalf("defender = %+v", r.Defender)
	}
}

func TestEvaluateKeepsWhatWasRead(t *testing.T) {
	r := Evaluate(probeJSON("["+defOn+","+otherOff+"]", mpOn), nil)
	if len(r.Products) != 2 {
		t.Fatalf("products = %+v", r.Products)
	}
	p := r.Products[0]
	if p.Name != "Windows Defender" || p.Realtime != "on" || p.Signatures != "current" || p.ProductState == nil || *p.ProductState != 397568 {
		t.Fatalf("product = %+v", p)
	}
	want := model.DefenderState{Module: "present", RealtimeEnabled: "true", AntivirusEnabled: "true", TamperProtected: "false"}
	if r.Defender != want {
		t.Fatalf("defender = %+v", r.Defender)
	}
}

// Product names and error texts reach the console and the report.
func TestEvaluateStripsControlCharacters(t *testing.T) {
	r := Evaluate([]byte(`{"wsc_ok":true,"products":[{"displayName":"Ac\u001b[2Jme\r\n|x","productState":266240}],`+
		`"mp_module":true,"mp_ok":false,"mp_error":"bad\u0007\nthing"}`), nil)
	for _, s := range append([]string{r.Products[0].Name}, r.Errors...) {
		if strings.IndexFunc(s, func(c rune) bool { return c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) }) >= 0 {
			t.Fatalf("control character left in %q", s)
		}
	}
}

// Windows Security Center reports Microsoft Defender with real-time protection
// switched off in Windows Security as state 0x2000 ("snoozed" in the commonly
// observed encoding): seen in the lab as productState 401664 (0x062100), run
// product-off-20261209-215818, while Get-MpComputerStatus said real-time false.
// That pair counts as off; every other combination
// keeps its meaning, and a snoozed third-party product stays unknown.
const (
	defSnoozed   = `{"displayName":"Windows Defender","productState":401664}`
	otherSnoozed = `{"displayName":"Acme Endpoint","productState":270336}`
	mpNoValue    = `"mp_module":true,"mp_ok":true,"realtime":null,"antivirus":true,"tamper":false`
)

func TestEvaluateDefenderSnoozedNeedsTheCmdletToBeOff(t *testing.T) {
	cases := []struct {
		name string
		out  []byte
		want model.ProtectionState
	}{
		{"defender 0x1000, cmdlet off", probeJSON("["+defOn+"]", mpOff), model.ProtectionActive},
		{"defender 0x0000, cmdlet off", probeJSON("["+defOff+"]", mpOff), model.ProtectionInactive},
		{"defender 0x2000, cmdlet off", probeJSON("["+defSnoozed+"]", mpOff), model.ProtectionInactive},
		{"defender 0x2000, cmdlet on", probeJSON("["+defSnoozed+"]", mpOn), model.ProtectionActive},
		{"defender 0x2000, cmdlet failed", probeJSON("["+defSnoozed+"]", mpFailed), model.ProtectionUnknown},
		{"defender 0x2000, module absent", probeJSON("["+defSnoozed+"]", mpAbsent), model.ProtectionUnknown},
		{"defender 0x2000, cmdlet without a real-time value", probeJSON("["+defSnoozed+"]", mpNoValue), model.ProtectionUnknown},
		{"defender 0x2000, cmdlet presence not reported", probeJSON("["+defSnoozed+"]", `"mp_ok":false`), model.ProtectionUnknown},
		{"third party 0x2000, cmdlet off", probeJSON("["+otherSnoozed+"]", mpOff), model.ProtectionUnknown},
		{"third party 0x2000 and defender 0x2000, cmdlet off", probeJSON("["+otherSnoozed+","+defSnoozed+"]", mpOff), model.ProtectionUnknown},
		{"Bitdefender 0x2000 is not Defender", probeJSON(`[{"displayName":"Bitdefender Antivirus","productState":270336}]`, mpOff), model.ProtectionUnknown},
		{"defender expired 0x3000 stays unknown", probeJSON(`[{"displayName":"Windows Defender","productState":405760}]`, mpOff), model.ProtectionUnknown},
		{"defender 0x2000 wider than 24 bits is no reading", probeJSON(`[{"displayName":"Windows Defender","productState":16785664}]`, mpOff), model.ProtectionUnknown},
		{"defender 0x2000, module absent but a false value", probeJSON("["+defSnoozed+"]", `"mp_module":false,"mp_ok":true,"realtime":false`), model.ProtectionUnknown},
		{"defender 0x2000, cmdlet failed but a false value", probeJSON("["+defSnoozed+"]", `"mp_module":true,"mp_ok":false,"realtime":false`), model.ProtectionUnknown},
	}
	for _, c := range cases {
		r := Evaluate(c.out, nil)
		if r.State != c.want {
			t.Errorf("%s: state %q, want %q (errors %v)", c.name, r.State, c.want, r.Errors)
		}
		if r.State == model.ProtectionUnknown && len(r.Errors) == 0 {
			t.Errorf("%s: an unknown state must say why", c.name)
		}
	}
}

// The lab case, read back exactly: no error, Defender listed as off, the raw
// Security Center value kept for the record.
func TestEvaluateDefenderSnoozedCmdletOffRecord(t *testing.T) {
	r := Evaluate(probeJSON("["+defSnoozed+"]", mpOff), nil)
	if len(r.Errors) != 0 {
		t.Fatalf("errors = %v", r.Errors)
	}
	if len(r.Products) != 1 {
		t.Fatalf("products = %+v", r.Products)
	}
	p := r.Products[0]
	if p.Realtime != "off" || p.Signatures != "current" || p.ProductState == nil || *p.ProductState != 401664 {
		t.Fatalf("product = %+v", p)
	}
	if r.Defender.RealtimeEnabled != "false" {
		t.Fatalf("defender = %+v", r.Defender)
	}
}

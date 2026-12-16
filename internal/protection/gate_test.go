package protection

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

func activeRecord() model.ProtectionRecord {
	return Evaluate(probeJSON("["+defOn+"]", mpOn), nil)
}
func unknownRecord() model.ProtectionRecord  { return Evaluate(nil, errors.New("not found")) }
func inactiveRecord() model.ProtectionRecord { return Evaluate(probeJSON("["+defOff+"]", mpOff), nil) }

type gateRun struct {
	rec     model.ProtectionRecord
	err     error
	out     string
	prompts int
}

func runGate(rec model.ProtectionRecord, o Options, typed string) gateRun {
	var g gateRun
	var buf bytes.Buffer
	o.Out = &buf
	o.ReadLine = func() string { g.prompts++; return typed }
	g.rec, g.err = Gate(rec, o)
	g.out = buf.String()
	return g
}

// The question goes where the rest of the guard goes, and is there before the
// answer is read.
func TestGuardPromptUsesItsWriter(t *testing.T) {
	const question = "\n  Type the phrase to continue, or press Enter to quit: "
	var out bytes.Buffer
	asked := ""
	_, err := Gate(model.ProtectionRecord{State: model.ProtectionActive}, Options{
		Interactive: true,
		Out:         &out,
		ReadLine:    func() string { asked = out.String(); return "" },
	})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if !strings.HasSuffix(asked, question) {
		t.Errorf("the question was not in the guard's own writer when the answer was read:\n%s", asked)
	}
	if n := strings.Count(out.String(), strings.TrimSpace(question)); n != 1 {
		t.Errorf("the question is there %d times", n)
	}
}

func TestExitCodeAndFlagAreFixed(t *testing.T) {
	if ExitRefused != 20 {
		t.Fatalf("the documented exit code is 20, got %d", ExitRefused)
	}
	if AckFlag != "protection-ack" {
		t.Fatalf("flag = %q", AckFlag)
	}
	if len(ConfirmPhrase) < 15 {
		t.Fatalf("the phrase must be deliberate to type, got %q", ConfirmPhrase)
	}
}

func TestGateInactiveProceedsWithoutPrompt(t *testing.T) {
	for _, ack := range []bool{false, true} {
		g := runGate(inactiveRecord(), Options{Interactive: true, Ack: ack}, "")
		if g.err != nil || g.prompts != 0 || g.rec.Override != nil {
			t.Fatalf("ack=%v: err=%v prompts=%d override=%+v", ack, g.err, g.prompts, g.rec.Override)
		}
		if !strings.Contains(g.out, "inactive") {
			t.Fatalf("the state must be reported:\n%s", g.out)
		}
	}
}

func TestGateRefusalSaysWhatAndWhy(t *testing.T) {
	g := runGate(activeRecord(), Options{DetectedAs: "Made:Up/Name.X"}, "")
	if !errors.Is(g.err, ErrRefused) {
		t.Fatalf("err = %v", g.err)
	}
	for _, want := range []string{"ACTIVE", "Windows Defender", "Made:Up/Name.X", "quarantine", "--protection-ack", ConfirmPhrase, "20"} {
		if !strings.Contains(g.out, want) {
			t.Errorf("message lacks %q:\n%s", want, g.out)
		}
	}
}

// An edition no product was seen to detect must not claim that one does.
func TestGateClaimsNoDetectionItDoesNotKnow(t *testing.T) {
	for _, rec := range []model.ProtectionRecord{activeRecord(), unknownRecord()} {
		g := runGate(rec, Options{}, "")
		if !errors.Is(g.err, ErrRefused) || strings.Contains(g.out, "detects it") || !strings.Contains(g.out, "may be quarantined") {
			t.Errorf("%s: err=%v\n%s", rec.State, g.err, g.out)
		}
	}
}

func TestGateUnknownSaysInconclusive(t *testing.T) {
	g := runGate(unknownRecord(), Options{}, "")
	if !errors.Is(g.err, ErrRefused) {
		t.Fatalf("err = %v", g.err)
	}
	if !strings.Contains(g.out, "INCONCLUSIVE") || !strings.Contains(g.out, "not found") {
		t.Fatalf("message must say detection failed and why:\n%s", g.out)
	}
}

func TestGateTypedPhrase(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for _, rec := range []model.ProtectionRecord{activeRecord(), unknownRecord()} {
		g := runGate(rec, Options{Interactive: true, Now: func() time.Time { return now }}, " "+ConfirmPhrase+" ")
		if g.err != nil || g.prompts != 1 {
			t.Fatalf("%s: err=%v prompts=%d", rec.State, g.err, g.prompts)
		}
		o := g.rec.Override
		if o == nil || o.Method != MethodTyped || o.Phrase != ConfirmPhrase || !o.At.Equal(now) {
			t.Fatalf("%s: override = %+v", rec.State, o)
		}
		if g.rec.State != rec.State {
			t.Fatalf("an override must not change the recorded state: %s -> %s", rec.State, g.rec.State)
		}
	}
}

// Nothing short of the exact phrase lets the program continue, and it is asked once.
func TestGateRejectsAnythingElse(t *testing.T) {
	for _, typed := range []string{"", "y", "yes", "Y", "1", strings.ToLower(ConfirmPhrase), ConfirmPhrase + "!", ConfirmPhrase[:len(ConfirmPhrase)-1]} {
		g := runGate(activeRecord(), Options{Interactive: true}, typed)
		if !errors.Is(g.err, ErrRefused) || g.rec.Override != nil || g.prompts != 1 {
			t.Fatalf("typed %q: err=%v override=%+v prompts=%d", typed, g.err, g.rec.Override, g.prompts)
		}
	}
}

// Piped input is not an operator typing: it is never read.
func TestGateNonInteractiveNeverReadsInput(t *testing.T) {
	g := runGate(activeRecord(), Options{}, ConfirmPhrase)
	if !errors.Is(g.err, ErrRefused) || g.prompts != 0 {
		t.Fatalf("err=%v prompts=%d", g.err, g.prompts)
	}
}

func TestGateAckFlag(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		g := runGate(unknownRecord(), Options{Ack: true, Interactive: interactive}, "")
		if g.err != nil || g.prompts != 0 {
			t.Fatalf("err=%v prompts=%d", g.err, g.prompts)
		}
		if g.rec.Override == nil || g.rec.Override.Method != MethodFlag || g.rec.Override.At.IsZero() {
			t.Fatalf("override = %+v", g.rec.Override)
		}
		if !strings.Contains(g.out, "--protection-ack") {
			t.Fatalf("the use of the flag must be shown:\n%s", g.out)
		}
	}
}

func TestGateDemoReportsButDoesNotBlock(t *testing.T) {
	for _, rec := range []model.ProtectionRecord{activeRecord(), unknownRecord()} {
		g := runGate(rec, Options{Demo: true, Interactive: true, Ack: true}, "")
		if g.err != nil || g.prompts != 0 || g.rec.Override != nil || !g.rec.DemoMode {
			t.Fatalf("%s: err=%v prompts=%d rec=%+v", rec.State, g.err, g.prompts, g.rec)
		}
		if !strings.Contains(g.out, "demo") {
			t.Fatalf("demo must say why it continues:\n%s", g.out)
		}
	}
}

// A record that was never filled in must not be read as "nothing is running".
func TestGateEmptyStateRefuses(t *testing.T) {
	g := runGate(model.ProtectionRecord{}, Options{}, "")
	if !errors.Is(g.err, ErrRefused) {
		t.Fatalf("err = %v", g.err)
	}
}

// The override is on disk as soon as it is given: the program may be removed
// before any campaign is saved.
func TestLogOverrideAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "protection-overrides.jsonl")
	rec := activeRecord()
	if err := LogOverride(path, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("no override, nothing to write")
	}
	rec.Override = &model.ProtectionOverride{Method: MethodFlag, At: time.Now()}
	for range 2 {
		if err := LogOverride(path, rec); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("one line per start, got %d:\n%s", len(lines), b)
	}
	var back model.ProtectionRecord
	if err := json.Unmarshal([]byte(lines[1]), &back); err != nil {
		t.Fatal(err)
	}
	if back.State != model.ProtectionActive || back.Override == nil || len(back.Products) != 1 {
		t.Fatalf("record = %+v", back)
	}
	if err := LogOverride(filepath.Join(path, "not-a-folder"), rec); err == nil {
		t.Fatal("a record that cannot be written must be reported")
	}
}

func TestAttach(t *testing.T) {
	c := &model.Campaign{}
	Attach(c, nil, "run")
	if len(c.Protection) != 0 {
		t.Fatal("no record, nothing to attach")
	}
	first := activeRecord()
	first.CheckedAt = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	first.Override = &model.ProtectionOverride{Method: MethodFlag, At: first.CheckedAt}
	Attach(c, &first, "dry-run")
	Attach(c, &first, "run")
	Attach(c, &first, "run")
	if len(c.Protection) != 1 || strings.Join(c.Protection[0].Actions, ",") != "dry-run,run" {
		t.Fatalf("one session, each action once: %+v", c.Protection)
	}
	later := inactiveRecord()
	later.CheckedAt = first.CheckedAt.Add(time.Hour)
	Attach(c, &later, "re-finalize")
	if len(c.Protection) != 2 || c.Protection[0].Override == nil || !c.ProtectionOverridden() {
		t.Fatalf("a later clean session must not erase an earlier override: %+v", c.Protection)
	}
}

// The warning line is the one painted, in every state that stops; the words stay as they are.
func TestGateWarningIsPainted(t *testing.T) {
	paint := func(s string) string { return "<y>" + s + "</y>" }
	for name, rec := range map[string]model.ProtectionRecord{"active": activeRecord(), "unknown": unknownRecord()} {
		g := runGate(rec, Options{Warn: paint}, "")
		plain := runGate(rec, Options{}, "")
		if strings.Count(g.out, "<y>") != 1 || !strings.Contains(g.out, "<y>  *** ") {
			t.Errorf("%s: warning not painted once:\n%s", name, g.out)
		}
		if strings.NewReplacer("<y>", "", "</y>", "").Replace(g.out) != plain.out {
			t.Errorf("%s: painting changed the words", name)
		}
	}
	if g := runGate(inactiveRecord(), Options{Warn: paint}, ""); strings.Contains(g.out, "<y>") {
		t.Errorf("inactive is painted:\n%s", g.out)
	}
}

// The bar goes before every line the guard writes, the question too, and
// changes no word.
func TestGateBarKeepsWords(t *testing.T) {
	bar := func(s string) string { return "<b>" + s }
	cases := map[string]struct {
		rec   model.ProtectionRecord
		o     Options
		typed string
	}{
		"inactive": {rec: inactiveRecord()},
		"active":   {rec: activeRecord(), o: Options{Interactive: true}, typed: ConfirmPhrase},
		"refused":  {rec: activeRecord(), o: Options{Interactive: true}},
		"flag":     {rec: unknownRecord(), o: Options{Ack: true}},
		"demo":     {rec: activeRecord(), o: Options{Demo: true}},
	}
	for name, c := range cases {
		plain := runGate(c.rec, c.o, c.typed)
		o := c.o
		o.Bar, o.Warn = bar, func(s string) string { return "<y>" + s }
		g := runGate(c.rec, o, c.typed)
		for _, l := range strings.Split(strings.TrimSuffix(g.out, "\n"), "\n") {
			if !strings.HasPrefix(l, "<b>") {
				t.Errorf("%s: line without the bar: %q", name, l)
			}
		}
		if strings.NewReplacer("<b>", "", "<y>", "").Replace(g.out) != plain.out {
			t.Errorf("%s: the bar changed the words:\n%s", name, g.out)
		}
		if strings.Contains(g.out, "<y><b>") {
			t.Errorf("%s: the bar is inside the warning's colour", name)
		}
	}
}

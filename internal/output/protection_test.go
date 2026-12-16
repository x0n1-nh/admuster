package output

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

func protectionCampaign(root string, sessions ...model.ProtectionSession) *model.Campaign {
	return &model.Campaign{Client: "Synth", ID: "S-1", OutputDir: root, Protection: sessions}
}

func session(state model.ProtectionState, o *model.ProtectionOverride, actions ...string) model.ProtectionSession {
	return model.ProtectionSession{
		ProtectionRecord: model.ProtectionRecord{
			CheckedAt: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), State: state, Override: o,
			Products: []model.ProtectionProduct{{Name: "Windows Defender", Realtime: "on", Signatures: "stale"}},
			Defender: model.DefenderState{Module: "present", RealtimeEnabled: "true", AntivirusEnabled: "true", TamperProtected: "false"},
			Errors:   []string{"something could not be read"},
		},
		Actions: actions,
	}
}

func reports(t *testing.T, c *model.Campaign) (summary, checklist string) {
	t.Helper()
	l := NewLayout(c.OutputDir)
	if err := l.WriteSummary(SummaryInput{Campaign: c}); err != nil {
		t.Fatal(err)
	}
	if err := l.WriteChecklist(c); err != nil {
		t.Fatal(err)
	}
	s, err := os.ReadFile(l.SummaryFile())
	if err != nil {
		t.Fatal(err)
	}
	k, err := os.ReadFile(l.ChecklistFile())
	if err != nil {
		t.Fatal(err)
	}
	return string(s), string(k)
}

// Every report of an overridden campaign says so at the top, also when a later
// session found protection off.
func TestReportsAreLabelledWhenOverridden(t *testing.T) {
	typed := &model.ProtectionOverride{Method: "typed-confirmation", Phrase: "I ACCEPT THE QUARANTINE RISK",
		At: time.Date(2026, 12, 8, 10, 0, 5, 0, time.UTC)}
	c := protectionCampaign(t.TempDir(),
		session(model.ProtectionActive, typed, "run"),
		session(model.ProtectionInactive, nil, "re-finalize"))
	s, k := reports(t, c)
	for name, text := range map[string]string{"summary": s, "checklist": k} {
		at := strings.Index(text, "PROTECTION OVERRIDE")
		if at < 0 || at > 400 {
			t.Fatalf("%s: no override label near the top:\n%s", name, text)
		}
	}
	for _, want := range []string{"## Protection state at startup", "**active**", "**inactive**", "run", "re-finalize",
		"typed-confirmation", "I ACCEPT THE QUARANTINE RISK", "2026-12-08T10:00:05Z", "Windows Defender",
		"real-time on", "signatures stale", "tamper protection false", "something could not be read",
		"read when the program starts"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q:\n%s", want, s)
		}
	}
}

func TestReportsRecordStateWithoutOverride(t *testing.T) {
	flag := session(model.ProtectionActive, nil, "run")
	flag.DemoMode = true
	s, k := reports(t, protectionCampaign(t.TempDir(), flag))
	if strings.Contains(s, "PROTECTION OVERRIDE") || strings.Contains(k, "PROTECTION OVERRIDE") {
		t.Fatal("no override was used")
	}
	if !strings.Contains(s, "## Protection state at startup") || !strings.Contains(s, "demo mode") {
		t.Fatalf("the state is recorded even without an override:\n%s", s)
	}
}

func TestSummaryOfOlderCampaignHasNoProtectionSection(t *testing.T) {
	s, _ := reports(t, protectionCampaign(t.TempDir()))
	if strings.Contains(s, "Protection state") {
		t.Fatalf("nothing was recorded:\n%s", s)
	}
}

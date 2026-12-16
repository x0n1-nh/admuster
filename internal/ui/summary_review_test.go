package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/output"
)

// A finalisation that makes no archive leaves no archive to show: the one of
// an earlier campaign is not this campaign's.
func TestNoArchiveShownFromAnEarlierCampaign(t *testing.T) {
	a := testApp(t, "2\n\n3\n") // AES, an empty password, then "Create no archive"
	on(a, 100)
	a.Config.ProtectArchives = true
	a.archive = &output.ArchiveResult{Path: "EARLIER.zip", SHA256: strings.Repeat("ab", 32), Verified: true}
	c := summaryCampaign(t, "access denied")
	silence(t)
	if err := a.finalize(context.Background(), c, output.NewLayout(c.OutputDir), time.Time{}, time.Now(), logx.NewRedactor()); err == nil {
		t.Fatal("finalize without an archive reported no problem")
	}
	if a.archive != nil {
		t.Errorf("the earlier campaign's archive is still to be shown: %+v", a.archive)
	}
}

// When finalising again fails after the archive was made, the archive lines
// are still said in the rich style (the plain style says them in finalize).
func TestArchiveSaidWhenFinalisingAgainFails(t *testing.T) {
	a := testApp(t, "")
	on(a, 100)
	c := summaryCampaign(t, "access denied")
	a.archive = &output.ArchiveResult{Path: c.OutputDir + ".zip", SHA256: strings.Repeat("cd", 32), Verified: false, Note: "the copy differs"}
	seen := console.StripEscapes(printed(t, func() { a.sayArchiveLeft(c) }))
	for _, want := range []string{"Archive", "not verified", "cdcdcdcd", "the copy differs"} {
		if !strings.Contains(seen, want) {
			t.Errorf("%q missing:\n%s", want, seen)
		}
	}
	if a.archive != nil {
		t.Error("the archive is still kept for a later summary")
	}
}

// The tasks to run again show their state in colour, never as escape text.
func TestRichSelectiveRerunList(t *testing.T) {
	a := testApp(t, "")
	on(a, 100)
	keys := &fakeKeys{keys: []console.Key{k(console.KeyEnter)}}
	a.p.interactive = true
	a.p.keys = func() (console.KeyReader, error) { return keys, nil }
	a.p.style = func() console.Style { return console.StyleFor(console.Display{Dynamic: true}) } // as on a console
	c := summaryCampaign(t, "access denied")
	seen := console.StripEscapes(printed(t, func() { a.pickTasks(c) }))
	if strings.Contains(seen, "?[") || !strings.Contains(seen, "failed") || !strings.Contains(seen, "AlphaCheck") {
		t.Errorf("the list:\n%s", seen)
	}
}

package ui

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
)

// Confirmation tests for the 1.2.1 audit. Each test
// states the CORRECT behaviour, so it fails while the defect is present. Only
// invented names and passwords are used.

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	fn()
	w.Close()
	os.Stdout = old
	return <-done
}

// auditCampaign makes a campaign folder holding one raw task log.
func auditCampaign(t *testing.T, logText string) (*model.Campaign, output.Layout) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "Acme_ADMUSTER-1")
	wd := filepath.Join(root, "tools", "simtool", "sim-run")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wd, "sim-run.stdout.log"), []byte(logText), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &model.Campaign{Client: "Acme", ID: "ADMUSTER-1", Domain: "corp.local", DomainController: "dc.corp.local",
		OutputDir: root, Status: model.CampaignInterrupted,
		Tasks: []*model.Task{{ID: "sim-run", ToolID: "simtool", ToolName: "Sim", Name: "Sim Run", Enabled: true,
			Context: model.CtxDomainUser, Status: model.StatusRunning, WorkingDir: wd}}}
	return c, output.NewLayout(root)
}

func zipHolds(t *testing.T, path, needle string) bool {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("cannot open archive %s: %v", path, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(b), needle) {
			return true
		}
	}
	return false
}

// "Re-finalize outputs" on a campaign that stopped during a task
// must not put a raw log that still holds the password into the archive.
func TestAuditRefinalizeDoesNotArchiveRawPassword(t *testing.T) {
	silence(t)
	secret := "Invented-Pw-0004"
	c, layout := auditCampaign(t, "connecting with password "+secret+"\r\n")
	a := testApp(t, "")
	// Exactly what the resume screen does for "Re-finalize outputs".
	err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor())
	zipPath := archivePath(c.OutputDir, true, false)
	if _, statErr := os.Stat(zipPath); statErr != nil {
		// Refusing to archive is the safe outcome, but it must be reported.
		if err == nil {
			t.Fatal("no archive was written and no error was reported")
		}
		return
	}
	if zipHolds(t, zipPath, secret) {
		t.Fatal("the archive holds the raw password from the interrupted task's log")
	}
}

// When the archive cannot be written, finalisation must fail
// instead of ending as usual.
func TestAuditArchiveFailureFailsFinalisation(t *testing.T) {
	silence(t)
	c, layout := auditCampaign(t, "nothing secret\r\n")
	c.Status = model.CampaignCompleted
	c.Tasks[0].Status = model.StatusCompleted // a finished task: the refusal for interrupted ones must not be what these tests see
	// A folder where the archive file must go makes the write impossible.
	if err := os.MkdirAll(archivePath(c.OutputDir, false, false), 0o755); err != nil {
		t.Fatal(err)
	}
	a := testApp(t, "")
	if err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor()); err == nil {
		t.Fatal("finalize returned no error although no archive could be written")
	}
}

// Choosing AES and then giving no password must not end in an
// unencrypted archive.
func TestAuditEncryptionRequestedIsNotSilentlyDropped(t *testing.T) {
	silence(t)
	c, layout := auditCampaign(t, "nothing secret\r\n")
	c.Status = model.CampaignCompleted
	c.Tasks[0].Status = model.StatusCompleted // a finished task: the refusal for interrupted ones must not be what these tests see
	a := testApp(t, "2\n\n")                  // AES, then an empty password
	a.Config.ProtectArchives = true
	_ = a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor())
	if _, err := os.Stat(archivePath(c.OutputDir, false, false)); err == nil {
		t.Fatal("an unencrypted archive was written although encryption was chosen")
	}
}

// The plan shown before the run must show the arguments, so the
// operator sees what will really run.
func TestAuditPlanPreviewShowsArguments(t *testing.T) {
	c := &model.Campaign{Client: "Acme", ID: "ADMUSTER-1", Domain: "corp.local", OutputDir: t.TempDir(),
		Tasks: []*model.Task{{ID: "x", ToolName: "Sim", Name: "Sim Run", Enabled: true, Context: model.CtxStandardUser,
			Args: []string{"--unexpected-flag", "value-9"}}}}
	out := captureStdout(t, func() { testApp(t, "").printPlan(c) })
	if !strings.Contains(out, "--unexpected-flag") {
		t.Fatalf("the plan preview does not show the task arguments:\n%s", out)
	}
}

// A domain controller that is not in the typed domain must be
// reported by the scope check.
func TestAuditControllerOutsideDomainIsFlagged(t *testing.T) {
	c := &model.Campaign{Domain: "corp.local", DomainController: "dc01.other-org.example"}
	if w := validateScope(c, nil); len(w) == 0 {
		t.Fatal("scope check accepts a controller that does not belong to the domain")
	}
}

// A password typed in place of {{password}} must be refused.
func TestAuditLiteralPasswordInArgumentsIsRefused(t *testing.T) {
	if bad := catalog.ValidateArgs([]string{"--username", "{{username}}", "--password", "Invented-Pw-0005"}); bad == "" {
		t.Fatal("arguments with a literal password were accepted")
	}
}

// A one-character archive password must not be accepted.
func TestAuditShortArchivePasswordIsRefused(t *testing.T) {
	silence(t)
	if pw, ok := testApp(t, "2\na\na\n").chooseArchivePassword(); ok && pw == "a" {
		t.Fatal("a one-character archive password was accepted")
	}
}

// After a verified encrypted archive the program offers to delete the
// unencrypted campaign folder; the default answer is No.
func TestAuditOffersToRemovePlainFolderDefaultNo(t *testing.T) {
	silence(t)
	for _, tc := range []struct {
		answer     string
		wantFolder bool
	}{
		{"", true},    // default (and end of input): kept
		{"n\n", true}, // explicit no
		{"y\n", false},
	} {
		c, layout := auditCampaign(t, "nothing secret\r\n")
		c.Status = model.CampaignCompleted
		c.Tasks[0].Status = model.StatusCompleted // a finished task: the refusal for interrupted ones must not be what these tests see
		if err := os.WriteFile(filepath.Join(c.OutputDir, "campaign.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
		a := testApp(t, "2\nInvented-Arch-Pw-12\nInvented-Arch-Pw-12\n"+tc.answer)
		a.Config.ProtectArchives = true
		if err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor()); err != nil {
			t.Fatalf("answer %q: finalize failed: %v", tc.answer, err)
		}
		a.offerPendingRemoval()
		if _, err := os.Stat(archivePath(c.OutputDir, false, true)); err != nil {
			t.Fatalf("answer %q: no encrypted archive: %v", tc.answer, err)
		}
		_, err := os.Stat(c.OutputDir)
		if tc.wantFolder != (err == nil) {
			t.Fatalf("answer %q: folder present=%v, want %v", tc.answer, err == nil, tc.wantFolder)
		}
	}
}

// Review: a folder that is not a campaign folder is never offered for deletion,
// whatever the operator answers.
func TestAuditNeverDeletesAFolderThatIsNotACampaign(t *testing.T) {
	silence(t)
	c, layout := auditCampaign(t, "nothing secret\r\n") // no campaign.json in it
	c.Status = model.CampaignCompleted
	c.Tasks[0].Status = model.StatusCompleted
	a := testApp(t, "2\nInvented-Arch-Pw-12\nInvented-Arch-Pw-12\ny\ny\n")
	a.Config.ProtectArchives = true
	_ = a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor())
	a.offerPendingRemoval()
	if _, err := os.Stat(c.OutputDir); err != nil {
		t.Fatalf("a folder without campaign.json was deleted: %v", err)
	}
	for _, dir := range []string{filepath.VolumeName(os.TempDir()) + `\`, os.TempDir()} {
		if unsafeToRemove(dir, filepath.Join(dir, "x.zip")) == "" {
			t.Errorf("%s was judged safe to delete", dir)
		}
	}
}

// Review: when a log could not be cleaned of the password, nothing is archived.
func TestAuditFinalizeWithUncleanableLogWritesNoArchive(t *testing.T) {
	silence(t)
	secret := "Invented-Pw-0031"
	c, layout := auditCampaign(t, "connecting with password "+secret+"\r\n")
	c.Status = model.CampaignCompleted
	c.Tasks[0].Status = model.StatusCompleted
	log := filepath.Join(c.Tasks[0].WorkingDir, "sim-run.stdout.log")
	hold, err := os.Open(log) // an open handle without delete sharing blocks the rewrite
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	r := logx.NewRedactor()
	r.AddSecret(secret)
	a := testApp(t, "")
	if err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), r); err == nil {
		t.Fatal("finalize reported no error although a log could not be cleaned")
	}
	if _, err := os.Stat(archivePath(c.OutputDir, false, false)); err == nil {
		t.Fatal("an archive was written although a log still holds the password")
	}
}

// Review: the "log may be uncleaned" knowledge comes from the saved mark, not
// from the task's status: a task re-run after the interruption is no longer
// "running", but its earlier raw log is still in the campaign.
func TestAuditFinalizeUsesTheSavedUncleanedMark(t *testing.T) {
	silence(t)
	secret := "Invented-Pw-0032"
	for _, withPassword := range []bool{false, true} {
		c, layout := auditCampaign(t, "connecting with password "+secret+"\r\n")
		c.Status = model.CampaignCompleted
		c.Tasks[0].Status = model.StatusCompleted
		c.Tasks[0].LogsUncleaned = true
		input := ""
		if withPassword {
			input = secret + "\n"
		}
		a := testApp(t, input)
		err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor())
		zipPath := archivePath(c.OutputDir, false, false)
		_, statErr := os.Stat(zipPath)
		if !withPassword {
			if err == nil || statErr == nil {
				t.Fatalf("without the password: error %v, archive present %v", err, statErr == nil)
			}
			continue
		}
		if err != nil || statErr != nil {
			t.Fatalf("with the password: error %v, archive error %v", err, statErr)
		}
		if zipHolds(t, zipPath, secret) {
			t.Fatal("the archive holds the password of the uncleaned log")
		}
	}
}

// Second review, finding 6: a delete offer left over from an earlier
// finalisation (one that failed after its encrypted archive was written) must
// not be asked after another campaign, which would delete the first one's folder.
func TestAuditReview2NoStaleDeleteOfferFromAnotherCampaign(t *testing.T) {
	silence(t)
	c, layout := auditCampaign(t, "nothing secret\r\n")
	c.Status = model.CampaignCompleted
	c.Tasks[0].Status = model.StatusCompleted
	a := testApp(t, "")
	a.removal = &removalOffer{dir: filepath.Join(t.TempDir(), "Other_campaign"), archive: "other.zip"}
	if err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor()); err != nil {
		t.Fatal(err)
	}
	if a.removal != nil {
		t.Fatalf("after this campaign's finalisation the program would still offer to delete %q", a.removal.dir)
	}
}

// Second review, finding 2: another password already in memory (a Domain Admin
// rerun) must not stop the question for a context whose log is still raw.
func TestAuditReview2AsksForEveryUncleanedContext(t *testing.T) {
	silence(t)
	secret, other := "Invented-Pw-0041", "Invented-Pw-0042"
	for _, answered := range []bool{false, true} {
		c, layout := auditCampaign(t, "connecting with password "+secret+"\r\n")
		c.Status = model.CampaignCompleted
		c.Tasks[0].Status = model.StatusCompleted
		c.Tasks[0].LogsUncleaned = true
		r := logx.NewRedactor()
		r.AddSecret(other)
		input := ""
		if answered {
			input = secret + "\n"
		}
		a := testApp(t, input)
		err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), r)
		zipPath := archivePath(c.OutputDir, false, false)
		_, statErr := os.Stat(zipPath)
		if statErr == nil && zipHolds(t, zipPath, secret) {
			t.Fatalf("answered=%v: the archive holds the password of the uncleaned log", answered)
		}
		if !answered && (err == nil || statErr == nil) {
			t.Fatalf("without the password: error %v, archive present %v", err, statErr == nil)
		}
		if answered && (err != nil || statErr != nil) {
			t.Fatalf("with the password: error %v, archive error %v", err, statErr)
		}
	}
}

// Control: the finalisation right after the run that left the mark already holds
// that password and does not ask again.
func TestAuditReview2PasswordOfThisRunIsNotAskedAgain(t *testing.T) {
	silence(t)
	secret := "Invented-Pw-0043"
	c, layout := auditCampaign(t, "connecting with password "+secret+"\r\n")
	c.Status = model.CampaignCompletedWithErros
	c.Tasks[0].Status = model.StatusTimeout
	c.Tasks[0].LogsUncleaned, c.Tasks[0].UncleanedByThisRun = true, true
	r := logx.NewRedactor()
	r.AddSecret(secret)
	a := testApp(t, "") // no input: a question would stop the finalisation
	if err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), r); err != nil {
		t.Fatal(err)
	}
	if zipHolds(t, archivePath(c.OutputDir, false, false), secret) {
		t.Fatal("the archive holds the password")
	}
}

// Second review, finding 4: only a folder that holds nothing but what the
// program creates is deleted, and the question names it.
func TestAuditReview2OnlyAFolderTheProgramMadeIsDeleted(t *testing.T) {
	for _, tc := range []struct {
		extra      string // a file added to the campaign folder
		wantFolder bool
	}{
		{"", false},
		{"tools/simtool/sim-run.attempt-1/old.stdout.log", false},
		{"notes.txt", true},
		{"Photos/holiday.jpg", true},
		{"logs/mine.txt", true},
		{"tools/mine.txt", true},
		{"tools/my-scripts/a.ps1", true},
		{"tools/simtool/my-folder/a.txt", true},
	} {
		c, layout := auditCampaign(t, "nothing secret\r\n")
		c.Status = model.CampaignCompleted
		c.Tasks[0].Status = model.StatusCompleted
		files := []string{"campaign.json"}
		if tc.extra != "" {
			files = append(files, tc.extra)
		}
		for _, f := range files {
			p := filepath.Join(c.OutputDir, filepath.FromSlash(f))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a := testApp(t, "2\nInvented-Arch-Pw-12\nInvented-Arch-Pw-12\ny\n")
		a.Config.ProtectArchives = true
		var err error
		out := captureStdout(t, func() {
			err = a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor())
			a.offerPendingRemoval()
		})
		if err != nil {
			t.Fatalf("%q: finalize failed: %v", tc.extra, err)
		}
		_, statErr := os.Stat(c.OutputDir)
		if tc.wantFolder != (statErr == nil) {
			t.Errorf("%q: folder present=%v, want %v", tc.extra, statErr == nil, tc.wantFolder)
		}
		if tc.extra == "" && !strings.Contains(out, "Delete the unencrypted campaign folder "+c.OutputDir) {
			t.Errorf("the delete question does not name the folder:\n%s", out)
		}
	}
}

// Second review, extra: after a finalisation that reported a failure nothing is
// offered for deletion, even though the encrypted archive was verified.
func TestAuditReview2NoDeleteOfferAfterAFailedFinalisation(t *testing.T) {
	silence(t)
	c, layout := auditCampaign(t, "nothing secret\r\n")
	c.Status = model.CampaignCompleted
	c.Tasks[0].Status = model.StatusCompleted
	if err := os.WriteFile(filepath.Join(c.OutputDir, "campaign.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(layout.ValidationFile(), 0o755); err != nil { // the validation record cannot be written
		t.Fatal(err)
	}
	a := testApp(t, "2\nInvented-Arch-Pw-12\nInvented-Arch-Pw-12\n")
	a.Config.ProtectArchives = true
	if err := a.finalize(context.Background(), c, layout, time.Time{}, time.Now(), logx.NewRedactor()); err == nil {
		t.Fatal("control: the finalisation reported no failure")
	}
	if _, err := os.Stat(archivePath(c.OutputDir, false, true)); err != nil {
		t.Fatalf("control: no encrypted archive: %v", err)
	}
	if a.removal != nil {
		t.Fatalf("after a failed finalisation the program would still offer to delete %q", a.removal.dir)
	}
}

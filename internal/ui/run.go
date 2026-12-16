package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/defender"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
	"github.com/x0n1-nh/admuster/internal/privilege"
	"github.com/x0n1-nh/admuster/internal/protection"
)

// runCampaign executes (or dry-runs) a campaign, with the live dashboard,
// structured logging, controlled interruption and output finalization.
func (a *App) runCampaign(c *model.Campaign, opts engine.RunOptions) error {
	// Before the first write, so that even a run cut short leaves the record.
	action := "run"
	if opts.DryRun {
		action = "dry-run"
	}
	protection.Attach(c, a.protection, action)
	if err := saveCampaign(c); err != nil {
		return fmt.Errorf("save campaign: %w", err)
	}
	layout := output.NewLayout(c.OutputDir)
	if err := layout.Ensure(); err != nil {
		return err
	}

	redactor := logx.NewRedactor()
	logger, err := logx.New(layout.ExecutionLog(), logx.LevelDebug, redactor)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer logger.Close()
	logProtection(logger, a.protection)

	tm := a.toolManager()

	eng := &engine.Engine{
		Campaign:        c,
		Catalog:         a.Catalog,
		Tools:           tm,
		Log:             logger,
		Redactor:        redactor,
		Layout:          layout,
		Elevated:        a.Elevated,
		ContinueOnError: true,
		Check:           a.launchCheck(),
	}

	// Dry-run: no dashboard, just print resolved commands.
	if opts.DryRun {
		fmt.Println(a.p.st().Title("\n=== Dry-run: resolved commands ==="))
		eng.OnEvent = func(ev engine.Event) {
			if ev.Type == engine.EvInfo {
				fmt.Println("  " + integration.Printable(ev.Message))
			}
		}
		_ = eng.Run(context.Background(), opts)
		fmt.Println("\nDry-run complete. No tools were executed.")
		a.p.pause("")
		return nil
	}

	// Pre-collect credentials only for domain-context tasks that will actually
	// be launched (not completed-on-resume, not blocked by the preflight).
	creds := a.precollectCredentials(c, opts, redactor)
	eng.CredFunc = func(ctx model.ExecContext) (*privilege.Credential, error) {
		if cr, ok := creds[ctx]; ok {
			return cr, nil
		}
		return nil, fmt.Errorf("no credentials collected for %s", ctx)
	}

	// Signal handling for controlled interruption.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		logger.Warn("interrupt received: stopping after current task is terminated")
		cancel()
	}()
	defer signal.Stop(sigCh)

	// Live view. Verbosity is the campaign's own (preserved on resume); the
	// display (dynamic redraw vs plain append-only) follows Settings/ADMUSTER_CONSOLE.
	mode := console.ParseMode(campaignVerbosity(c, a.Config))
	disp, why := console.SelectDisplay(a.Config.ConsoleMode)
	logger.Info("console display", logx.F("display", disp.Name(), "reason", why, "verbosity", mode.String()))
	dash := console.NewDashboardWith(c, mode, disp, os.Stdout)
	logger.SetSink(dash)
	eng.OnEvent = dash.HandleEvent
	dash.Start()
	startedAt := time.Now()

	runErr := eng.Run(ctx, opts)

	dash.Stop()
	finishedAt := time.Now()
	fmt.Println() // move below dashboard

	if runErr != nil {
		fmt.Println("run ended:", runErr)
	}

	// Finalize outputs.
	if err := a.finalize(ctx, c, layout, startedAt, finishedAt, redactor); err != nil {
		fmt.Println(a.p.st().Bad("\n*** FINALIZATION FAILED: the campaign ended, but its deliverables are NOT complete ***"))
		fmt.Println("   ", err)
	}

	a.printRunSummary(c, layout)
	a.p.pause("")
	_ = logger.Close() // the log file must be closed before the folder can be deleted
	a.offerPendingRemoval()
	return nil
}

// precollectCredentials prompts once per distinct domain context that an
// enabled, non-manual task needs. Secrets are kept in memory and registered
// with the redactor; they are never written to disk.
func (a *App) precollectCredentials(c *model.Campaign, opts engine.RunOptions, redactor *logx.Redactor) map[model.ExecContext]*privilege.Credential {
	needed := a.credentialContexts(c, opts)
	out := map[model.ExecContext]*privilege.Credential{}
	for _, ctx := range needed {
		fmt.Printf("\nCredentials for %s (used only in memory, never stored):\n", ctx.Label())
		defUser := c.Domain + "\\"
		user := a.p.text("  Username", defUser, true)
		pass := a.p.password("  Password")
		for !redactor.AddSecret(pass) && !a.p.eof {
			fmt.Printf("  A password of at least %d characters is needed: a shorter one could not be removed from the logs.\n", logx.MinSecretLength)
			pass = a.p.password("  Password")
		}
		out[ctx] = &privilege.Credential{Username: user, Password: pass}
	}
	return out
}

// finalize writes environment, versions, validation, checklist, manifest,
// archive and summary.
func (a *App) finalize(ctx context.Context, c *model.Campaign, layout output.Layout, started, finished time.Time, redactor *logx.Redactor) error {
	a.archive = nil // only this campaign's archive is shown in its summary
	tm := a.toolManager()
	if redactor == nil {
		redactor = logx.NewRedactor()
	}
	// Everything that goes wrong here is collected and returned: a deliverable
	// that is missing or unchecked must never pass as a normal finish.
	var problems []string
	scrubFailed := false
	// An offer to delete a folder belongs to the finalisation that made it: one
	// left over from an earlier campaign must never be asked after this one.
	a.removal = nil
	failed := func(what string, err error) {
		if err != nil {
			problems = append(problems, what+": "+err.Error())
		}
	}

	// A credentialed task that was stopped, or still running when the program
	// stopped, may have left a log that was not cleaned. Ask for its password, or
	// refuse to archive a log that may hold it. Other passwords already in memory
	// say nothing about this one.
	for _, ctxName := range uncleanedCredentialContexts(c, redactor.HasExact()) {
		fmt.Printf("\n  A task that used other credentials (%s) was interrupted before its log was cleaned.\n", ctxName)
		fmt.Println("  That log may contain the password. Enter it (it is only used to remove it from the logs).")
		pw := a.p.password("  Password used for those tasks")
		if !redactor.AddSecret(pw) {
			return fmt.Errorf("not finalized: the raw log of an interrupted credentialed task may hold its password, and the password was not provided; nothing was archived")
		}
	}

	// Environment + Defender snapshot.
	check := a.defenderCheck
	if check == nil {
		check = defender.Check
	}
	def := check(ctx)
	env := output.CollectEnvironment(a.Version, privilege.CurrentUser(), a.Elevated, def)
	env.StartupProtection = c.Protection
	failed("environment record", layout.WriteEnvironment(env))

	// Tool versions used.
	var versions []output.ToolVersion
	seen := map[string]bool{}
	for _, t := range c.Tasks {
		if !t.Enabled || seen[t.ToolID] {
			continue
		}
		seen[t.ToolID] = true
		tv := output.ToolVersion{ToolID: t.ToolID, ToolName: t.ToolName}
		if info, ok := tm.Installed(t.ToolID); ok {
			tv.Version = info.Version
			tv.Source = info.Source
			tv.SHA256 = info.SHA256
			tv.AssetName = info.AssetName
			tv.Installed = true
			tv.Integrity = info.Integrity
			tv.Signature = info.Signature
			tv.Signer = info.Signer
			// That note was written at the import. What counts is what is there now.
			if info.Source == string(model.SourceIntegration) {
				if why := a.integrationChanged(t.ToolID); why != "" {
					tv.SHA256, tv.Integrity = "", why
				}
			}
		}
		versions = append(versions, tv)
	}
	failed("tool versions record", layout.WriteToolVersions(versions, c.Integrations))

	// Validation results.
	var results []output.ValidationResult
	for _, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		results = append(results, output.ValidateTask(t, t.WorkingDir))
	}
	failed("validation record", layout.WriteValidation(results))

	// Manual checklist (metadata).
	failed("manual checklist", layout.WriteChecklist(c))

	// Safety net: scrub any echoed exact secrets from captured tool output logs
	// before they are hashed and archived for delivery.
	if redactor.HasExact() {
		_ = filepath.Walk(layout.ToolsDir(), func(p string, fi os.FileInfo, werr error) error {
			if werr != nil || fi.IsDir() {
				return nil
			}
			if strings.HasSuffix(p, ".stdout.log") || strings.HasSuffix(p, ".stderr.log") {
				if err := redactor.ScrubFile(p); err != nil {
					scrubFailed = true
					failed("cleaning "+p, err)
				}
			}
			return nil
		})
	}

	// A partial (interrupted) campaign gets a clearly-named, separate archive so
	// an intermediate collection is never mistaken for a final deliverable.
	partial := c.Status == model.CampaignInterrupted

	// Archive format, chosen before writing summary.md (which names the
	// archive but NOT its hash — avoiding a circular reference). Standard ZIP
	// is the default: Windows Explorer extracts it natively. AES-256 is an
	// explicit opt-in with a compatibility warning; ZipCrypto is never used.
	var archivePassword string
	noArchive := false
	if a.Config.ProtectArchives {
		var ok bool
		archivePassword, ok = a.chooseArchivePassword()
		noArchive = !ok
		if archivePassword != "" {
			redactor.AddSecret(archivePassword)
		}
	}
	destZip := archivePath(c.OutputDir, partial, archivePassword != "")

	// Finalization order: summary.md -> manifest -> archive -> verify -> sidecar.
	// summary.md and validation.json are written BEFORE the manifest and archive,
	// so they are hashed and included inside the ZIP.
	failed("summary", layout.WriteSummary(output.SummaryInput{
		Campaign:    c,
		Environment: env,
		Versions:    versions,
		Validation:  results,
		ArchiveName: filepath.Base(destZip),
		Partial:     partial,
		Encrypted:   archivePassword != "",
		LogsPath:    layout.LogsDir(),
		StartedAt:   started,
		FinishedAt:  finished,
	}))

	// Manifest: hash every collected file (excludes itself; the archive lives
	// outside the campaign dir so it is not self-referenced).
	if _, err := layout.BuildManifest(); err != nil {
		failed("checksum manifest", err)
	}

	// Archive (outside the campaign dir) + verify + external .sha256 sidecar.
	if scrubFailed {
		// A log that may still hold the password must not go into a deliverable.
		problems = append(problems, "no archive was created: at least one log could not be cleaned of the password (close any program still using it and finalize again)")
		return errors.New(strings.Join(problems, "; "))
	}
	if noArchive {
		problems = append(problems, "no archive was created: encryption was requested but not completed (no password, or it was refused)")
		return errors.New(strings.Join(problems, "; "))
	}
	arch, err := output.CreateArchive(c.OutputDir, destZip, archivePassword)
	if err != nil {
		failed("archive", err)
	} else if arch != nil {
		note := ""
		if partial {
			note = " (PARTIAL)"
		}
		format := "standard ZIP (extractable by Windows Explorer)"
		if arch.Encrypted {
			format = "AES-256 ZIP (NOT extractable by Windows Explorer; use 7-Zip/WinZip)"
		}
		if _, rich := a.p.themed(); rich {
			a.archive, a.archivePartial = arch, partial // the summary shows it
		} else {
			fmt.Printf("  archive%s : %s\n  format     : %s\n  verified   : %v\n  sha256     : %s (sidecar %s.sha256)\n",
				note, arch.Path, format, arch.Verified, arch.SHA256, filepath.Base(arch.Path))
			if arch.Note != "" && !arch.Verified {
				fmt.Println("  note       :", arch.Note)
			}
		}
		if !arch.Verified {
			problems = append(problems, "the archive was written but could not be verified: "+arch.Note)
		}
		if arch.Encrypted {
			fmt.Printf("  WARNING    : the campaign folder %s is NOT encrypted and holds the same data as the archive.\n", c.OutputDir)
			fmt.Println("               The encryption protects only the archive file: protect or remove that folder yourself.")
			switch {
			case len(arch.Skipped) > 0:
				fmt.Printf("  %d unfinished file(s) (*.part, *.tmp) are not in the archive: the folder is kept.\n", len(arch.Skipped))
			case len(problems) > 0:
				fmt.Println("  the finalisation reported errors: the folder is kept.")
			case arch.Verified:
				a.removal = &removalOffer{dir: c.OutputDir, archive: arch.Path, tasks: c.Tasks}
			}
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// uncleanedCredentialContexts lists the credential contexts (one entry each) of
// tasks whose raw log may still hold a password that has to be asked for: a task
// still marked running, or one whose "logs uncleaned" mark was never cleared
// (also after it was re-run). A mark left by the run that just ended is not
// asked for when that run's passwords are still in memory.
func uncleanedCredentialContexts(c *model.Campaign, inMemory bool) []string {
	var out []string
	seen := map[model.ExecContext]bool{}
	for _, t := range c.Tasks {
		if !t.Enabled || !t.Context.NeedsCredentials() || seen[t.Context] {
			continue
		}
		if inMemory && t.UncleanedByThisRun {
			continue
		}
		if t.Status == model.StatusRunning || t.LogsUncleaned {
			seen[t.Context] = true
			out = append(out, string(t.Context))
		}
	}
	return out
}

// archivePath names the deliverable: <campaign>.zip, <campaign>.partial.zip
// for an interrupted run, and an ".aes256" infix for encrypted archives so the
// format is visible from the file name.
func archivePath(outputDir string, partial, encrypted bool) string {
	name := filepath.Clean(outputDir)
	if partial {
		name += ".partial"
	}
	if encrypted {
		name += ".aes256"
	}
	return name + ".zip"
}

// MinArchivePasswordLength is the shortest password accepted for the encrypted
// archive: the archive format derives its key with few iterations, so a short
// password can be guessed from the file.
const MinArchivePasswordLength = 12

// chooseArchivePassword asks for the archive format. It returns ("", true) for
// the standard ZIP (the default), (password, true) for AES-256, and (_, false)
// when encryption was asked for but not completed: in that case no archive is
// to be written, so a deliverable the operator believes encrypted is never
// written in clear. The standard ZIP is only used after an explicit choice.
func (a *App) chooseArchivePassword() (string, bool) {
	idx := a.p.choice("\nArchive format:", []string{
		"Standard ZIP - extractable natively by Windows Explorer (recommended)",
		"AES-256 encrypted ZIP - NOT extractable by Windows Explorer (needs 7-Zip, WinZip or another AES-capable tool)",
	}, 0)
	if idx != 1 {
		return "", true
	}
	fmt.Println("  WARNING: Windows Explorer cannot open AES-256 archives (it fails with error 0x80004005).")
	fmt.Println("  The recipient will need 7-Zip, WinZip or another AES-capable extractor, and the password.")
	for {
		pw := a.p.password(fmt.Sprintf("  Archive password (at least %d characters)", MinArchivePasswordLength))
		switch {
		case len([]rune(pw)) < MinArchivePasswordLength:
			fmt.Printf("  the password must have at least %d characters.\n", MinArchivePasswordLength)
		case a.p.password("  Confirm password") != pw:
			fmt.Println("  passwords do not match.")
		default:
			return pw, true
		}
		switch a.p.choice("\nEncryption was requested but no valid password was given:", []string{
			"Try again",
			"Create a standard ZIP instead (NOT encrypted)",
			"Create no archive",
		}, 0) {
		case 0:
		case 1:
			return "", true
		default:
			return "", false
		}
	}
}

func (a *App) printRunSummary(c *model.Campaign, layout output.Layout) {
	if a.richSummary(c, layout) {
		return
	}
	// Denominator = all planned enabled, non-manual tasks (incl. pending/cancelled),
	// so an interrupted campaign is never shown as 100%.
	var total, done, failed, timeout, cancelled, blocked, pending, manual int
	for _, t := range c.Tasks {
		if !t.Enabled {
			continue
		}
		if t.Manual {
			manual++
			continue
		}
		total++
		switch t.Status {
		case model.StatusCompleted:
			done++
		case model.StatusFailed:
			failed++
		case model.StatusTimeout:
			timeout++
		case model.StatusCancelled:
			cancelled++
		case model.StatusSkipped, model.StatusBlocked:
			blocked++
		default:
			pending++
		}
	}
	terminated := done + failed + timeout + cancelled + blocked
	progress, success := 0, 0
	if total > 0 {
		progress = terminated * 100 / total
		success = done * 100 / total
	}
	st := a.p.st()
	fmt.Println(st.Title("\n=== Campaign finished ==="))
	fmt.Printf("  status      : %s\n", paintCampaign(st, c.Status))
	fmt.Printf("  progress    : %d%% (%d/%d finished)   success rate: %d%% (%d/%d succeeded)\n",
		progress, terminated, total, success, done, total)
	count := func(label string, n int, paint func(string) string) string {
		return paintCount(n, fmt.Sprintf("%s: %d", label, n), paint)
	}
	fmt.Printf("  %s · %s · %s · %s · %s · pending: %d · manual: %d\n",
		count("completed", done, st.Good), count("failed", failed, st.Bad), count("timeout", timeout, st.Bad),
		count("cancelled", cancelled, st.Attention), count("skipped/blocked", blocked, st.Attention), pending, manual)
	for _, t := range c.Tasks {
		if t.Enabled && t.Error != "" && output.IsIssue(t.Status) {
			fmt.Println(st.Status(t.Status, fmt.Sprintf("    - %s [%s]: %s", t.Name, t.Status, t.Error)))
			if t.Diagnostic != "" {
				fmt.Printf("        cause   : %s\n", t.Diagnostic)
			}
			if ev := output.EvidencePaths(c.OutputDir, t); ev != "" {
				fmt.Printf("        evidence: %s\n", strings.ReplaceAll(ev, "`", ""))
			}
		}
	}
	if c.ProtectionOverridden() {
		fmt.Println(st.Attention("  protection  : OVERRIDE recorded for this campaign (see summary.md)"))
	}
	fmt.Printf("  output dir  : %s\n", c.OutputDir)
	fmt.Printf("  summary     : %s\n", layout.SummaryFile())
	fmt.Printf("  logs        : %s\n", layout.LogsDir())
	if c.Status == model.CampaignInterrupted || c.Status == model.CampaignFailed || c.Status == model.CampaignCompletedWithErros {
		fmt.Println("  resume      : available (main menu 2 -> Resume) to re-run failed/blocked/pending tasks")
	}
}

// logProtection writes this session's startup protection state to the campaign
// log, as a warning when it was overridden.
func logProtection(logger *logx.Logger, r *model.ProtectionRecord) {
	if r == nil {
		return
	}
	f := logx.F("state", string(r.State), "checked_at", r.CheckedAt.Format(time.RFC3339), "demo_mode", r.DemoMode)
	if r.Override == nil {
		logger.Info("startup protection state", f)
		return
	}
	f["override"] = r.Override.Method
	f["override_at"] = r.Override.At.Format(time.RFC3339)
	logger.Warn("startup protection state: OVERRIDDEN by the operator", f)
}

func saveCampaign(c *model.Campaign) error {
	return config.SaveCampaign(c)
}

// credentialContexts returns the distinct credentialed contexts needed by the
// tasks the engine will actually launch under opts (deterministic order).
func (a *App) credentialContexts(c *model.Campaign, opts engine.RunOptions) []model.ExecContext {
	seen := map[model.ExecContext]bool{}
	var out []model.ExecContext
	for _, t := range c.Tasks {
		if !engine.WillRun(t, a.Catalog.Tool(t.ToolID), opts) || !t.Context.NeedsCredentials() {
			continue
		}
		if _, blocked := opts.Blocked[t.ID]; blocked {
			continue
		}
		if !seen[t.Context] {
			seen[t.Context] = true
			out = append(out, t.Context)
		}
	}
	return out
}

// campaignVerbosity returns the campaign's stored verbosity, falling back to
// the application setting for campaigns created before v1.2.1.
func campaignVerbosity(c *model.Campaign, cfg *model.AppConfig) string {
	if c.Verbosity != "" {
		return c.Verbosity
	}
	if cfg != nil && cfg.Verbosity != "" {
		return cfg.Verbosity
	}
	return "normal"
}

// offerRemoveCampaignFolder asks whether to delete the unencrypted campaign
// folder after a verified encrypted archive was written. The default is No:
// deleting is irreversible, and without the folder the campaign can no longer be
// resumed or re-finalised. The question is never asked when the archive could
// not be verified.
func (a *App) offerPendingRemoval() {
	r := a.removal
	a.removal = nil
	if r == nil {
		return
	}
	a.offerRemoveCampaignFolder(r.dir, r.archive, r.tasks)
}

func (a *App) offerRemoveCampaignFolder(dir, archive string, tasks []*model.Task) {
	why := unsafeToRemove(dir, archive)
	if why == "" {
		if other := foreignEntry(dir, tasks); other != "" {
			why = "it holds something this program did not create (" + other + ")"
		}
	}
	if why != "" {
		fmt.Printf("  the campaign folder %s is kept: %s\n", dir, why)
		return
	}
	if !a.p.yesNo("  Delete the unencrypted campaign folder "+dir+" now? (it cannot be resumed afterwards)", false) {
		fmt.Println("  the campaign folder was kept.")
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		fmt.Println("  the campaign folder could not be fully removed:", err)
		return
	}
	fmt.Println("  the campaign folder was deleted; only the archive remains.")
}

// unsafeToRemove returns the reason a folder must NOT be deleted as "the
// campaign folder", or "" when it is safe. The operator may have chosen any
// existing folder as the output directory, so the program deletes only a folder
// that is a campaign folder and nothing else.
func unsafeToRemove(dir, archive string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "its path could not be resolved"
	}
	abs = filepath.Clean(abs)
	if vol := filepath.VolumeName(abs); abs == vol+string(filepath.Separator) || abs == vol {
		return "it is a drive root"
	}
	if home, herr := os.UserHomeDir(); herr == nil {
		h := filepath.Clean(home)
		if strings.EqualFold(abs, h) || strings.HasPrefix(strings.ToLower(h), strings.ToLower(abs)+string(filepath.Separator)) {
			return "it is the user's home folder or one that contains it"
		}
	}
	if absArch, aerr := filepath.Abs(archive); aerr == nil {
		if rel, rerr := filepath.Rel(abs, absArch); rerr == nil && !strings.HasPrefix(rel, "..") {
			return "the archive is inside it"
		}
	}
	if _, serr := os.Stat(filepath.Join(abs, "campaign.json")); serr != nil {
		return "it holds no campaign.json: it was not created as a campaign folder"
	}
	nested := false
	_ = filepath.Walk(abs, func(p string, fi os.FileInfo, werr error) error {
		if werr == nil && !fi.IsDir() && strings.EqualFold(fi.Name(), "campaign.json") && filepath.Dir(p) != abs {
			nested = true
		}
		return nil
	})
	if nested {
		return "it holds other campaigns"
	}
	return ""
}

// foreignEntry returns the first entry of a campaign folder that this program
// does not create, or "" when there is none. It knows the files at the top, the
// campaign log, and tools\<tool>\<task>[.attempt-N]; what a tool wrote inside
// its own task folder belongs to the campaign.
func foreignEntry(dir string, tasks []*model.Task) string {
	layout := output.NewLayout(dir)
	files := map[string]bool{}
	for _, p := range []string{config.CampaignStatePath(dir), layout.EnvironmentFile(), layout.ToolVersionsFile(),
		layout.ValidationFile(), layout.ChecklistFile(), layout.ManifestFile(), layout.SummaryFile(), layout.ExecutionLog()} {
		files[strings.ToLower(filepath.Clean(p))] = true
	}
	folders := map[string]bool{}
	taskFolders := map[string]bool{}
	for _, d := range []string{layout.LogsDir(), layout.ToolsDir()} {
		folders[strings.ToLower(filepath.Clean(d))] = true
	}
	for _, t := range tasks {
		work := layout.TaskWorkDir(t.ToolID, t.ID)
		folders[strings.ToLower(filepath.Dir(work))] = true
		taskFolders[strings.ToLower(work)] = true
	}
	found := ""
	err := filepath.Walk(filepath.Clean(dir), func(p string, fi os.FileInfo, werr error) error {
		if werr != nil {
			return werr
		}
		if p == filepath.Clean(dir) {
			return nil
		}
		key := strings.ToLower(p)
		switch {
		case fi.IsDir() && taskFolders[attemptSuffix.ReplaceAllString(key, "")]:
			return filepath.SkipDir
		case fi.IsDir() && folders[key], !fi.IsDir() && files[key]:
			return nil
		}
		found, _ = filepath.Rel(dir, p)
		return filepath.SkipAll
	})
	if err != nil {
		return "a part of it could not be read: " + err.Error()
	}
	return found
}

// attemptSuffix is what the engine appends to the folder of an earlier attempt.
var attemptSuffix = regexp.MustCompile(`\.attempt-[0-9]+$`)

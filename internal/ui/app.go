package ui

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/defender"
	"github.com/x0n1-nh/admuster/internal/edition"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
	"github.com/x0n1-nh/admuster/internal/privilege"
	"github.com/x0n1-nh/admuster/internal/protection"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// App is the interactive application controller.
type App struct {
	Version  string
	Paths    config.Paths
	Config   *model.AppConfig
	Catalog  *catalog.Catalog
	Elevated bool
	p        *prompter

	// protection is what the startup guard read for this session.
	protection *model.ProtectionRecord

	// unlisted are the integrations that cannot be used now, with the reason.
	unlisted []integration.Entry

	// removal is set by finalize when an encrypted archive was verified: the
	// question "delete the unencrypted folder?" is asked later, once the log
	// file of the campaign is closed (Windows cannot delete an open file).
	removal *removalOffer
	// archive is the archive of the run that just ended, for the rich
	// summary to show; it is said there, once.
	archive        *output.ArchiveResult
	archivePartial bool

	// defenderCheck reads Defender for the environment record; nil means
	// defender.Check. Tests give their own: the real probe takes seconds.
	defenderCheck func(context.Context) *defender.Status
}

type removalOffer struct {
	dir, archive string
	tasks        []*model.Task // tells which folders under tools\ are the campaign's
}

// StartOptions carries what the command line decides about startup.
type StartOptions struct {
	ProtectionAck bool
}

// startupHost is what the startup guard needs from the machine it runs on.
type startupHost struct {
	read        func(context.Context) model.ProtectionRecord
	interactive bool
	out         io.Writer
	colour      bool // out is the program's console: the warning may be coloured
}

// NewApp runs the startup protection guard and then wires up paths, config and
// the catalog. It returns protection.ErrRefused when the guard stops the program.
func NewApp(version string, opts StartOptions) (*App, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// Resolve symlinks so data/ sits next to the real binary.
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	host := startupHost{read: protection.Read, interactive: protection.StdinIsConsole(), out: os.Stdout, colour: true}
	return newApp(version, exe, opts, host, newPrompter())
}

func newApp(version, exe string, opts StartOptions, host startupHost, p *prompter) (*App, error) {
	paths := config.DefaultPaths(exe)
	// Reading the settings writes nothing; the guard needs demo_mode from them.
	cfg, err := config.LoadAppConfig(paths)
	if err != nil {
		return nil, err
	}
	// The startup guard. Everything that writes, unpacks or touches a tool comes
	// after it.
	// The screens' theme follows the settings of the moment.
	if p.theme == nil {
		p.theme = func() console.Theme {
			disp, _ := console.SelectDisplay(cfg.ConsoleMode)
			cols, rows := console.TerminalSize()
			t := console.ThemeFor(disp, cols-1)
			t.Rows = rows
			return t
		}
	}
	p.interactive = host.interactive
	if p.keys == nil && host.colour {
		p.keys = console.OpenKeys
	}
	// The warning is yellow where the screens are coloured (same rule: a console, no NO_COLOR).
	disp, _ := console.SelectDisplay(cfg.ConsoleMode)
	warnStyle := console.StyleFor(disp)
	if !host.colour {
		warnStyle = console.Style{}
	}
	t, rich := p.themed()
	rich = rich && host.colour
	checking := "Checking antivirus protection, this takes a few seconds..."
	if rich {
		fmt.Fprint(host.out, console.ClearScreen+"\n")
		for _, l := range startTitle(t, version, edition.Name()) {
			fmt.Fprintln(host.out, l)
		}
		fmt.Fprintln(host.out)
		checking = t.Paint(console.ToneFaint, "  "+checking)
	}
	fmt.Fprintln(host.out, checking)
	rec := host.read(context.Background())
	gateOpts := protection.Options{
		Demo:        cfg.DemoMode,
		DetectedAs:  edition.DetectedAs(),
		Ack:         opts.ProtectionAck,
		Interactive: host.interactive,
		ReadLine:    func() string { return p.line("") },
		Out:         host.out,
		Warn:        warnStyle.Attention,
	}
	if rich {
		tone := console.ToneAttention
		if rec.State == model.ProtectionInactive {
			tone = console.ToneGood
		}
		gateOpts.Bar = guardBar(t, tone)
		gateOpts.Warn = func(s string) string { return t.Bold(t.Paint(console.ToneAttention, s)) }
	}
	guard, err := protection.Gate(rec, gateOpts)
	if err != nil {
		return nil, err
	}
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	// An override goes to disk before anything else happens in this session.
	if err := protection.LogOverride(filepath.Join(paths.ConfigDir, "protection-overrides.jsonl"), guard); err != nil {
		return nil, fmt.Errorf("the protection override could not be recorded: %w", err)
	}
	// Keep paths in sync with config overrides.
	if cfg.ToolsDir != "" {
		paths.ToolsDir = cfg.ToolsDir
	}
	if cfg.CacheDir != "" {
		paths.CacheDir = cfg.CacheDir
	}
	// Demo mode is fully isolated: force offline so no real download can occur.
	if cfg.DemoMode {
		cfg.OfflineMode = true
	}

	cat, err := catalog.Load(paths.DataDir, cfg.DemoMode)
	if err != nil {
		return nil, err
	}
	if err := cat.MaterializeScripts(paths.ScriptDir); err != nil {
		return nil, err
	}

	p.style = func() console.Style {
		disp, _ := console.SelectDisplay(cfg.ConsoleMode)
		return console.StyleFor(disp)
	}
	app := &App{
		Version:  version,
		Paths:    paths,
		Config:   cfg,
		Catalog:  cat,
		Elevated: privilege.IsElevated(),
		p:        p,

		protection: &guard,
	}
	if err := app.prepareBuiltins(); err != nil {
		return nil, err
	}
	if cfg.DemoMode {
		app.recordDemoMetadata()
	}
	return app, nil
}

// recordDemoMetadata records consistent, clearly-simulated metadata for each
// demo tool (real SHA-256 of the simulated script, demo source, simulated
// verification) so the Tool Manager is consistent and never presents simulated
// data as a real authenticity check.
func (a *App) recordDemoMetadata() {
	tm := a.toolManager()
	for _, def := range a.Catalog.Tools {
		if !def.Demo {
			continue
		}
		exe, err := tm.ResolveExecutable(def)
		if err != nil || exe == "" {
			continue
		}
		_ = tm.RecordDemo(def, exe)
	}
}

// prepareBuiltins materializes bundled scripts for builtin tools into their
// install dirs so they resolve like any other tool.
func (a *App) prepareBuiltins() error {
	for _, def := range a.Catalog.Tools {
		if def.Source.Type != model.SourceBuiltin || def.Executable == "" {
			continue
		}
		src := filepath.Join(a.Paths.ScriptDir, def.Executable)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dstDir := filepath.Join(a.Paths.ToolsDir, def.ID)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return err
		}
		dst := filepath.Join(dstDir, def.Executable)
		if err := copyFile(src, dst); err != nil {
			return err
		}
		// Provenance for the bundled collector: real hash, match
		// against the copy embedded in this build, signature-block presence.
		if _, err := a.toolManager().RecordBuiltin(def, dst, catalog.EmbeddedScript(def.Executable), a.Version); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) toolManager() *toolmgr.Manager {
	return toolmgr.New(a.Paths.ToolsDir, a.Paths.CacheDir, a.Config.OfflineMode, nil)
}

// Run drives the main menu until the operator quits.
func (a *App) Run() error {
	a.banner()
	for {
		if b := a.demoBanner(); b != "" {
			if t, ok := a.p.themed(); ok {
				b = t.Paint(console.ToneAttention, t.Fit(b))
			}
			fmt.Println("\n" + b)
		}
		choice := a.p.choice("\nMain menu:", []string{
			"New campaign",
			"Resume / open existing campaign",
			"Tool Manager",
			"Windows Defender check",
			"Settings",
			"Quit",
		}, 0)

		switch choice {
		case 0:
			if err := a.newCampaign(); err != nil {
				fmt.Println("campaign error:", err)
			}
		case 1:
			if err := a.resumeCampaign(); err != nil {
				fmt.Println("resume error:", err)
			}
		case 2:
			a.toolManagerScreen()
		case 3:
			a.defenderScreen(context.Background())
		case 4:
			a.settingsScreen()
		case 5:
			fmt.Println("Goodbye.")
			return nil
		}
	}
}

// demoBanner returns the persistent DEMO MODE line (empty when not in demo).
func (a *App) demoBanner() string {
	if a.Config.DemoMode {
		return "  *** DEMO MODE — simulated tools only · no real AD · no downloads ***"
	}
	return ""
}

func (a *App) banner() {
	if t, ok := a.p.themed(); ok {
		a.richBanner(t)
		return
	}
	fmt.Println("==============================================================")
	fmt.Println(a.p.st().Title("  ADMuster  v" + a.Version))
	fmt.Println("  Active Directory Security Assessment — collection runner")
	fmt.Println("==============================================================")
	if b := a.demoBanner(); b != "" {
		fmt.Println(b)
	}
	fmt.Printf("  Base dir : %s\n", a.Paths.Base)
	fmt.Printf("  Tools dir: %s\n", a.Paths.ToolsDir)
	fmt.Printf("  Elevated : %v    Offline: %v    Demo: %v\n", a.Elevated, a.Config.OfflineMode, a.Config.DemoMode)
	if r := a.protection; r != nil {
		note := ""
		if r.Override != nil {
			note = a.p.st().Attention("  *** OVERRIDE (" + r.Override.Method + "), recorded in each campaign ***")
		}
		fmt.Printf("  Antivirus protection at startup: %s%s\n", r.State, note)
	}
	if !a.Elevated {
		fmt.Println("  Note: running without local admin; elevated tasks will prompt via UAC.")
	}
	if len(a.Catalog.Warnings) > 0 {
		fmt.Println("  Catalog warnings (on-disk overrides):")
		for _, w := range a.Catalog.Warnings {
			fmt.Println("    ! " + integration.Printable(w))
		}
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

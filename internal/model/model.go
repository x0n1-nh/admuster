// Package model defines the shared domain types used across the orchestrator.
// These types are intentionally free of behaviour so they can be serialized to
// JSON for persistence and shared by every other package without import cycles.
package model

import "time"

// ExecContext is the Windows execution context (identity/privilege) under which
// a task is run. It maps to native Windows authorization mechanisms only; the
// orchestrator never implements UAC bypass or privilege escalation.
type ExecContext string

const (
	// CtxStandardUser runs the task as the current interactive (non-elevated) user.
	CtxStandardUser ExecContext = "standard_user"
	// CtxLocalAdmin runs the task elevated on the local machine (UAC prompt).
	CtxLocalAdmin ExecContext = "local_admin"
	// CtxDomainUser runs the task as a supplied domain user (PowerShell Start-Process -Credential).
	CtxDomainUser ExecContext = "domain_user"
	// CtxDomainAdmin runs the task as a supplied domain admin (PowerShell Start-Process -Credential).
	CtxDomainAdmin ExecContext = "domain_admin"
)

// Valid reports whether c is one of the known execution contexts.
func (c ExecContext) Valid() bool {
	switch c {
	case CtxStandardUser, CtxLocalAdmin, CtxDomainUser, CtxDomainAdmin:
		return true
	}
	return false
}

// Label returns a short human-readable label for the context.
func (c ExecContext) Label() string {
	switch c {
	case CtxStandardUser:
		return "Standard User"
	case CtxLocalAdmin:
		return "Local Administrator"
	case CtxDomainUser:
		return "Domain User"
	case CtxDomainAdmin:
		return "Domain Administrator"
	default:
		return string(c)
	}
}

// NeedsElevation reports whether the context requires a UAC elevation prompt.
func (c ExecContext) NeedsElevation() bool {
	return c == CtxLocalAdmin
}

// NeedsAdmin reports whether the context requires administrative rights
// (local elevation or domain-admin credentials).
func (c ExecContext) NeedsAdmin() bool {
	return c == CtxLocalAdmin || c == CtxDomainAdmin
}

// NonAdminEquivalent maps an administrative context to the closest
// non-administrative one (Local Administrator -> Standard User, Domain
// Administrator -> Domain User). Non-admin contexts are returned unchanged.
func (c ExecContext) NonAdminEquivalent() ExecContext {
	switch c {
	case CtxLocalAdmin:
		return CtxStandardUser
	case CtxDomainAdmin:
		return CtxDomainUser
	}
	return c
}

// NeedsCredentials reports whether the context requires alternate domain
// credentials to be provided at run time.
func (c ExecContext) NeedsCredentials() bool {
	return c == CtxDomainUser || c == CtxDomainAdmin
}

// Status is the lifecycle state of a task within a campaign.
type Status string

const (
	StatusPending   Status = "pending"
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusTimeout   Status = "timeout"   // terminated because it exceeded its timeout
	StatusCancelled Status = "cancelled" // interrupted by the operator (Ctrl+C)
	StatusSkipped   Status = "skipped"
	StatusManual    Status = "manual"  // awaiting / completed by manual operator action
	StatusBlocked   Status = "blocked" // a dependency failed or was skipped
)

// Terminal reports whether no further automatic transition is expected.
func (s Status) Terminal() bool {
	switch s {
	case StatusCompleted, StatusFailed, StatusTimeout, StatusCancelled, StatusSkipped, StatusBlocked:
		return true
	}
	return false
}

// CampaignStatus is the overall lifecycle state of a campaign.
type CampaignStatus string

const (
	CampaignPending            CampaignStatus = "PENDING"
	CampaignRunning            CampaignStatus = "RUNNING"
	CampaignInterrupted        CampaignStatus = "INTERRUPTED"
	CampaignCompleted          CampaignStatus = "COMPLETED"
	CampaignCompletedWithErros CampaignStatus = "COMPLETED_WITH_ERRORS"
	CampaignFailed             CampaignStatus = "FAILED"
)

// SourceType describes where a tool's binaries come from.
type SourceType string

const (
	// SourceGitHubRelease resolves the latest/pinned release from a GitHub repo.
	SourceGitHubRelease SourceType = "github_release"
	// SourceURL downloads a fixed URL (optionally versioned via template).
	SourceURL SourceType = "url"
	// SourceManual means the tool cannot be fetched automatically; the operator
	// imports an approved portable copy.
	SourceManual SourceType = "manual"
	// SourceBuiltin means the tool ships with Windows / RSAT and is located on PATH.
	SourceBuiltin SourceType = "builtin"
	// SourceEmbedded means a third-party script carried inside the program,
	// frozen at one version and pinned by SHA-256. It is written to disk only on
	// request.
	SourceEmbedded SourceType = "embedded"
	// SourceIntegration means a tool the operator imported with its definition and
	// approved (package integration). No file in data\tools can claim it.
	SourceIntegration SourceType = "integration"
)

// Source describes how to acquire a tool.
type Source struct {
	Type SourceType `json:"type"`
	// Repo is "owner/name" for github_release.
	Repo string `json:"repo,omitempty"`
	// AssetPattern is a regexp matched against release asset names (github_release),
	// or ignored for other types.
	AssetPattern string `json:"asset_pattern,omitempty"`
	// URL is the download URL for type=url. May contain {{version}}.
	URL string `json:"url,omitempty"`
	// Homepage is informational (shown to the operator).
	Homepage string `json:"homepage,omitempty"`
	// Notes documents manual-acquisition guidance for type=manual.
	Notes string `json:"notes,omitempty"`
	// Tag fixes the release to download (github_release: the release tag, used
	// instead of "latest"; url: a label for the pinned file, for example the
	// commit it points at). A pinned SHA256 only makes sense together with it.
	Tag string `json:"tag,omitempty"`
	// SHA256, when set, is the expected hex SHA-256 of the downloaded asset
	// (integrity pinning). When present, a download whose hash differs is
	// refused. Omit it to accept the latest release on first download (TOFU),
	// recording whatever hash was received.
	SHA256 string `json:"sha256,omitempty"`
	// CheckURL, for an embedded tool, is the raw upstream URL of its
	// executable. When set, the update check fetches it and compares its
	// SHA-256 to the pin, so an embedded-but-maintained tool can report a
	// newer upstream version (the operator then re-imports). Empty => frozen.
	CheckURL string `json:"check_url,omitempty"`
	// ApprovedByOperator marks a pin that the operator moved through the Tool
	// Manager's update flow; ApprovedAt is the local time of that approval. No
	// host or user name is recorded.
	ApprovedByOperator bool   `json:"approved_by_operator,omitempty"`
	ApprovedAt         string `json:"approved_at,omitempty"`
}

// ToolDef is the static, data-driven definition of a supported tool. Tool
// specifics live in these definitions (embedded defaults + on-disk overrides),
// never hardcoded in the orchestrator core.
type ToolDef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"` // free text; tools are listed by it
	Mandatory   bool   `json:"mandatory"`
	Description string `json:"description"`
	// Demo marks a simulated tool used only in demo mode (never a real tool).
	Demo bool `json:"demo,omitempty"`

	Source Source `json:"source"`

	// Archive indicates the downloaded asset is a zip to extract.
	Archive bool `json:"archive"`
	// Executable is the primary binary/script, relative to the tool's install
	// directory (supports a simple "*" glob segment). May be empty for
	// enabler-only tools (e.g. RSAT module import).
	Executable string `json:"executable,omitempty"`
	// Interpreter, when set (e.g. "powershell", "python"), is invoked with the
	// executable as its first scripted argument.
	Interpreter string `json:"interpreter,omitempty"`

	// DefaultContext is the suggested execution context for this tool's tasks.
	DefaultContext ExecContext `json:"default_context"`
	// RequiresAdmin flags tools that are substantially degraded or non-functional
	// without elevated/privileged context (informational for the planner).
	RequiresAdmin bool `json:"requires_admin,omitempty"`
	// BruteforceAddon marks tasks belonging to the optional bruteforce add-on.
	// These are registered but never auto-executed in this release.
	BruteforceAddon bool `json:"bruteforce_addon,omitempty"`

	// Requires lists runtime prerequisites checked (read-only) by the preflight
	// before a campaign runs, e.g. a PowerShell module. Optional.
	Requires []Requirement `json:"requires,omitempty"`

	// Tasks are the concrete executions this tool contributes to a campaign.
	Tasks []TaskDef `json:"tasks"`

	// Integration is set only for an imported integration. It is never read from
	// nor written to a tool file.
	Integration *IntegrationRef `json:"-"`
}

// IntegrationRef identifies exactly what was approved for an integration.
type IntegrationRef struct {
	Origin           string `json:"origin"`
	Version          string `json:"definition_version"`
	DefinitionSHA256 string `json:"definition_sha256"`
	ToolSHA256       string `json:"tool_sha256"`
	ApprovedAt       string `json:"approved_at,omitempty"`
}

// IntegrationUse records an integration in the campaign that used it.
type IntegrationUse struct {
	ToolID   string `json:"tool_id"`
	ToolName string `json:"tool_name"`
	IntegrationRef
	// Started is false when the approval was checked but the program started none
	// of its tasks: they are manual, or the start itself failed.
	Started bool `json:"started_by_program"`
}

// RecordIntegration adds what was approved for def, once for each approval. It
// does nothing for the program's own tools.
func (c *Campaign) RecordIntegration(def *ToolDef, started bool) {
	if def.Integration == nil {
		return
	}
	for i := range c.Integrations {
		if u := &c.Integrations[i]; u.ToolID == def.ID && u.IntegrationRef == *def.Integration {
			u.Started = u.Started || started
			return
		}
	}
	c.Integrations = append(c.Integrations, IntegrationUse{def.ID, def.Name, *def.Integration, started})
}

// Requirement is a runtime prerequisite of a tool, verified diagnostically by
// the preflight (never installed or modified automatically).
type Requirement struct {
	// Kind is "powershell_module" (Name = module name) or "command" (Name = an
	// executable that must be resolvable on PATH).
	Kind string `json:"kind"`
	Name string `json:"name"`
	// AltFiles are files that, if present next to the tool's executable,
	// satisfy the requirement instead (e.g. a portable ActiveDirectory.psd1).
	AltFiles []string `json:"alt_files,omitempty"`
	// Hint tells the operator how to satisfy the requirement.
	Hint string `json:"hint,omitempty"`
}

// TaskDef is the static definition of a single executable step.
type TaskDef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Args are the command arguments. Each element may contain {{placeholders}}
	// resolved from the campaign context at plan time.
	Args []string `json:"args"`
	// Interactive marks tasks that require manual operator interaction (e.g. a
	// GUI tool). The engine launches/paces them but does not script their steps.
	Interactive bool `json:"interactive,omitempty"`
	// Manual marks a task that has no automatable command at all; it becomes a
	// checklist item for the operator.
	Manual bool `json:"manual,omitempty"`
	// TimeoutSeconds is the per-task timeout; 0 means use the global default.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	// DependsOn lists task IDs that must complete before this one runs.
	DependsOn []string `json:"depends_on,omitempty"`
	// OutputGlobs are relative globs validated after completion (non-empty =>
	// the task is expected to produce matching files in its working dir).
	OutputGlobs []string `json:"output_globs,omitempty"`
	// ExpectExitZero, when true, treats any non-zero exit as failure. Some tools
	// use non-zero exit codes to signal findings; set false
	// for those and rely on output validation instead.
	ExpectExitZero bool `json:"expect_exit_zero"`
}

// AppConfig is the persistent application-level configuration.
type AppConfig struct {
	ToolsDir           string `json:"tools_dir"`           // where tool binaries are cached/installed
	CacheDir           string `json:"cache_dir"`           // download cache
	DefaultOutputRoot  string `json:"default_output_root"` // default parent for campaign outputs
	OfflineMode        bool   `json:"offline_mode"`
	DefaultTimeoutSecs int    `json:"default_timeout_secs"`
	ProtectArchives    bool   `json:"protect_archives"` // password-protect sensitive zips per policy
	Verbosity          string `json:"verbosity"`        // normal | verbose | debug
	DemoMode           bool   `json:"demo_mode"`        // isolated demo: simulated catalog, no downloads/AD
	// ConsoleMode selects the live display: "auto" (default), "dynamic"
	// (full-screen redraw) or "plain" (append-only lines, no cursor control).
	ConsoleMode string `json:"console_mode,omitempty"`
}

// Credential references, never the secret itself. Secrets are collected at run
// time into process environment / memory and never persisted.
type CredentialRef struct {
	Context  ExecContext `json:"context"`
	Username string      `json:"username,omitempty"` // domain\user ; no password stored
}

// Campaign is the per-engagement configuration and selection.
type Campaign struct {
	Client           string    `json:"client"`
	ID               string    `json:"id"`
	Domain           string    `json:"domain"`
	DomainController string    `json:"domain_controller"`
	DCIPAddress      string    `json:"dc_ip,omitempty"`
	OutputDir        string    `json:"output_dir"`
	HasAdmin         bool      `json:"has_admin"`
	BruteforceAddon  bool      `json:"bruteforce_addon"`
	Profile          string    `json:"profile"`
	Operator         string    `json:"operator,omitempty"`
	CreatedAt        time.Time `json:"created_at"`

	// Status is the overall campaign lifecycle state.
	Status CampaignStatus `json:"status"`
	// Simulated marks a demo-mode campaign (no real tools/AD/downloads).
	Simulated bool `json:"simulated,omitempty"`
	// Verbosity is the console verbosity chosen at setup (normal|verbose|debug),
	// preserved on resume. Empty for campaigns created before v1.2.1.
	Verbosity string `json:"verbosity,omitempty"`
	// OmittedRecommended lists recommended tools the operator deselected.
	OmittedRecommended []string `json:"omitted_recommended,omitempty"`

	// Protection lists the antivirus state read at the start of every program
	// session that saved, ran or re-finalised this campaign, with the override if
	// one was used. Empty for campaigns created before v1.3.0.
	Protection []ProtectionSession `json:"startup_protection,omitempty"`

	// Integrations lists what the campaign used that is not part of the program.
	Integrations []IntegrationUse `json:"integrations,omitempty"`

	// Tasks is the resolved, ordered plan for this campaign.
	Tasks []*Task `json:"tasks"`
}

// Task is a campaign-scoped instance of a TaskDef, carrying mutable state.
type Task struct {
	ID          string      `json:"id"`
	ToolID      string      `json:"tool_id"`
	ToolName    string      `json:"tool_name"`
	Name        string      `json:"name"`
	Enabled     bool        `json:"enabled"`
	Recommended bool        `json:"recommended"` // tool is mandatory in its definition
	Context     ExecContext `json:"context"`     // requested execution context
	// EffectiveContext is the context actually used at run time (verified), and
	// ContextNote explains any mismatch between requested and effective.
	EffectiveContext ExecContext `json:"effective_context,omitempty"`
	ContextNote      string      `json:"context_note,omitempty"`
	// PlanNote records a plan-time adjustment (e.g. an admin context downgraded
	// because the campaign declared no administrative rights).
	PlanNote        string   `json:"plan_note,omitempty"`
	Command         string   `json:"command"` // resolved executable (display)
	Args            []string `json:"args"`    // resolved args
	WorkingDir      string   `json:"working_dir"`
	Interactive     bool     `json:"interactive"`
	Manual          bool     `json:"manual"`
	BruteforceAddon bool     `json:"bruteforce_addon"`
	// DefinitionSHA256 is the fingerprint of the integration definition this task
	// was planned from. Empty for the tools of the program.
	DefinitionSHA256 string   `json:"definition_sha256,omitempty"`
	TimeoutSecs      int      `json:"timeout_secs"`
	DependsOn        []string `json:"depends_on,omitempty"`
	OutputGlobs      []string `json:"output_globs,omitempty"`
	ExpectExitZero   bool     `json:"expect_exit_zero"`

	// Mutable execution state (persisted for resume).
	Status     Status    `json:"status"`
	ExitCode   int       `json:"exit_code"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
	Error      string    `json:"error,omitempty"`
	// Diagnostic is a short, human-readable cause extracted from the tool's own
	// stderr/stdout when the task fails (the full evidence stays in the logs).
	Diagnostic  string   `json:"diagnostic,omitempty"`
	OutputFiles []string `json:"output_files,omitempty"`
	// LogsUncleaned is set when a credentialed attempt starts and cleared once
	// its logs were cleaned of the password. If the program stops in between, the
	// flag survives in campaign.json: that is how a later finalisation knows a raw
	// log may still hold a password, whatever the task's status says now.
	LogsUncleaned bool `json:"logs_uncleaned,omitempty"`
	// UncleanedByThisRun says that the mark above comes from an attempt of this
	// process, whose password is still in memory: the finalisation that follows
	// does not have to ask for it. Never saved, so any later one asks.
	UncleanedByThisRun bool `json:"-"`
}

// Duration returns the task's run duration if it has started.
func (t *Task) Duration() time.Duration {
	if t.StartedAt.IsZero() {
		return 0
	}
	end := t.FinishedAt
	if end.IsZero() {
		end = time.Now()
	}
	return end.Sub(t.StartedAt)
}

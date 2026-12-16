# Architecture

> Written for: developers maintaining or extending ADMuster.

## Goals and constraints

The binding requirements shape every design choice:

- Single Windows x64 executable, no install, no extra runtime, RDP-friendly,
  runnable without admin rights.
- Modular and extensible; persistent, editable configuration; no recompilation
  to change tool parameters.
- No cloud services and no online dependencies.
- Orchestrate existing tools — never reimplement them.

## Language choice: Go

Evaluated Go, C# self-contained, and Rust. **Go** was chosen because a `CGO_ENABLED=0` build yields a genuinely dependency-free single
`.exe`, cross-compiles trivially, has a strong standard library (HTTP, zip,
crypto, exec) that covers the whole feature set **without third-party
dependencies**, and integrates cleanly with Windows via `os/exec` + PowerShell.
The project uses **only the Go standard library** — important for reproducible,
offline builds and a small trusted surface.

## Package layout

```
cmd/admuster            main entry point
embed.go                embeds data/ (tool defs, profiles, scripts) into the exe
internal/
  model                 shared domain types (no behaviour) — breaks import cycles
  logx                  structured JSONL logging + secret redaction
  config                app config + campaign state persistence (no secrets)
  catalog               loads tool defs & profiles (embedded, then data\tools on disk)
  integration           tools the operator adds: definition, import, review, approval
  edition               reads data/EDITION
  defender              read-only Windows Defender status probe
  protection            startup guard: reads antivirus state, gates the start (read-only)
  toolmgr               tool lifecycle: discover/download/verify/extract/cache/pin/import
  privilege             run under a Windows execution context (UAC/PSCredential)
  preflight             read-only readiness: tool, prerequisites (e.g. PS module), context
  engine                plan builder + sequential executor
  output                campaign layout, env/version/validation records, manifest, archive, reports
  console               ANSI live dashboard, VT enable, terminal size, no-echo input
  ui                    interactive wizard, menus, tool manager, run controller
data/
  EDITION               name of the edition, and what package.ps1 does differently for it
  tools/*.json          definitions of the tools an edition carries (none in this edition)
  profiles/profiles.json campaign profiles
  scripts/*.ps1         bundled helper scripts written out at start (if any)
  scripts/<tool>/       third-party files carried for one tool (if any), written out on request
```

Dependency direction is one-way: `ui → {preflight, engine} → {catalog, integration, toolmgr,
privilege, output, config, logx, model}`. `model` depends on nothing, so every package can
share its types without cycles.

## Data-driven catalog

Tool specifics never live in the core. Each tool is a JSON `ToolDef`
(`internal/model`) describing its source, executable/interpreter, default
execution context, and a list of `TaskDef`s (args with `{{placeholders}}`,
timeout, dependencies, expected output globs, exit-code policy).

`catalog.Load(diskDir)` reads the **embedded definitions** first, then the files in
`<exe>\data\tools`. Such a file may change four things of a tool the program
carries: arguments, time limit, output patterns and version pin. Everything else,
new tools included, is left out with a warning. Operators add tools as integrations.

## Integrations

`integration.Store` keeps each tool the operator added: its definition under
`plugins/<id>/`, its file under `tools/<id>/`, and the approval. A definition is
parsed strictly (unknown fields, control characters and unsafe paths are refused) and
becomes a `ToolDef`, so plan, preflight, engine and reports treat it like any other.
The approval holds the fingerprint of the definition and of every file. They are
compared when tools are selected, in the preflight and just before each start; a
difference blocks the task. Only a tool declared `read-only` is started by the engine.

### Placeholder resolution

Plan-time placeholders (`{{domain}}`, `{{dc}}`, `{{dc_ip}}`, `{{client}}`,
`{{workdir}}`, `{{output_dir}}`) are substituted when the plan is built.
Run-time-only placeholders (`{{username}}`, `{{password}}`) are left intact and
resolved just before exec from in-memory credentials — so secrets never touch
the persisted plan.

## Execution engine

`engine.BuildPlan` flattens selected tools into an ordered `[]*Task`, applying
per-task context overrides and a topological sort over `depends_on` (cycles are
rejected; dependencies on non-selected tasks are dropped).

`engine.Run` executes sequentially:

- **Resume**: completed tasks are skipped.
- **Selective rerun** (`Only`): just the named tasks are reset and run.
- **Skip**: named tasks are marked skipped; dependents become `blocked`.
- **Manual tasks** are never auto-executed — marked
  `manual` and recorded in the checklist.
- Each task runs with a `context.WithTimeout`; `Ctrl+C` cancels via a parent
  context for controlled interruption.
- Output is streamed to the live console and persisted to per-task
  `stdout/stderr` logs.
- Exit handling respects `expect_exit_zero` (a tool that signals findings with a
  non-zero exit sets it false and relies on output validation instead).
- A failure is recorded on the task; by default the campaign continues
  (`ContinueOnError`).
- After completion, outputs are validated against the task's globs.

State is persisted after every task, so an interrupted campaign resumes cleanly.

## Privilege / execution context

`privilege.Run` selects an identity using only native mechanisms:

- **Standard user** (and local-admin when already elevated): direct
  `exec.Command`, streaming stdout/stderr.
- **Local admin, not elevated**: re-launch via `Start-Process -Verb RunAs`
  (native UAC). Stream redirection is unavailable with `RunAs`, so the tool's
  own output files are the record.
- **Domain user / admin**: a PowerShell helper builds a `PSCredential` and uses
  `Start-Process -Credential` with stream redirection to the task's log files.
  **The password is passed to the helper over stdin only** — never in argv, an
  environment variable, or on disk — and the output logs are tailed for live
  display.

Interpreter tools are wrapped: PowerShell via `-NoProfile -NonInteractive
-ExecutionPolicy Bypass -File`; Python via `-I` (isolated) to avoid loading code
from an untrusted working directory.

On timeout/cancel the direct child is assigned to a Windows **Job Object**
(`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, via stdlib `syscall`) so the whole
process tree is terminated — `exec.CommandContext` alone would orphan tool
grandchildren and could leave output pipes open. `Cmd.WaitDelay` is a backstop.
Processes launched at a different integrity level (RunAs) or user (alternate
credentials) run outside the job and are not tree-killed — a documented limit.

## Tool manager

`toolmgr` resolves the **pinned** release of each tool (GitHub releases API with a
**generic User-Agent** — no operator/client identity leaks), downloads into a
cache, and extracts archives with **zip-slip + zip-bomb protection**
(entry-count, per-entry and total-size caps). It distinguishes **integrity** from
**authenticity**: integrity is the SHA-256 of the asset, verified against an
optional pinned `sha256` in the catalog and **refused on mismatch** (else
recorded trust-on-first-use); authenticity is the **Authenticode** signature of
the primary `.exe`, recorded separately (never gating, since many AD tools are
unsigned). Both are stored in `InstallInfo` (`.admuster-tool.json`) and the campaign
versions record. Portable imports are hashed and **pinned**; pinned tools are
not updated without an explicit force. Offline mode disables all network access.

Updating is separate from installing (`update.go`): a check only reports the
latest release; a candidate is downloaded aside, never from the cache, and hashed;
only an explicit approval moves the pin, by writing `data/tools/<id>.json`
(`catalog.ApprovePin`).

A tool with source `embedded` is carried inside the executable and frozen. Install
checks its SHA-256 against the pin, writes it with its licence and reads it back;
no network is involved and there is no update path.

## Output manager

`output.Layout` defines the campaign directory. The run finalization writes the
environment record (including a Defender snapshot), the tool-versions-used
record, per-task validation, the manual checklist, a SHA-256 manifest of every
collected file, a verified ZIP archive (placed outside the campaign dir to avoid
self-inclusion), and a Markdown summary. The default archive is a standard ZIP
(Explorer-native); the optional AES-256 archive (`*.aes256.zip`, WinZip AE-2 in
pure Go) is verified by decrypting and authenticating every entry and needs an
AES-capable extractor (7-Zip/WinZip) to open. `output.Diagnose` extracts a short
failure cause from a task's captured stderr/stdout without modifying them.

## Preflight

`preflight.Checker` evaluates each task before a run/resume: tool file present
(`toolmgr.ResolveExecutable`), launch compatibility (interpreter vs file type),
interpreter on PATH, and declared `requires` (`powershell_module` via a
read-only `Get-Module -ListAvailable`, or an `alt_files` portable copy;
`command` on PATH), plus the execution-context check
(`privilege.VerifyContext`). States: READY / MISSING TOOL / MISSING DEPENDENCY /
INCOMPATIBLE / UNKNOWN (runnable with warning) / N/A. Not-runnable tasks are
passed to the engine as `RunOptions.Blocked` and recorded as BLOCKED without
being launched; the UI asks credentials only for tasks in
`engine.WillRun(...)` that are not blocked. Host probes sit behind a `Prober`
interface so tests use fakes.

## Logging & redaction

`logx` writes structured JSONL (everything from Debug up) to the campaign log
and mirrors Warn/Error (and, in verbose/debug, output lines) to the live
console. A `Redactor` masks registered exact secrets plus structural credential
patterns (`-p`/`--password`/`/password:`, `--zippassword`, `user:pass@host`),
applied to every logged and displayed line. Captured per-task `*.stdout.log`/
`*.stderr.log` files are additionally scrubbed of **exact** secrets (only known
credential strings, so legitimate output is never corrupted) after each task and
at finalize, before they are hashed and archived for delivery.

## Console

`console` enables ANSI virtual-terminal processing and queries the console size
via `kernel32` (stdlib `syscall`, no dependency). Two displays
(`console.SelectDisplay`: `auto`/`dynamic`/`plain`, Settings or `ADMUSTER_CONSOLE`):
a **dynamic** in-place redraw (2 fps, frame clamped to width-1 and rows-1 so the
console never auto-wraps or scrolls, no blank padding, identical frames not
re-sent, ASCII decoration unless Windows Terminal) and a **plain** append-only
line-per-event log (no cursor control) used automatically when stdout is not an
interactive VT console of at least 60×20. `console.Style` gives each colour one
meaning; it is off with the plain display and with `NO_COLOR`, and never changes a word.
A no-echo password reader toggles the console input mode for secret entry.

On the dynamic display without `NO_COLOR` the program takes its **rich path**:
`console.Theme` (256 colours, tones by meaning, Unicode or ASCII glyphs by display) and
its drawing kit (cards, rules, badges, steps, `Fit`/`Pad` that count what is seen) draw
every `ui` screen; `console.OpenKeys` reads single keys from the console input
(`ReadConsoleInputW`, mode restored on every return, Ctrl+C restored then raised) for
the arrow-key menus and lists, used only when stdin is the console and nothing is typed
ahead; the run view is `Dashboard.richFrame`, with progress lines folded by
`foldProgress`. Every other case takes the **plain path**, which prints what earlier
versions printed: the references in `internal/ui/testdata` and
`internal/console/testdata`, and the judged-text test, hold it word for word. Text from
tools, definitions and campaign files is cleaned of control characters before it is
drawn.

The dashboard is **race-free by construction**: it keeps an internal value
snapshot of task state updated only from engine events (delivered on the
engine's goroutines) and read by the render goroutine, both under the
dashboard's own lock. It never reads the engine's live `*model.Task` structs, so
the engine needs no knowledge of the dashboard's lock.

## Testing strategy

- **Unit**: redaction, placeholder/plan/topo-sort, catalog load + disk override,
  output validation/manifest/archive, zip-slip rejection, PowerShell arg
  quoting, credential-script invariants (no password in argv).
- **Integration with simulated processes**: the engine runs real PowerShell
  "stand-in" tools to cover success, missing executable, tolerated non-zero
  exit, timeout, dependency-blocked-on-skip, and dry-run.
- **Negative**: offline download refusal, pinned-install refusal, hash mismatch,
  archive verification.
- **Catalogue**: tests name a tool by what it is like (`internal/shippedtest`), not by
  its name, so they do not depend on which tools a build carries; in this source they run
  on a made-up catalogue.
- **Screens**: what the program prints is compared with saved references
  (`internal/ui/testdata/reference`).

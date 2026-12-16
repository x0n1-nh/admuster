# Operator guide

> Written for: whoever runs the program for the first time. The screens are from a
> session with simulated tools; long paths are written as `<base>`.

This edition carries no audit tool. You add yours in section 2.

## Before you start

- Unpack the package into a short folder, such as `C:\ADMuster`. There is nothing to
  install.
- Start `admuster.exe` from a console. A remote desktop session is fine. It
  creates `tools\`, `cache\`, `scripts\`, `config\` and `campaigns\` beside itself.
- You do not need administrator rights.

## Antivirus check at every start

Before it does anything else, the program reads the antivirus state (Windows
Security Center and, when present, `Get-MpComputerStatus`) and prints it. It only
reads, and needs no administrator rights. It takes a few seconds.

| State | Meaning | What happens |
|---|---|---|
| inactive | no product reports real-time protection on | the program starts; the state is recorded |
| active | at least one product reports it on | stops, unless you override |
| unknown | a query failed or an answer was not understood | treated as active |

An antivirus may take this program, or a tool it starts, for an attack tool. A run
that is cut off that way can lose its evidence, so the program asks first. Whether
protection may be turned off is decided by the rules of the engagement. If the
antivirus removes the executable before it starts, this check never runs.

To continue although the state is active or unknown, either:

- type exactly `I ACCEPT THE QUARANTINE RISK` at the prompt (interactive console
  only; anything else, including Enter, stops the program), or
- start it with `--protection-ack`, for scripted runs (and for consoles that do
  not count as interactive, such as Git Bash). It is only ever a command-line
  flag: no setting or file can switch it on.

Both are recorded as an override, with the state read at that moment: at once in
`config\protection-overrides.jsonl` next to the executable, and in every
campaign the session saves, runs or re-finalises: `campaign.json`,
`environment.json`, `logs\execution.jsonl`, and a **PROTECTION OVERRIDE** label
at the top of `summary.md` and `manual-checklist.md`. In demo mode the state is
reported and nothing is blocked.

Exit codes: **20** stopped by this check (nothing was written), **2** wrong
command line, **1** other error, **0** normal end.

## 1. Main menu

On a console that shows colour (see "While it runs"), each screen is drawn in colour:
the program's name, the antivirus check with a bar on its left (yellow when protection
is on or cannot be determined, green when it is off), a card *This machine*, then the
main menu. Move with the arrow keys and press Enter, or type the number and press
Enter; Enter alone takes the highlighted entry, which starts on the one in
`[brackets]`. In a list of tools or tasks, Space switches the highlighted line, `a`
switches all on, `n` all off, and Enter alone confirms.

Without colour (output sent to a file, the plain display, or `NO_COLOR`) the screens
are lines of text, as below: type a number and press Enter. Enter alone takes the
choice in `[brackets]`.

```
Main menu:
  1) New campaign
  2) Resume / open existing campaign
  3) Tool Manager
  4) Windows Defender check
  5) Settings
  6) Quit
Select [1]:
```

**Windows Defender check** shows more of Defender's state than the check at start. It
only reads.

**Tool Manager** lists the tools with their version, how the file was verified and
whether each is ready. Until you add an integration the list is empty. Its other
entries (updates, download, import of a portable copy, pin) are for tools carried with
the program; this edition carries none.

## 2. Add your tools: integrations

**Tool Manager > Integrations** (entry 6) adds a tool: a script or program you have, described by a small JSON file called its
*definition*. The tool then appears in campaigns, with
preflight, time limit, logs, output check and archive.

Nothing you import runs until you have reviewed it and typed its name to approve
it. The approval is for exactly those files.

Two harmless examples are in `demo\integrations\`: `example` writes a CSV and uses
no network; `example-rootdse` makes one anonymous LDAP read on the domain
controller of the campaign. Use them in the normal program: in demo mode
integrations are not available.

**To add the first example:**

1. **Import a definition**: give the path of
   `demo\integrations\example\integration.json`. The list shows `example` as
   NOT APPROVED.
2. **Import the tool's file**: choose `example`, then give the path of
   `demo\integrations\example\example.ps1`. A file whose SHA-256 is not the one in
   the definition is refused.
3. **Review and approve**: choose `example` and read the screen: who wrote it, the
   exact command line, the account it runs as, what it writes, the fingerprints and
   the signature. Type `example` to approve; Enter alone refuses.
4. Start a campaign. The integration is marked `(integration)` and is never selected by
   itself: type its number.

| State | Meaning | What to do |
|---|---|---|
| NOT APPROVED | imported, not reviewed yet | import its file, then review it |
| APPROVED | these exact files can be used | nothing |
| DISABLED | approved, switched off by you | **Enable / disable** |
| CHANGED | the definition or a file of the tool is not the approved one, or a new file appeared in its folder | find out why, then review it again |
| BROKEN | the definition cannot be read; the reason is shown | correct it and import it again |

The fingerprints are read when you select tools, in the preflight and again just
before each start. If something changed, that task is BLOCKED with the reason and
the rest of the campaign goes on.

Good to know:

- **Effects are the author's word.** A tool declared `read-only` is started by the
  program. One that `changes` something, is `unknown`, or collects credentials stays
  a manual task: the program only lists it in the checklist.
- **No passwords.** A definition cannot ask for the password or for an administrator
  account. With the context *Domain User* the tool runs as that user, without
  seeing the password. You can choose another context for one campaign.
- **Parameters** can be changed for one campaign, never as the default.
- **A saved campaign** keeps the fingerprint of the definition it was planned with. If
  you approve another version later, the old campaign's task is blocked: plan a new
  campaign. If the saved arguments differ from the definition, the program shows the
  difference and asks.
- **Export** writes the definition and its `.sha256` for a colleague. The tool's file
  and your approval are not included: they import both and review for themselves.
- **Remove** deletes the definition and the approval. The tool's files stay unless you
  say otherwise.
- `campaign.json`, `tool-versions.json` and `summary.md` record which integrations
  were used: origin, version, both fingerprints and the time of the approval.

**Writing a definition.** Copy one of the examples and change it. Every field is
needed, except `requires`, `reviewed_by`, `writes_beside` and `parser`; an unknown
field is refused, and the message names the field that is wrong.

| Field | Rule |
|---|---|
| `id`, task `id` | lower-case letters, digits and single dashes, not used by another tool |
| every text | at most 500 characters, visible ones only; names and versions at most 60, without two spaces in a row, vertical bars, backticks, asterisks, angle or square brackets |
| `effects` | `read-only`, `changes` or `unknown` |
| `artifact` | the tool's one file, or one `.zip` with `"archive": true`, and its SHA-256 (`Get-FileHash`, in lower case) |
| `run.interpreter` | `none` for an `.exe`, `powershell` for a `.ps1`, `python` for a `.py` |
| `run.context` | `standard_user` or `domain_user` |
| `run.writes_beside` | names of files the tool creates in its own folder, such as `cache/*.tmp`; any other new file there means CHANGED |
| `args` | one element for each argument; may hold `{{domain}}`, `{{dc}}`, `{{dc_ip}}`, `{{client}}`, `{{campaign}}`, `{{workdir}}`, `{{output_dir}}`, `{{username}}` |
| `outputs` | files the tool writes in `{{workdir}}`, with their format; a missing or empty `required` one means that the task did not succeed |

## 3. New campaign

You give the client, the domain, the domain controller and the output folder. Then:

| Question | Effect |
|---|---|
| Administrative rights available? | decides which accounts you can choose for a task. An integration never asks for an administrator by itself |
| Console verbosity | Normal, Verbose or Debug; kept in the campaign |
| Profile | a list of tools already selected. This edition has only **Custom**, which starts empty |
| Tools | type a number to select, `a` for all, `n` for none, Enter to confirm |
| View / edit parameters | changes the arguments for this campaign |
| Customize execution context | changes the account of a task for this campaign |

Accounts:

- **Standard User**: your current session. If the program itself runs as
  administrator, such a task is blocked, because it would really run as administrator.
- **Local Administrator**: Windows asks with its own UAC prompt.
- **Domain User / Domain Administrator**: you type the credentials once, and only if a
  task that needs them will run. The password stays in memory.

## 4. Preflight and dry-run

```
=== Preflight (read-only readiness check) ===
  #   Tool             Task                         Context              Readiness
  ------------------------------------------------------------------------------------------
  1   Demo Certificates Demo Certificates run       Standard User        READY
  3   Demo Assessment  Demo Assessment run          Standard User        MISSING TOOL

Proceed:
  1) Run campaign now: 4 ready task(s); 1 not-ready task(s) recorded as BLOCKED
  2) Run campaign now and ATTEMPT the not-ready tasks anyway
  3) Dry-run (show resolved commands, execute nothing)
  4) Save campaign and return to menu
  5) Discard
```

| State | Meaning |
|---|---|
| READY | the tool's file and what it requires are there |
| MISSING TOOL | the file is not there |
| MISSING DEPENDENCY | a PowerShell module, a command or an interpreter is missing. The program never installs it |
| INCOMPATIBLE | the tool cannot be started as its definition says |
| UNKNOWN | something could not be checked; the task is tried anyway |
| N/A | nothing to check |

**Dry-run** prints the exact commands and starts nothing. If no task can run, the
program offers to save, to make a report with every task as BLOCKED, or to discard.

## 5. While it runs

There are two displays, in **Settings > Console display** or, for one session, with
`$env:ADMUSTER_CONSOLE = "plain"`:

- **dynamic**: every screen in colour, and during the run a full-screen view redrawn in
  place: the campaign, a progress bar, the counts, the tasks (the running one with a
  spinner, a failed one with its reason) and an *Output* area with the last lines of the
  tools, each with the tool's name in its own colour;
- **plain**: one line for each event, no colour. Best for output sent to a file.

`auto` takes the dynamic one only in an interactive console of at least 60 by 20.

Colours have one meaning each: **red** failed or timed out, **yellow** needs you
(blocked, skipped, cancelled, a warning), **green** done or ready, **grey** information.
In *Output*, a yellow line that starts with `!` comes from the tool's error stream: many
tools write normal progress there, so it is not a failure by itself. Lines that only
repeat a progress counter are folded into the last one, with `×` and how many. In Normal
you see the running tool's lines; Verbose and Debug show every tool's. An interactive
task shows what to do in a yellow card *<tool> needs you*. Nothing is lost: everything is
in the task's folder and in `logs\`.

Symbols and box lines are drawn with Unicode in Windows Terminal (or with
`$env:ADMUSTER_UNICODE = "1"`), and with plain ASCII characters elsewhere, where Unicode
symbols are often drawn at the wrong width (Hyper-V and RDP consoles). To have no colour,
use the plain display or set `$env:NO_COLOR = "1"`. Text sent to a file never has colour.

Ctrl+C stops the current task and its child processes, and the campaign can be resumed.

A task that fails is recorded with its kind of error and a short **cause** taken from
the tool's own output. The full output stays in the task's folder. The campaign goes on
with the next task.

## 6. At the end

You choose the archive: a **standard ZIP**, which Windows Explorer opens, or an
**AES-256 ZIP**, which needs 7-Zip or WinZip and a password of at least 12 characters.
If you ask for encryption and give no valid password, the program never writes an
unencrypted archive in its place without asking.

**The campaign folder is not encrypted** and holds the same data. After an encrypted
archive the program asks whether to delete it (default: no). Once deleted, the campaign
cannot be resumed.

`FINALIZATION FAILED` means that a record, a log or the archive could not be completed.
Each problem is listed: the campaign is then not complete.

In the campaign folder, read `summary.md` first, then work through
`manual-checklist.md`. `validation.json` says for each task whether its output is VALID,
PARTIAL, EMPTY, INVALID, UNVERIFIED or NOT_RUN. In Windows PowerShell 5.1 use
`Get-Content .\summary.md -Encoding UTF8`, or accented letters look wrong.

## 7. Open a campaign again (menu 2)

You can **Resume** what is pending, failed or blocked, **rerun** chosen tasks,
**Re-finalize**, make a **Dry-run** or change the verbosity. The preflight runs again
first.

If a task with credentials was cut off, each later finalisation asks for that password
again, to remove it from the task's log. Without it no archive is written.

Do not move or copy a campaign folder that you want to resume: its tasks keep the
original paths.

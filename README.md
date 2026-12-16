<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="ADMuster" width="520">
  </picture>
</p>

<p align="center">
  <b>One portable Windows binary that runs your Active Directory assessment tools in
  order and gathers the evidence, with a record of exactly what ran. Offline, nothing
  to install.</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: BSL 1.1" src="https://img.shields.io/badge/licence-BSL%201.1-0E7C86"></a>
  <a href="CHANGELOG.md"><img alt="Release v1.4.0" src="https://img.shields.io/badge/release-v1.4.0-1D4ED8"></a>
  <img alt="Platform: Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-0F172A">
</p>

<p align="center">
  <img src="assets/demo.gif" alt="ADMuster: the antivirus check, an integration imported and approved, a campaign run to COMPLETED and its summary" width="860">
</p>

<p align="center"><sub>
  The real program (public edition) on a Windows 11 test machine, made-up names
  only. It ran as a standard user, who cannot read the antivirus state, so the program
  asks for the phrase. Also as an <a href="assets/demo.cast">asciinema recording</a>.
</sub></p>

> Written for: people who run authorised assessments of Active Directory, and
> developers who want to add a tool or work on the program.

## What it is

ADMuster is a single `.exe` for Windows that **orchestrates the tools you already use**
for an Active Directory assessment. It runs them in order, watches them, and keeps what
they produce together with a record of exactly what was run, by whom and with which
files. It does not reimplement what the tools do, and it does not judge their findings.

Why it exists:

- Offline first. The program contacts nothing; only the tools you run may use the
  network.
- Portable. One executable: no installation, no runtime, no administrator rights to
  start. Unpack it on the assessment host and run it.
- Windows-native. Accounts, elevation and credentials go through what Windows
  provides. No UAC bypass, no privilege escalation.
- Evidence you can hand over. Every campaign ends with a summary, a check of each
  tool's output, a SHA-256 list and a verified archive.

## Features

- Your tools, reviewed once. You see the exact command line, the account, the files
  the tool writes and their fingerprints, then approve by typing the tool's id. If a
  file changes later, the tool is blocked until you review it again.
- A preflight before every run. Each task is either READY or the program tells you
  what is missing; tasks that are not ready are recorded as BLOCKED, with the reason.
- One task after the other, with dependencies, time limits, skip, resume and
  selective rerun. A tool that fails does not stop the campaign.
- An account for each task: the current user, a local administrator (Windows asks
  with its own UAC prompt) or a domain user. Passwords stay in memory only and are
  removed from the captured logs.
- Evidence in order: a folder for each task, the captured output, the cause of each
  failure, a check of the expected files, a SHA-256 list, a summary, and a verified ZIP
  (or AES-256 ZIP) with its own SHA-256.
- An antivirus check at start. If real-time protection could quarantine a tool
  mid-run, the program says so before anything starts and records your decision.
- A readable console. Colour and arrow-key menus; full Unicode symbols in Windows
  Terminal, plain ASCII where Unicode renders badly (Hyper-V, RDP); a plain text mode
  for output sent to a file.

## Install

1. Download `admuster-v1.4.0-public.zip` and `admuster-v1.4.0-public.zip.sha256` from
   the [release page](https://github.com/x0n1-nh/admuster/releases/tag/v1.4.0).
2. Check the download in PowerShell. The two values must be equal:
   ```powershell
   (Get-FileHash .\admuster-v1.4.0-public.zip -Algorithm SHA256).Hash.ToLower()
   Get-Content .\admuster-v1.4.0-public.zip.sha256
   ```
3. Unpack it into a short folder, such as `C:\ADMuster` (many Windows tools stop at
   259 characters in a path).
4. Start `admuster.exe` from a console. Windows Terminal shows the full symbols.

The package also holds `admuster.exe.sha256` beside the program, the documents and the
examples. It is built for Windows 10, 11 and Server on x64 and needs Windows PowerShell
5.1, which comes with Windows: see [PORTABILITY.md](PORTABILITY.md), and
[KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for what has been tried.

## Quick start

**See every screen with simulated tools** (no domain, no network, nothing to import):

```powershell
.\demo\run-demo.ps1
```

**Try the real flow with a harmless example:**

1. Start `admuster.exe`. It first reads the antivirus state. With real-time protection
   on, or if it cannot tell, it stops with exit code 20 unless you type
   `I ACCEPT THE QUARANTINE RISK` (see the [operator guide](OPERATOR_GUIDE.md)).
2. **Tool Manager > Integrations**: import `demo\integrations\example\integration.json`,
   then `demo\integrations\example\example.ps1`, then review and approve it.
3. **New campaign**: answer the questions, select `Example`, read the plan, try the
   **Dry-run**, then run it.
4. Read `summary.md` in the campaign folder.

## Add your own tools

This edition carries no assessment tool: you bring yours. A tool becomes an
*integration* with a small JSON definition and the tool's own file (a PowerShell
script, a Python script or an `.exe`, alone or in one ZIP):

```json
{
  "schema": 1,
  "id": "example",
  "name": "Example",
  "version": "1.0.0",
  "effects": "read-only",
  "artifact": { "file": "example.ps1", "sha256": "20368f63…", "archive": false },
  "run": { "executable": "example.ps1", "interpreter": "powershell", "context": "standard_user" },
  "tasks": [
    {
      "id": "example-run",
      "name": "Write example.csv",
      "args": ["-OutDir", "{{workdir}}"],
      "timeout_seconds": 60,
      "outputs": [{ "glob": "example.csv", "format": "csv", "required": true }]
    }
  ]
}
```

(Shortened: the full file is
[`demo/integrations/example/integration.json`](demo/integrations/example/integration.json).)

Nothing you import runs until you have reviewed it and typed its id. Only a tool
declared `read-only` is started by the program; anything else stays a manual task on
the checklist. The rules for every field are in
[OPERATOR_GUIDE.md](OPERATOR_GUIDE.md#2-add-your-tools-integrations).

## What a campaign leaves

```
<campaign>/
  campaign.json            plan and progress (used to resume)
  environment.json         host, user, elevation, antivirus state
  tool-versions.json       what was run: versions and SHA-256
  validation.json          check of each task's output
  manual-checklist.md      tasks left to the operator
  logs/execution.jsonl     structured log, known secrets removed
  tools/<tool>/<task>/     each task's folder and captured output
  SHA256SUMS.txt           SHA-256 of every collected file
  summary.md               the report to read first
<campaign>.zip (+ .sha256) the verified archive
```

## Editions

This repository is the **public edition**. It has the engine, the screens, the demo and
two harmless example integrations, and no third-party assessment tool. The version line
on the start screen says which edition is running.

## Responsible use

ADMuster is for **authorised** security assessments only: systems you own, or that you
have written permission to assess, within the agreed scope.

- The program has no list of allowed targets. You decide the scope; it asks you to
  confirm it and shows every argument before anything runs.
- It changes no protection setting and no exclusion. Whether real-time protection may
  be turned off is for the rules of the engagement.
- It does not judge your tools. What a tool does, and whether it is really read-only,
  is the word of whoever wrote it.
- The encrypted archive protects the archive only: the campaign folder stays in clear
  until you delete it.

Read [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) before real use.

## Building from source

With Go 1.27 or later, on Windows, from the root of the source:

```powershell
.\build.ps1 -Test      # tests, vet, build: build\admuster.exe
.\package.ps1          # the ZIP and its .sha256, in build\dist
```

The program uses the Go standard library only. How it is put together:
[ARCHITECTURE.md](ARCHITECTURE.md).

## Documents

| Document | For |
|---|---|
| [OPERATOR_GUIDE.md](OPERATOR_GUIDE.md) | running the program, the screens, adding integrations |
| [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | what it does not do, or does with limits |
| [PORTABILITY.md](PORTABILITY.md) | what it needs on the host |
| [TEST_PLAN.md](TEST_PLAN.md) | checking a build before use |
| [ARCHITECTURE.md](ARCHITECTURE.md) | developers |
| [CHANGELOG.md](CHANGELOG.md) | what changed |
| [SECURITY.md](SECURITY.md) | reporting a vulnerability |
| [demo/README.md](demo/README.md) | the demo mode |
| [data/THIRD-PARTY-NOTICES.md](data/THIRD-PARTY-NOTICES.md) | third-party material |

## Licence

ADMuster's own code is under the **Business Source License 1.1**: see [LICENSE](LICENSE).
In plain terms:

- **You may** use it, also in production and also to deliver paid security assessments
  or consulting to your clients. You may read, copy and change the source.
- **You may not** sell or resell it, sublicense it, distribute it for a fee, or offer the
  program itself, or a product built from it, as a commercial product or as a hosted or
  managed service.
- **On 2030-12-16** this version changes to the **Apache License 2.0**.

Third-party components keep their own licences: see
[data/THIRD-PARTY-NOTICES.md](data/THIRD-PARTY-NOTICES.md). The LICENSE file is the text
that applies; this summary does not replace it.

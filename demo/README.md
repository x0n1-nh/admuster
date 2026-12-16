# Demo mode

A persistent, repeatable demonstration of ADMuster that exercises
the **entire workflow with harmless simulated tools** — no Active Directory
domain, no network, no real auditing tool.

## Run it

```powershell
# from the repository root (build the exe first if needed: .\build.ps1)
.\demo\run-demo.ps1
```

Options:

```powershell
.\demo\run-demo.ps1 -Exe C:\path\to\admuster.exe   # use a specific binary
.\demo\run-demo.ps1 -Reset                         # wipe and rebuild the demo env
```

The script generates a self-contained environment under `demo\_run\`
(git-ignored) and launches ADMuster against it. The simulated tools are
short PowerShell scripts with made-up names.

`demo\integrations\` is something else: two small examples of a tool of your own,
to import in the normal program (see *Integrations* in `OPERATOR_GUIDE.md`). They
are not part of demo mode.

## What you can verify

| Step | How |
|------|-----|
| Windows Defender check | menu **4** (read-only) |
| Tool Manager | menu **3** — demo tools listed as source `manual` |
| Campaign Setup | menu **1** — client/domain/DC/output/privileges |
| Task selection | the tool toggle list (profile pre-selects; **Custom starts empty**) |
| Preflight | shown before Run; delete a demo tool's script under `demo\_run\tools\<id>\` to see MISSING TOOL / BLOCKED |
| Parameter / override config | edit `demo\_run\data\tools\*.json`, re-run |
| Execution-context config | answer **y** to "Customize execution context per task?" |
| Dry-run | choose **Dry-run** at the Proceed prompt (nothing executes) |
| Live dashboard | choose **Run campaign now** |
| Error handling | **the Demo Collector fails on purpose**; the campaign continues |
| Progress vs success | ends at **Progress 100% / Success 80%** (4 of 5 ok) |
| Timeout | pick profile **Extended** (adds a slow tool with a 5s timeout) |
| Interruption + resume | press **Ctrl+C** during a run, then menu **2) Resume** |
| Output organization | see `demo\_run\campaigns\<campaign>\` |
| Archive generation | `<campaign>.zip` (+ `.sha256`, Explorer-native) or, on request, `<campaign>.aes256.zip` |
| Plain display | `$env:ADMUSTER_CONSOLE="plain"` before starting, or Settings → Console display |
| Final summary | `summary.md` + the on-screen summary |

Everything written by the demo lives under `demo\_run\` and can be deleted at any
time (or regenerated with `-Reset`).

# Known limitations

> Written for: whoever decides whether to use the program in an assessment. What it
> does not do, and what it does with limits, as of 1.4.0.

## What was checked

- The automated tests run on Windows 11 and in CI. They cover the engine, the screens,
  the archive and the integrations, with made-up tools.
- The last release candidate of 1.4.0 ran in an isolated Active Directory lab, with
  one domain controller and one client, and no one at the screen. The antivirus check
  read real-time protection as off, also for a domain user who is not an
  administrator. The `example-rootdse` integration was approved, started, and its
  `rootdse.csv`, read from the domain controller, ended up in the campaign's documents;
  an integration that fails was collected with its reason. The console was used at
  both symbol levels, from the start to a completed run with a verified archive. The
  console checks ran with this edition; the others ran with another edition of the
  program built from the same engine.
- On a Windows 11 test machine the new console (v1.4.0) was used through a pseudo
  console, the engine of Windows Terminal, at both symbol levels: arrow keys in the
  menus and in the tool list, an integration imported, approved and run to the summary, a run with its
  output sent to a file, `NO_COLOR`, Ctrl+C at a menu. Not yet seen in a Hyper-V
  console window or over Remote Desktop.
- Not tried: a third-party antivirus, Windows Server as the host, a second local
  account, group names in other languages.

## Integrations

- Approval protects against mistakes and against a definition you received and did
  not review. It does not protect against someone who can write in the program's
  folder: they could replace the program itself.
- Approvals travel with the folder. A copied or received program folder arrives
  with the approvals made there: look at **Tool Manager > Integrations** first.
- Whether a tool is really read-only, or stays in scope, is the author's word. The
  program cannot tell.
- The files are checked just before the start. A very short time remains between
  that check and the start itself.
- The approval covers the content of every file, not the alternate data streams
  that Windows can attach to one. The program never starts a stream, but an
  approved tool could read one.
- Only a PowerShell script, a Python script or an `.exe` can be started, from one
  file or one ZIP. A tool's update is a new definition and a new review.
- Python tools are started in isolated mode (`python -I`): a module beside the script is
  not found.
- A tool that asks questions on the console cannot answer them: it has no input.
- The signature of an `.exe` is recorded, never required. The check does not fetch
  certificates or revocation data from the network: a certificate revoked after the
  computer last stored its revocation data reads as not revoked, and the note says when
  revocation was not checked. A chain that needs a certificate the computer does not
  have is not trusted ("UnknownError", with Windows' answer in the note), where an
  online check might have found it. Only the signature inside the file is read: a
  program signed only through a Windows catalog reads "NotSigned".

## Antivirus check at start

- **The guard cannot help if the program never starts.** If the antivirus removes
  or blocks the executable before it runs, none of its code runs: no message, no
  exit code 20, no record. The guard covers the
  case where the program starts while protection is on.
- **The state is read once, at start.** It is not watched afterwards. Windows can
  turn Defender real-time protection back on by itself, and a long session can
  outlive the state it recorded.
- **Only real-time protection is judged**, as reported by Windows Security Center
  and `Get-MpComputerStatus`. Exclusions are not read: with an agreed exclusion
  and protection on, the guard still stops and needs the override. A product that
  does not register with Security Center (some EDR agents) is not seen.
- **The meaning of `productState` is not documented by Microsoft.** The program
  uses the commonly observed encoding (bits 12-15: 0 off, 1 on, 2 snoozed,
  3 expired); snoozed, expired and unrecognised values count as unknown, with
  one exception. Microsoft Defender switched off in Windows Security is reported
  as snoozed (`0x2000`; seen as 401664, `0x062100`): the program
  assumes it means off when, and only when, `Get-MpComputerStatus` also reports
  real-time protection off. If a Windows update changes what this value means,
  the check may read such a machine as unknown again (stop, exit code 20), never
  as off without Defender's own reading agreeing.
- **Demo mode is not blocked.** It trusts `demo_mode` in the settings and the
  `demo` mark of the tool files in the program folder.
- **A refused start leaves no file**, by design. If you need the refusal on
  record, keep the console output or the exit code. An override is written at
  once to `config\protection-overrides.jsonl` next to the executable, and into
  each campaign the session saves, runs or re-finalises.
- **Machines with protection off can still be stopped** (state "unknown"), for
  example when Defender is disabled by policy or service so that its status
  command fails, when an expired or snoozed third-party product is still
  registered, when Defender is reported snoozed and its status command fails,
  or when the query takes more than 30 seconds.

## Passwords and evidence

- **Transient plaintext in captured logs (credentialed tasks).** For Domain
  User/Admin tasks the tool's stdout/stderr is redirected to disk by PowerShell
  as the tool runs. If a tool *echoes* a credential, it is on disk until the
  program scrubs it (after the task, and again at finalize). The scrub
  works on bytes, in blocks (a log of any size), and looks for the password in
  UTF-8, UTF-16 and the machine's OEM/ANSI code pages, and also in the forms a
  tool produces when it escapes it: JSON, XML/HTML, URL-encoded, quoted on a
  Windows command line or in a batch file, PowerShell and CSV quoting. It does
  **not** find a password the tool has transformed in any other way (Base64,
  hashed, split across lines, truncated). The program keeps the password in
  its own memory for the whole run (it cannot be wiped from memory). A password
  of fewer than 3 characters is refused, because it could not be removed
  reliably. If such a task is stopped (timeout, Ctrl+C) or the program stops
  while it runs, the campaign file remembers that its log may not be clean, and
  every later finalisation of that campaign ("Re-finalize", or the end of a
  resumed run, even if the password was typed for that run) asks for the
  password of each such credential context. Without it, or when a log cannot be
  cleaned (for example another program still holds it open), **no archive is
  written**. A wrong password typed there is not detected: the log stays as it
  was. The structured log and the live display are always redacted.
- **After a timeout or Ctrl+C of a credentialed task the tool may still run.**
  The archive made at the end of that same run reflects the log as it was when it
  was cleaned. *To avoid:* make sure the tool's process has ended (Task Manager),
  then use menu 2 → "Re-finalize", type the password, and deliver the archive
  that finalisation writes (it replaces the earlier one).
- **Tool output files are not scrubbed.** If a tool writes a password into its
  own output files (not stdout/stderr), the program does not remove it.
- **The encrypted archive protects the archive only.** The campaign folder is
  left unencrypted with the same data; the program says so when the archive is
  made and then asks whether to delete it (default: no; once deleted, the
  campaign can no longer be resumed or re-finalised). It does not ask when the
  finalisation reported an error, and refuses a folder that holds anything the
  program did not create. If you answer no, or it refuses, protect or delete
  that folder yourself. The archive password needs at
  least 12 characters. Opening the AES archive with 7-Zip is covered by a test.
- **The folder is not compared with the archive again before it is deleted.**
  A file added or changed in a task folder after the archive was written, or
  anything added while the question is on screen, is deleted without being in
  the archive. *To avoid:* change nothing in the campaign folder between the
  archive and your answer; after a timeout or Ctrl+C, or whenever in doubt,
  answer No, check the archive, and delete the folder yourself.
- **A moved or copied campaign still points at its old location.** Its tasks keep
  the folder paths of the place where it was created: a resumed or repeated task
  writes there, validation looks there, and the archive of the new location does
  not hold those results. *To avoid:* do not move or copy a campaign folder you
  intend to resume, rerun or re-finalise; if it was moved, put it back at its
  original path first.

## Running tools

- **Scope is the operator's.** The program has no list of authorised targets. It
  asks for the scope (default: no), warns when the chosen domain controller is
  not in the chosen domain, and shows each task's arguments in the plan preview.
  Nothing stops an operator from pointing it at the wrong target.
- **A Standard User task is blocked when the program runs elevated.** Since
  a direct child inherits the parent's token, it would otherwise run elevated
  while claiming Standard User. The engine detects this (requested vs effective
  context) and fails the task with a clear message. Elevation is read from the
  process token; if it cannot be read the program assumes it is elevated (the
  task is blocked, never run elevated unnoticed). The case where the check itself
  fails was covered by a test, not seen on a real elevated session. To run Standard User tasks,
  start the program as a standard (non-elevated) user; to intentionally run
  elevated, set the task's context to Local Administrator.
- Domain-context effective identity is recorded as "ran under the supplied
  credentials"; **Domain Admin vs Domain User group membership is not
  independently verified**.
- **UAC-elevated tasks cannot stream live output.** `Start-Process -Verb RunAs`
  does not allow stream redirection, so for the Local Administrator context the
  tool's own output files are the record; the live console shows a notice rather
  than live lines. Exit code is still captured.
- **Process-tree kill does not cross integrity/user boundaries.** The Job Object
  tree-kill covers same-session processes. A tool launched elevated (RunAs) or
  as a different user (alternate credentials) runs outside the job and is not
  tree-killed on timeout/cancel. Stopping a task of another user has not been
  tried on a real second account.
- **Session-only module folders are not passed on**: tools started by
  the program do not see a `PSModulePath` set only in the starting window; they
  see the machine and user module path.
- **Readiness is diagnostic, not exhaustive.** The preflight checks the tool
  file, the interpreter, and declared prerequisites (for example a
  PowerShell module). It does not prove that a tool will succeed
  (network reachability, rights in the domain, AV quarantine at launch). A probe
  that cannot run yields **UNKNOWN** and the task is still attempted.
- **Failure causes are heuristic.** The short cause in the summary is extracted
  from the tool's own stderr/stdout; for unusual output it may be empty or
  imprecise. A retried task keeps the logs and output of each earlier attempt in
  its own folder (`<task>.attempt-N`); the logs of a UAC-elevated task do not
  exist (see above). A tool that never started (wrong password, missing file)
  is a failed task and its cause is written to the task's error log.
- **Very long paths.** Windows tools stop at 259 characters. A long domain name, a
  deep install or campaign folder, or a long campaign name can push evidence past
  that. The program's own checks and archive rely on the Go library to handle longer
  paths (not tested). A tool, a copy made with Explorer and Windows PowerShell 5.1
  scripts may not. Keep the program in a short folder such as `C:\ADMuster`.

## Platform

- Windows only.
- **Archive formats.** The default deliverable is a **standard ZIP**, extractable
  natively by Windows Explorer. The optional encrypted archive
  (`*.aes256.zip`) is WinZip AES-256 (AE-2): **Windows Explorer cannot extract
  it** (error 0x80004005); use 7-Zip, WinZip or another AES-capable tool.
  ZipCrypto is deliberately not offered (weak).
- **Console.** On the dynamic display every screen is drawn in colour and the
  menus read the arrow keys from the Windows console. Symbols and box lines use
  Unicode only in Windows Terminal (or with `ADMUSTER_UNICODE=1`), ASCII elsewhere. If a
  remote console still draws it poorly, use the **plain** display (Settings → Console
  display, or `$env:ADMUSTER_CONSOLE="plain"`): its screens are those of earlier versions.
  On a console narrower than about 80 columns some tables drop columns and the
  antivirus check's lines are wrapped.

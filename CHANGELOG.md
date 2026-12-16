# Changelog

## [1.4.0] — 2026-12-16

The first version with a public edition. Earlier versions were never published.

### In this edition
- **Integrations**: add your own tool with a definition file, its SHA-256, a review
  screen and an approval typed by hand. A change to any of the files blocks the tool.
- Campaigns with preflight, dry-run, time limits, resume, selective rerun, output
  check, failure causes, SHA-256 list, summary, ZIP or AES-256 ZIP.
- Antivirus check at start: the program stops, with exit code 20, when real-time
  protection is on or cannot be determined, unless the operator chooses to go on.
  The choice is recorded.
- Two examples in `demo\integrations\` and a demo mode with simulated tools.
- **The console.** On a console that shows colour every screen is redrawn: a
  coloured start screen, menus and tool lists you move through with the arrow keys
  (numbers still work), a new campaign one step at a time with the steps on top, the
  plan and the preflight in one table, a run view with a progress bar, the tasks and
  the tools' last lines each with the tool's name in colour, and a final summary with
  what needs a look and where the files are. Sent to a file, with the plain display or
  with `$env:NO_COLOR = "1"`, the screens are the lines they were, word for word.
- The antivirus warning at start is yellow on a console that shows colour.
- No audit tool is carried.
- The signature of a program is checked by Windows itself and offline: certificates
  and revocation data are taken only from the computer, never from the internet. The
  note next to a "Valid" signature says whether revocation was checked.

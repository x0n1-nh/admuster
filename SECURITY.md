# Security policy

ADMuster is used during security assessments, on machines that hold client data. A
flaw in it can expose that data, so reports are welcome and are handled privately.

## Supported versions

| Version | Supported |
|---|---|
| 1.4.x | yes |
| earlier | no |

Fixes are released as a new 1.4.x version. Earlier versions were never published.

## How to report a vulnerability

Please do **not** open a public issue, a pull request or a discussion for a
vulnerability.

Report it privately through GitHub: open the **Security** tab of this repository,
then **Report a vulnerability**. Only the maintainer sees the report.

Include what you can of:

- the version (printed at the top of the screen when the program starts, and in the
  name of the release package) and the SHA-256 of the program you ran;
- the Windows version, and whether the program ran elevated;
- what an attacker can do, and what they need first (local access, a crafted
  integration file, a crafted campaign folder, a position on the network);
- the steps to reproduce it, with made-up data. Please send no real client data, no
  credentials and no output of a real assessment.

## What happens next

- You get an acknowledgement within 7 days.
- The report is assessed and you are told whether it is accepted, and why if not.
- An accepted vulnerability is fixed in a new release. The release notes describe
  the issue once the fix is available, and credit you if you wish.

This is a project maintained by one person, so these are aims, not guarantees.

## In scope

- `admuster.exe` and the release package: the console, the campaign engine, the
  handling of credentials, logs and archives, the hash and signature checks, and the
  import, review and approval of integrations.
- The build and packaging scripts in this repository.
- The examples under `demo/`.

## Out of scope

- The tools you add as integrations, and any third-party tool a campaign starts.
  Report their flaws to their own authors.
- Findings that need an administrator account on the machine that runs the program,
  or write access to its folder, unless they cross a boundary that the documents say
  the program keeps (for example, a Standard User task that runs elevated).
- What the program is designed to do when an operator runs it against a domain
  they are not authorised to assess. That is misuse, not a vulnerability: see
  *Responsible use* in the README.

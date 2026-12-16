# Test plan

> Written for: whoever checks a build before using it.

## Automated

| What | How | Where |
|---|---|---|
| All tests, vet, build | `.\build.ps1 -Test` | Windows, standard user, no domain needed |
| Race detector | `go test -race ./...` | needs a C compiler; runs in CI |
| Package | `.\package.ps1` | Windows |

Some tests are skipped when the machine lacks something, such as 7-Zip or a working
Explorer ZIP handler. Read the list of skipped tests: a skipped test is not a passed
one.

## By hand, on a clean Windows machine

| # | Do | Expect |
|---|---|---|
| 1 | Unpack the package and start the program as a standard user | it starts, or stops with exit code 20 if protection is on |
| 2 | Run `.\demo\run-demo.ps1`, profile Standard, run the campaign | one simulated tool fails on purpose; progress 100%, success 80%; archive and summary are written |
| 3 | In the same demo, profile Extended | the slow tool ends as TIMEOUT |
| 4 | Press Ctrl+C during a run, then menu 2 and Resume | it stops, then finishes |
| 5 | In the normal program, import and approve `demo\integrations\example`, then run a campaign with it | the task is completed, its CSV is VALID |
| 6 | Change one character in `tools\example\example.ps1` and run again | the task is BLOCKED, the integration is CHANGED |
| 7 | Open the ZIP with Windows Explorer | it extracts, and `SHA256SUMS.txt` matches |

## By hand, with a domain controller you may query

| # | Do | Expect |
|---|---|---|
| 8 | Import and approve `demo\integrations\example-rootdse`, give the domain and its controller, run | `rootdse.csv` with the controller's naming contexts |
| 9 | The same with the controller switched off | the task fails with the cause; the campaign ends and is archived |

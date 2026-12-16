# What it needs to run

> Written for: whoever puts the program on an assessment host.

| Part | Needs |
|---|---|
| The program: campaigns, plan, dry-run, logs, output check, SHA-256, signature check, ZIP and AES-256 ZIP | `admuster.exe` alone, offline. It loads only DLLs that come with Windows |
| Antivirus state, PowerShell tools, starting a tool as another user or with a UAC prompt | Windows PowerShell 5.1, which comes with Windows |
| Integrations of type `powershell` | Windows PowerShell 5.1 |
| Integrations of type `python` | Python 3 on the `PATH`. The program does not install it |
| Integrations that are an `.exe` | whatever that program needs |
| Opening an AES-256 archive | 7-Zip, WinZip or another program that reads AES. Windows Explorer cannot open it |
| The example `example-rootdse` | a domain controller that answers on the LDAP port |
| Network | none for the program itself. Your tools may need it |

The `data\` and `demo\` folders beside the program are optional: the program carries
its own copy of `data\`.

It creates `tools\`, `plugins\`, `cache\`, `scripts\`, `config\` and `campaigns\`
beside itself, so it needs a folder it can write to. Use a short path, such as
`C:\ADMuster`: many Windows tools stop at 259 characters.

A C compiler is needed only to run `go test -race` while developing.

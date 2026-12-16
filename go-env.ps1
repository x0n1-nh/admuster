# Dev helper: portable Go toolchain environment for this project.
# Usage:  . .\go-env.ps1   then use `go ...`
$env:GOROOT = "$env:LOCALAPPDATA\gosdk\go"
$env:GOPATH = "$env:LOCALAPPDATA\gopath"
$env:GOCACHE = "$env:LOCALAPPDATA\gocache"
$env:Path = "$env:GOROOT\bin;$env:Path"
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go version

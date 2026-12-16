// Command admuster is ADMuster: a standalone, single-binary
// Windows application that orchestrates Active Directory Security Assessment
// collection tools (download, execution, monitoring, output organization). It
// orchestrates existing tools; it does not reimplement their functionality.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/protection"
	"github.com/x0n1-nh/admuster/internal/ui"
)

// version is overridable at build time via -ldflags "-X main.version=...".
var version = "1.0.0"

// parseArgs reads the command line. The protection acknowledgement exists only
// here: no setting, file or environment variable can switch it on.
func parseArgs(args []string, errOut io.Writer) (ui.StartOptions, error) {
	var opts ui.StartOptions
	fs := flag.NewFlagSet("admuster", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.BoolVar(&opts.ProtectionAck, protection.AckFlag, false, fmt.Sprintf(
		"continue although antivirus protection is active or could not be determined (recorded as an override); without it such a start ends with exit code %d",
		protection.ExitRefused))
	if err := fs.Parse(args); err != nil {
		return ui.StartOptions{}, err
	}
	if fs.NArg() > 0 {
		err := fmt.Errorf("unexpected argument %q", fs.Arg(0))
		fmt.Fprintln(errOut, err)
		fs.Usage()
		return ui.StartOptions{}, err
	}
	return opts, nil
}

func main() {
	opts, err := parseArgs(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		os.Exit(2)
	}
	console.EnableVT()

	app, err := ui.NewApp(version, opts)
	if errors.Is(err, protection.ErrRefused) {
		os.Exit(protection.ExitRefused) // the guard has already said why
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "initialization error:", err)
		os.Exit(1)
	}
	if err := app.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

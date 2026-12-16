// Package shippedtest gives the tests the catalogue they work on. Only tests
// import it. A test names a tool by what it is like (Release, Carried...), never
// by name, so the same test runs on any catalogue that has such tools.
//
// The public edition ships no tool, so its tests put the made-up catalogue of
// data/ in the place of the program's own. Another edition replaces this file
// and keeps the same names.
package shippedtest

import (
	"embed"

	assets "github.com/x0n1-nh/admuster"
)

const (
	Release         = "alpha" // pinned release, up to date
	ReleaseTask     = "alpha-check"
	ReleaseAsset    = "AlphaCheck-1.0.0.zip"
	Newer           = "bravo" // pinned release, a newer one is out
	NewerTag        = "v5.2.0"
	NewerAsset      = "bravo-v5.2.0.zip"
	Fixed           = "charlie" // pinned release, the file's name has no version
	FixedAsset      = "charlie.exe"
	Address         = "delta" // downloaded from an address that holds a commit; domain_admin
	AddressRepo     = "example/DeltaReport"
	ByHand          = "echo"    // the operator imports it
	Interactive     = "foxtrot" // imported, with a window
	InteractiveSite = "foxtrot.example"
	Builtin         = "golf"  // a script of the program
	Credentials     = "hotel" // passes a password
	CredentialsTask = "hotel-collect"
	Carried         = "india"  // carried inside, an antivirus may flag it
	Watched         = "juliet" // carried inside, its upstream file is checked
	Manual          = "kilo"   // run by the operator
	Addon           = "lima"   // agreed separately
)

//go:embed data
var data embed.FS

// Use puts the tests' catalogue in the place of the program's own. Call it from
// an init function of a test file.
func Use() { assets.FS = data }

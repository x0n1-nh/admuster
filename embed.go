// Package assets embeds the default, data-driven configuration shipped inside
// the single executable: tool definitions, campaign profiles and bundled
// helper scripts. These embedded defaults make the binary self-contained and
// usable offline, while on-disk copies under a "data/" directory next to the
// executable (or a user-specified directory) transparently override them, so
// tool parameters and profiles can be changed without recompiling.
package assets

import (
	"embed"
	"io/fs"
)

//go:embed data
var data embed.FS

// FS holds the embedded default data tree (data/tools, data/profiles, data/scripts).
// Only tests put another one in its place: see internal/shippedtest.
var FS fs.FS = data

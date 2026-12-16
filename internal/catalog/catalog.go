// Package catalog loads the data-driven tool definitions and campaign profiles.
// Definitions are embedded; JSON files in an on-disk data directory can change a
// few of their values (see overlay.go) without recompiling the orchestrator.
package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	assets "github.com/x0n1-nh/admuster"
	"github.com/x0n1-nh/admuster/internal/model"
)

// Profile is a reusable selection of tools.
type Profile struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Offline     bool     `json:"offline"`
	Tools       []string `json:"tools"`
}

// Catalog is the loaded set of tool definitions and profiles.
type Catalog struct {
	Tools    []*model.ToolDef
	Profiles []Profile
	// Warnings collects non-fatal issues found while loading on-disk overrides
	// (e.g. unknown/typo'd fields), so the UI can surface them instead of
	// silently ignoring bad configuration.
	Warnings []string
	// byID indexes tools for lookup.
	byID map[string]*model.ToolDef
	// ScriptDir is where bundled scripts were materialized on disk (if any).
	ScriptDir string
}

// customProfile is there even when the program ships no profile: a campaign
// always starts from one.
var customProfile = Profile{Name: "Custom", Description: "Start from an empty selection and enable tools individually."}

// New returns a catalog of exactly these tools, in the usual order.
func New(tools []*model.ToolDef, profiles []Profile) *Catalog {
	if len(profiles) == 0 {
		profiles = []Profile{customProfile}
	}
	c := &Catalog{Tools: tools, Profiles: profiles}
	c.reindex()
	c.sortTools()
	return c
}

// AddonTool returns the tool that is offered with a question of its own because
// it is agreed separately, or nil. The code never names it: its name comes from
// the catalogue.
func (c *Catalog) AddonTool() *model.ToolDef {
	for _, t := range c.Tools {
		if t.BruteforceAddon {
			return t
		}
	}
	return nil
}

// Load builds a catalog from the embedded defaults, then applies the files of
// diskDir (if non-empty and present): see overlay.go for what they can change.
//
// When demoOnly is true (demo mode), the catalog keeps ONLY simulated tools
// (ToolDef.Demo==true), so real tools can never be selected, downloaded or
// executed accidentally — the demo is fully isolated.
func Load(diskDir string, demoOnly bool) (*Catalog, error) {
	return LoadFrom(assets.FS, diskDir, demoOnly)
}

// LoadFrom is Load with the shipped files taken from shipped. An edition of the
// program may carry no tool and no profile: that is not an error.
func LoadFrom(shipped fs.FS, diskDir string, demoOnly bool) (*Catalog, error) {
	c := &Catalog{byID: map[string]*model.ToolDef{}}

	// 1. Embedded tool defs.
	if err := loadToolsFromFS(shipped, "data/tools", c); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("embedded tools: %w", err)
	}
	// 2. Embedded profiles.
	if err := loadProfilesFromFS(shipped, "data/profiles/profiles.json", c); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("embedded profiles: %w", err)
	}

	// 3. On-disk overrides.
	if diskDir != "" {
		c.applyToolFiles(filepath.Join(diskDir, "tools"), demoOnly)
		profPath := filepath.Join(diskDir, "profiles", "profiles.json")
		if _, err := os.Stat(profPath); err == nil {
			b, rerr := os.ReadFile(profPath)
			if rerr != nil {
				c.Warnings = append(c.Warnings, fmt.Sprintf("profiles.json: %v", rerr))
			} else if ps, perr := parseProfiles(b); perr != nil {
				c.Warnings = append(c.Warnings, fmt.Sprintf("profiles.json ignored: %v", perr))
			} else {
				c.mergeProfiles(ps) // override by name, append new
			}
		}
	}

	if len(c.Profiles) == 0 {
		c.Profiles = []Profile{customProfile}
	}

	if demoOnly {
		kept := c.Tools[:0]
		for _, t := range c.Tools {
			if t.Demo {
				kept = append(kept, t)
			}
		}
		c.Tools = kept
	}

	c.reindex()
	c.sortTools()
	return c, nil
}

func loadToolsFromFS(fsys fs.FS, dir string, c *Catalog) error {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return err
		}
		if err := c.addToolJSON(b, e.Name()); err != nil {
			return err
		}
	}
	return nil
}

func (c *Catalog) addToolJSON(b []byte, name string) error {
	b = trimBOM(b)
	var td model.ToolDef
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&td); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			// Forward-compatible: an older binary may meet a newer file with an
			// extra field, OR a field name is typo'd. Accept the rest but warn so
			// the mistake is visible instead of silently dropped.
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: %v (field ignored — check for typos)", name, err))
			if err2 := json.Unmarshal(b, &td); err2 != nil {
				return fmt.Errorf("parse %s: %w", name, err2)
			}
		} else {
			return fmt.Errorf("parse %s: %w", name, err)
		}
	}
	if td.ID == "" {
		return fmt.Errorf("%s: tool id is empty", name)
	}
	// Replace existing with same id (override), else append.
	for i, t := range c.Tools {
		if t.ID == td.ID {
			c.Tools[i] = &td
			return nil
		}
	}
	c.Tools = append(c.Tools, &td)
	return nil
}

func loadProfilesFromFS(fsys fs.FS, path string, c *Catalog) error {
	b, err := fs.ReadFile(fsys, path)
	if err != nil {
		return err
	}
	ps, err := parseProfiles(b)
	if err != nil {
		return err
	}
	c.Profiles = ps
	return nil
}

func parseProfiles(b []byte) ([]Profile, error) {
	var doc struct {
		Profiles []Profile `json:"profiles"`
	}
	if err := json.Unmarshal(trimBOM(b), &doc); err != nil {
		return nil, err
	}
	return doc.Profiles, nil
}

// trimBOM removes a leading UTF-8 byte-order mark (common on Windows-edited
// JSON overrides), which the JSON parser would otherwise reject.
func trimBOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

// mergeProfiles overrides embedded profiles with same-named on-disk ones and
// appends any new profiles, rather than replacing the whole set.
func (c *Catalog) mergeProfiles(ps []Profile) {
	for _, p := range ps {
		replaced := false
		for i := range c.Profiles {
			if strings.EqualFold(c.Profiles[i].Name, p.Name) {
				c.Profiles[i] = p
				replaced = true
				break
			}
		}
		if !replaced {
			c.Profiles = append(c.Profiles, p)
		}
	}
}

// SetIntegrations makes defs the only integrations in the catalog. They are
// listed after the program's own tools, whose positions in the menus never move.
func (c *Catalog) SetIntegrations(defs []*model.ToolDef) {
	c.Tools = append(c.Own(), defs...)
	c.reindex()
}

// Own returns the program's own tools: everything but the integrations.
func (c *Catalog) Own() []*model.ToolDef {
	out := make([]*model.ToolDef, 0, len(c.Tools))
	for _, t := range c.Tools {
		if t.Integration == nil {
			out = append(out, t)
		}
	}
	return out
}

func (c *Catalog) reindex() {
	c.byID = make(map[string]*model.ToolDef, len(c.Tools))
	for _, t := range c.Tools {
		c.byID[t.ID] = t
	}
}

func (c *Catalog) sortTools() {
	// Stable, deterministic order: mandatory first, then by category, then name.
	sort.SliceStable(c.Tools, func(i, j int) bool {
		a, b := c.Tools[i], c.Tools[j]
		if a.Mandatory != b.Mandatory {
			return a.Mandatory
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Name < b.Name
	})
}

// Tool returns the tool with the given id, or nil.
func (c *Catalog) Tool(id string) *model.ToolDef {
	return c.byID[id]
}

// Profile returns the profile by (case-insensitive) name, or nil.
func (c *Catalog) Profile(name string) *Profile {
	for i := range c.Profiles {
		if strings.EqualFold(c.Profiles[i].Name, name) {
			return &c.Profiles[i]
		}
	}
	return nil
}

// MandatoryTools returns the ids of all mandatory tools.
func (c *Catalog) MandatoryTools() []string {
	var out []string
	for _, t := range c.Tools {
		if t.Mandatory {
			out = append(out, t.ID)
		}
	}
	return out
}

// MaterializeScripts writes bundled helper scripts (data/scripts/*) to destDir,
// so builtin/script tools can reference them on disk. Existing files are
// overwritten to keep them in sync with the embedded version.
func (c *Catalog) MaterializeScripts(destDir string) error {
	entries, err := fs.ReadDir(assets.FS, "data/scripts")
	if err != nil {
		return nil // no bundled scripts
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := fs.ReadFile(assets.FS, "data/scripts/"+e.Name())
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(destDir, e.Name()), b, 0o644); err != nil {
			return err
		}
	}
	c.ScriptDir = destDir
	return nil
}

// EmbeddedScript returns the bundled script with the given file name as
// embedded in this build (nil if there is none). Used as the integrity
// reference for builtin collectors.
func EmbeddedScript(name string) []byte {
	b, err := fs.ReadFile(assets.FS, "data/scripts/"+filepath.Base(name))
	if err != nil {
		return nil
	}
	return b
}

// EmbeddedToolFile returns a third-party file carried for one tool, from
// data/scripts/<id>/ (nil if there is none). Unlike the program's own scripts at
// the top of data/scripts, these are never written out at startup.
func EmbeddedToolFile(id, name string) []byte {
	b, err := fs.ReadFile(assets.FS, "data/scripts/"+filepath.Base(id)+"/"+filepath.Base(name))
	if err != nil {
		return nil
	}
	return b
}

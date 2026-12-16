// Package config handles persistent application configuration and campaign
// state serialization. No secrets are ever written to disk here.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/x0n1-nh/admuster/internal/model"
)

const (
	appConfigName = "config.json"
	campaignState = "campaign.json"
)

// Paths resolves the standard locations the orchestrator uses, all rooted at a
// base directory next to the executable (portable, no installation).
type Paths struct {
	Base      string // root (next to exe)
	DataDir   string // on-disk tool/profile overrides
	ToolsDir  string // installed tool binaries
	CacheDir  string // download cache
	ScriptDir string // materialized bundled scripts
	ConfigDir string // app config
	// PluginsDir holds imported integrations. It is created by the first import
	// only, never at startup.
	PluginsDir string
}

// DefaultPaths derives standard paths from the executable's directory.
func DefaultPaths(exePath string) Paths {
	base := filepath.Dir(exePath)
	return Paths{
		Base:      base,
		DataDir:   filepath.Join(base, "data"),
		ToolsDir:  filepath.Join(base, "tools"),
		CacheDir:  filepath.Join(base, "cache"),
		ScriptDir: filepath.Join(base, "scripts"),
		ConfigDir: filepath.Join(base, "config"),

		PluginsDir: filepath.Join(base, "plugins"),
	}
}

// EnsureDirs creates the writable directories, returning the first error.
func (p Paths) EnsureDirs() error {
	for _, d := range []string{p.ToolsDir, p.CacheDir, p.ScriptDir, p.ConfigDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}
	return nil
}

// DefaultAppConfig returns sensible defaults for a fresh install.
func DefaultAppConfig(p Paths) *model.AppConfig {
	return &model.AppConfig{
		ToolsDir:           p.ToolsDir,
		CacheDir:           p.CacheDir,
		DefaultOutputRoot:  filepath.Join(p.Base, "campaigns"),
		OfflineMode:        false,
		DefaultTimeoutSecs: 3600,
		ProtectArchives:    true,
		Verbosity:          "normal",
	}
}

// LoadAppConfig reads the app config from the config dir, or returns defaults if
// absent. A corrupt file is reported as an error.
func LoadAppConfig(p Paths) (*model.AppConfig, error) {
	path := filepath.Join(p.ConfigDir, appConfigName)
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return DefaultAppConfig(p), nil
	}
	if err != nil {
		return nil, err
	}
	var c model.AppConfig
	if err := json.Unmarshal(trimBOM(b), &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	// Backfill any empty fields with defaults.
	d := DefaultAppConfig(p)
	if c.ToolsDir == "" {
		c.ToolsDir = d.ToolsDir
	}
	if c.CacheDir == "" {
		c.CacheDir = d.CacheDir
	}
	if c.DefaultOutputRoot == "" {
		c.DefaultOutputRoot = d.DefaultOutputRoot
	}
	if c.DefaultTimeoutSecs == 0 {
		c.DefaultTimeoutSecs = d.DefaultTimeoutSecs
	}
	return &c, nil
}

// SaveAppConfig writes the app config atomically.
func SaveAppConfig(p Paths, c *model.AppConfig) error {
	path := filepath.Join(p.ConfigDir, appConfigName)
	return WriteJSONAtomic(path, c)
}

// SaveCampaign persists campaign state (plan + progress) into the campaign's
// own output directory, enabling resume.
func SaveCampaign(c *model.Campaign) error {
	if c.OutputDir == "" {
		return fmt.Errorf("campaign output dir is empty")
	}
	if err := os.MkdirAll(c.OutputDir, 0o755); err != nil {
		return err
	}
	return WriteJSONAtomic(filepath.Join(c.OutputDir, campaignState), c)
}

// LoadCampaign reads campaign state from a campaign output directory.
func LoadCampaign(dir string) (*model.Campaign, error) {
	b, err := os.ReadFile(filepath.Join(dir, campaignState))
	if err != nil {
		return nil, err
	}
	var c model.Campaign
	if err := json.Unmarshal(trimBOM(b), &c); err != nil {
		return nil, fmt.Errorf("parse campaign: %w", err)
	}
	return &c, nil
}

// trimBOM removes a leading UTF-8 byte-order mark, which Windows editors and
// PowerShell commonly prepend to text files and which the JSON parser rejects.
func trimBOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

// CampaignStatePath returns the path of the campaign state file for dir.
func CampaignStatePath(dir string) string {
	return filepath.Join(dir, campaignState)
}

// WriteJSONAtomic writes v through a temporary file, so that a cut-off write does
// not leave half a file.
func WriteJSONAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

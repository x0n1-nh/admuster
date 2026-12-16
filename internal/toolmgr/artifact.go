package toolmgr

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

// InstallArtifact puts one local file, or the content of one local ZIP, in the
// folder of the integration id, under the name its definition gives. The hash is
// taken from the program's own copy, not from the original, which could change in
// between. On any failure the previous folder stays as it was.
func (m *Manager) InstallArtifact(id, src, name, version, sha256 string, archive bool) (*InstallInfo, error) {
	if name == "" || filepath.Base(name) != name || len(sha256) != 64 {
		return nil, fmt.Errorf("tool %s: no usable file name or SHA-256 in the definition", id)
	}
	if !fileExists(src) {
		return nil, fmt.Errorf("file not found: %s", src)
	}
	info := &InstallInfo{
		ToolID:      id,
		Version:     version,
		Source:      string(model.SourceIntegration),
		SHA256:      sha256,
		AssetName:   name,
		InstalledAt: time.Now(),
		Pinned:      true,
		Integrity:   "matches its definition",
	}
	err := m.swapIn(id, func(stage string) error {
		copied := filepath.Join(stage, name)
		if archive {
			// Unpacked from a copy outside the stage, so that the ZIP itself does
			// not end up among the tool's files.
			copied = stage + ".zip"
			defer os.Remove(copied)
		}
		if err := copyFile(src, copied); err != nil {
			return err
		}
		got, err := sha256File(copied)
		if err != nil {
			return err
		}
		if got != sha256 {
			return fmt.Errorf("this is not the file the definition names (expected sha256 %s, got %s): nothing was installed", sha256, got)
		}
		if archive {
			if err := unzip(copied, stage); err != nil {
				return err
			}
			there, err := os.ReadDir(stage)
			if err != nil {
				return err
			}
			for _, e := range there {
				if strings.EqualFold(e.Name(), metaFile) {
					return fmt.Errorf("the ZIP holds %s, a name this program keeps for itself: nothing was installed", metaFile)
				}
			}
		}
		// In place together with the files: no state without it in between.
		return writeInfo(stage, info)
	}, nil)
	if err != nil {
		return nil, err
	}
	m.logf("imported the file of integration %s version %s (sha256 %s)", id, version, short(sha256))
	return info, nil
}

// Signature returns the Windows signature result for a program, or what it is
// when the file is a script, which this check does not cover.
func (m *Manager) Signature(path string) string {
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		return "not checked (only .exe files are)"
	}
	status, signer, note := CheckAuthenticode(path)
	out := orNA(status)
	if signer != "" {
		out += ", signer: " + printable(signer)
	}
	if note != "" {
		out += " (" + note + ")"
	}
	return out
}

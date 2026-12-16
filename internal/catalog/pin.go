package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	assets "github.com/x0n1-nh/admuster"
	"github.com/x0n1-nh/admuster/internal/model"
)

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ApprovePin moves the pin of a downloadable release tool to tag and sha256, as
// approved by the operator, by writing diskDir/tools/<id>.json. The rest of the
// definition in effect on disk is kept; only the pin and its approval mark
// change.
//
// shown is the source the operator was looking at when approving: if the
// definition on disk no longer has it, nothing is written. After writing, the
// catalog is loaded again; if the new pin is not the one in effect (another file
// defines the same tool and wins), the folder is put back as it was.
func ApprovePin(diskDir, id string, shown model.Source, tag, sha256 string, at time.Time) (*model.ToolDef, error) {
	return ApprovePinFrom(assets.FS, diskDir, id, shown, tag, sha256, at)
}

// ApprovePinFrom is ApprovePin with the shipped files taken from shipped.
func ApprovePinFrom(shipped fs.FS, diskDir, id string, shown model.Source, tag, sha256 string, at time.Time) (*model.ToolDef, error) {
	if diskDir == "" || id == "" || filepath.Base(id) != id {
		return nil, fmt.Errorf("pin: no usable location for tool %q", id)
	}
	if tag == "" || !sha256Re.MatchString(sha256) {
		return nil, fmt.Errorf("pin %s: a version and a 64-digit SHA-256 are required", id)
	}
	// A fresh load, not the program's catalog: that one may hold parameter edits
	// made for one campaign and never saved.
	cat, err := LoadFrom(shipped, diskDir, false)
	if err != nil {
		return nil, err
	}
	def := cat.Tool(id)
	if def == nil {
		return nil, fmt.Errorf("pin: unknown tool %q", id)
	}
	if def.Source.Type != model.SourceGitHubRelease {
		return nil, fmt.Errorf("pin %s: only release downloads can be moved here (source: %s)", id, def.Source.Type)
	}
	if def.Source != shown {
		return nil, fmt.Errorf("pin %s: its definition on disk changed since the program started; restart and check again", id)
	}
	def.Source.Tag = tag
	def.Source.SHA256 = sha256
	def.Source.ApprovedByOperator = true
	def.Source.ApprovedAt = at.Format(time.RFC3339)

	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(def); err != nil {
		return nil, err
	}

	dir := filepath.Join(diskDir, "tools")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, id+".json")
	previous, readErr := os.ReadFile(path)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	if readErr == nil {
		if err := safeToRewrite(previous, id); err != nil {
			return nil, fmt.Errorf("pin %s not set: %s %w; move that file elsewhere or change tag and sha256 in it by hand", id, path, err)
		}
	}
	if _, err := KeepToolFile(diskDir, id, cat); err != nil {
		return nil, fmt.Errorf("pin %s not set: %w", id, err)
	}
	if err := replaceFile(path, body.Bytes()); err != nil {
		return nil, err
	}

	check, err := LoadFrom(shipped, diskDir, false)
	if err == nil {
		if got := check.Tool(id); got != nil && got.Source == def.Source {
			return got, nil
		}
		err = fmt.Errorf("another file in %s also defines %s and takes precedence", dir, id)
	}
	var undo error
	if readErr == nil {
		undo = replaceFile(path, previous)
	} else {
		undo = os.Remove(path)
	}
	if undo != nil {
		return nil, fmt.Errorf("pin %s not in effect: %w; and %s could not be restored: %v", id, err, path, undo)
	}
	return nil, fmt.Errorf("pin %s not set, nothing changed: %w", id, err)
}

// KeepToolFile sets a copy of data\tools\<id>.json aside, before it is written
// again, when loading it left something out: that content would be lost. loaded
// is the catalog as just loaded from diskDir. It returns the name of the copy, or
// "" when none was needed.
func KeepToolFile(diskDir, id string, loaded *Catalog) (string, error) {
	name := id + ".json"
	reduced := false
	for _, w := range loaded.Warnings {
		reduced = reduced || strings.HasPrefix(w, name+":") || strings.HasPrefix(w, name+" ignored:")
	}
	if !reduced {
		return "", nil
	}
	b, err := os.ReadFile(filepath.Join(diskDir, "tools", name))
	if err != nil {
		return "", err
	}
	for i := 1; ; i++ {
		kept := fmt.Sprintf("%s.kept-%d", name, i) // not .json: never loaded
		f, err := os.OpenFile(filepath.Join(diskDir, "tools", kept), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(b)
		return kept, errors.Join(err, f.Close())
	}
}

// safeToRewrite refuses a file whose content would be lost by writing the
// definition of id over it.
func safeToRewrite(b []byte, id string) error {
	var old model.ToolDef
	dec := json.NewDecoder(bytes.NewReader(trimBOM(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&old); err != nil {
		return fmt.Errorf("holds something that rewriting it would drop (%v)", err)
	}
	if old.ID != id {
		return fmt.Errorf("defines another tool (%q)", old.ID)
	}
	return nil
}

// replaceFile writes through a temporary file, flushed before it takes the name,
// so a cut-off write cannot leave a half definition that stops the program from
// loading its catalog.
func replaceFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

package toolmgr

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Extraction guards against zip bombs. These are vars (not consts) so tests can
// exercise the limits with small values.
var (
	maxZipEntries = 50000          // refuse archives with absurd entry counts
	maxZipTotal   = int64(8) << 30 // 8 GiB total extracted bytes
	maxZipEntry   = int64(2) << 30 // 2 GiB per entry
)

// unzip extracts src into destDir, guarding against path traversal (zip slip)
// and against zip bombs (per-entry, total-size and entry-count limits).
func unzip(src, destDir string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()

	if len(r.File) > maxZipEntries {
		return fmt.Errorf("archive has too many entries (%d > %d)", len(r.File), maxZipEntries)
	}

	destAbs, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}

	var total int64
	for _, f := range r.File {
		// Clean and validate the target path stays within destDir.
		// On Windows a ":" would name a hidden stream of another file.
		if strings.Contains(f.Name, ":") {
			return fmt.Errorf("unsafe path in archive: %q", f.Name)
		}
		target := filepath.Join(destAbs, f.Name)
		rel, err := filepath.Rel(destAbs, target)
		if err != nil || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || rel == ".." {
			return fmt.Errorf("unsafe path in archive: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		n, err := extractOne(f, target)
		if err != nil {
			return err
		}
		total += n
		if total > maxZipTotal {
			return fmt.Errorf("archive exceeds total extraction limit (%d bytes)", maxZipTotal)
		}
	}
	return nil
}

// extractOne writes one entry, enforcing the per-entry size cap, and returns the
// number of bytes written.
func extractOne(f *zip.File, target string) (int64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	// Read one byte past the cap to detect entries that exceed it.
	n, err := io.Copy(out, io.LimitReader(rc, maxZipEntry+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if n > maxZipEntry {
		return n, fmt.Errorf("archive entry %q exceeds per-entry size limit (%d bytes)", f.Name, maxZipEntry)
	}
	return n, nil
}

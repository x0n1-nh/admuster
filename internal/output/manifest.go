package output

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ManifestEntry is one hashed file.
type ManifestEntry struct {
	SHA256 string
	Size   int64
	Rel    string
}

// BuildManifest walks root and computes SHA-256 for every file, skipping the
// manifest file itself and any pre-existing final archive. Returns the entries
// and writes SHA256SUMS.txt (sorted, "<hash>  <relpath>" lines).
func (l Layout) BuildManifest(skip ...string) ([]ManifestEntry, error) {
	skipSet := map[string]bool{
		l.ManifestFile(): true,
	}
	for _, s := range skip {
		skipSet[s] = true
	}

	var entries []ManifestEntry
	err := filepath.Walk(l.Root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() || skipSet[p] {
			return nil
		}
		// Skip temporary partials.
		if strings.HasSuffix(p, ".tmp") || strings.HasSuffix(p, ".part") {
			return nil
		}
		sum, err := hashFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(l.Root, p)
		entries = append(entries, ManifestEntry{SHA256: sum, Size: fi.Size(), Rel: filepath.ToSlash(rel)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Rel < entries[j].Rel })

	var sb strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&sb, "%s  %s\n", e.SHA256, e.Rel)
	}
	if err := os.WriteFile(l.ManifestFile(), []byte(sb.String()), 0o644); err != nil {
		return nil, err
	}
	return entries, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

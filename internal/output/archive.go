package output

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ArchiveResult describes the produced archive.
type ArchiveResult struct {
	Path      string
	SHA256    string
	Size      int64
	Encrypted bool
	Verified  bool
	Note      string
	// Skipped lists files that were deliberately left out of the archive
	// (unfinished downloads, *.part and *.tmp). Anything that decides the folder
	// can be deleted must look at it.
	Skipped []string
}

// CreateArchive zips the campaign directory into destZip (which must be outside
// root or it is skipped during walking). It then verifies the archive by
// reopening it and checking every entry is readable. A .sha256 sidecar is
// written next to the archive.
//
// Formats:
//   - protectPassword == "": a STANDARD zip (Deflate, no encryption), which
//     Windows Explorer extracts natively — the default deliverable.
//   - protectPassword != "": a WinZip AES-256 (AE-2) encrypted zip, produced in
//     pure Go. Windows Explorer CANNOT extract it (error 0x80004005); it needs
//     7-Zip, WinZip or another AES-capable extractor. ZipCrypto is never used.
//
// Verification re-reads the archive: standard entries are fully decompressed;
// encrypted entries are decrypted with the password and their HMAC checked.
func CreateArchive(root, destZip, protectPassword string) (*ArchiveResult, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	absDest, err := filepath.Abs(destZip)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(absDest), 0o755); err != nil {
		return nil, err
	}

	res := &ArchiveResult{Path: absDest}
	res.Skipped = skippedFiles(absRoot, absDest)

	if protectPassword != "" {
		if err := aesZipTree(absRoot, absDest, protectPassword); err != nil {
			return nil, fmt.Errorf("encrypted archive: %w", err)
		}
		res.Encrypted = true
		res.Note = "AES-256 encrypted (WinZip AE-2, pure Go; no external tool)"
	} else {
		if err := plainZip(absRoot, absDest); err != nil {
			return nil, err
		}
	}

	// Verify.
	verified, verr := verifyZip(absDest, protectPassword)
	res.Verified = verified
	if verr != nil && res.Note == "" {
		res.Note = "verification warning: " + verr.Error()
	}

	// Hash + sidecar.
	sum, err := hashFile(absDest)
	if err != nil {
		return res, err
	}
	res.SHA256 = sum
	if fi, err := os.Stat(absDest); err == nil {
		res.Size = fi.Size()
	}
	_ = os.WriteFile(absDest+".sha256", []byte(sum+"  "+filepath.Base(absDest)+"\n"), 0o644)
	return res, nil
}

// plainZip writes a standard (unencrypted) zip of root into dest.
func plainZip(root, dest string) error {
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	defer zw.Close()

	return filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		if sameFile(p, dest) || strings.HasSuffix(p, ".part") || strings.HasSuffix(p, ".tmp") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{
			Name:     filepath.ToSlash(rel),
			Method:   zip.Deflate,
			Modified: fi.ModTime(),
		})
		if err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(w, in)
		return err
	})
}

// verifyZip reopens the archive and checks every entry. Standard entries are
// decompressed; AES entries (password != "") are decrypted and authenticated
// (HMAC-SHA1) with the password, so "verified" means "readable with this
// password", not merely "file exists".
func verifyZip(path, password string) (bool, error) {
	r, err := zip.OpenReader(path)
	if err != nil {
		return false, err
	}
	defer r.Close()
	if len(r.File) == 0 {
		return false, fmt.Errorf("archive has no entries")
	}
	for _, f := range r.File {
		if password != "" {
			if f.Method != zipMethodAES {
				return false, fmt.Errorf("entry %s is not AES-encrypted", f.Name)
			}
			rc, err := f.OpenRaw()
			if err != nil {
				return false, fmt.Errorf("entry %s: %w", f.Name, err)
			}
			payload, err := io.ReadAll(rc)
			if err != nil {
				return false, fmt.Errorf("entry %s: %w", f.Name, err)
			}
			plain, err := aesDecryptEntry(payload, []byte(password))
			if err != nil {
				return false, fmt.Errorf("entry %s: %w", f.Name, err)
			}
			if uint64(len(plain)) != f.UncompressedSize64 {
				return false, fmt.Errorf("entry %s: size mismatch", f.Name)
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return false, fmt.Errorf("entry %s: %w", f.Name, err)
		}
		if _, err := io.Copy(io.Discard, rc); err != nil {
			_ = rc.Close()
			return false, fmt.Errorf("entry %s: %w", f.Name, err)
		}
		_ = rc.Close()
	}
	return true, nil
}

func sameFile(a, b string) bool {
	aa, _ := filepath.Abs(a)
	bb, _ := filepath.Abs(b)
	return strings.EqualFold(aa, bb)
}

// FileSHA256 is exported for callers that need a file hash.
func FileSHA256(path string) (string, error) {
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

// skippedFiles lists the files the archivers leave out (see plainZip and
// aesZipTree): the archive itself and unfinished *.part / *.tmp files.
func skippedFiles(root, dest string) []string {
	var out []string
	_ = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || sameFile(p, dest) {
			return nil
		}
		if strings.HasSuffix(p, ".part") || strings.HasSuffix(p, ".tmp") {
			out = append(out, p)
		}
		return nil
	})
	return out
}

package integration

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// recordFile is the program's own note beside a tool's files (see toolmgr). It
// is written again at every import and is not part of the tool.
const recordFile = ".admuster-tool.json"

// TreeFiles returns every file of a tool's folder with its SHA-256, by relative
// path with "/" and in lower case, as Windows compares names. Anything that is
// neither a plain file nor a folder (a link, a junction) is an error: what it
// points to cannot be approved.
func TreeFiles(dir string) (map[string]string, error) {
	st, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is a link or a file, not a folder", filepath.Base(dir))
	}
	files := map[string]string{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if d.IsDir() || rel == recordFile {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is a link or a special file", Printable(rel))
		}
		key := strings.ToLower(rel)
		if _, twice := files[key]; twice {
			return fmt.Errorf("two files are called %s", Printable(key))
		}
		files[key], err = fileSHA256(p)
		return err
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// split separates the files the definition allows the tool to write beside itself
// from those an approval covers.
func split(files map[string]string, allowed []string) (covered map[string]string, free []string) {
	covered = map[string]string{}
	for name, sum := range files {
		ok := false
		for _, p := range allowed {
			ok = ok || matches(p, name)
		}
		if ok {
			free = append(free, name)
		} else {
			covered[name] = sum
		}
	}
	sort.Strings(free)
	return covered, free
}

// difference says in words what is not as approved, or "" when all is.
func difference(approved, now map[string]string) string {
	var out []string
	for name, sum := range approved {
		switch got, there := now[name]; {
		case !there:
			out = append(out, Printable(name)+" is missing")
		case got != sum:
			out = append(out, Printable(name)+" changed")
		}
	}
	for name := range now {
		if _, known := approved[name]; !known {
			out = append(out, "new file: "+Printable(name))
		}
	}
	sort.Strings(out)
	if len(out) > 5 {
		out = append(out[:5], fmt.Sprintf("and %d more", len(out)-5))
	}
	return strings.Join(out, ", ")
}

// fingerprint is one value for a set of files.
func fingerprint(files map[string]string) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s  %s\n", files[n], n)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

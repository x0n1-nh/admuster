package logx

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

// Redactor removes secrets from text before it is logged or displayed. It
// combines a set of exact secret strings (registered at run time, e.g. the
// password typed for a domain context) with structural patterns that catch
// credentials embedded in command lines even when the exact value is unknown.
type Redactor struct {
	mu       sync.RWMutex
	exact    []string
	forms    []form // every byte form of every secret, longest first
	patterns []pattern
}

type pattern struct {
	re   *regexp.Regexp
	tmpl string // replacement template; the captured value group is dropped
}

const Mask = "***REDACTED***"

// NewRedactor builds a redactor with the default structural patterns for the
// AD tooling command lines this orchestrator runs. In each pattern the secret
// value is left un-captured so it is removed; surrounding context captured in
// groups ($1, $2) is preserved.
func NewRedactor() *Redactor {
	pats := []pattern{
		// -p VALUE / --password VALUE / /password:VALUE
		{regexp.MustCompile(`(?i)([-/]{1,2}p(?:assword)?[=:\s]+)(?:"[^"]*"|'[^']*'|\S+)`), "${1}" + Mask},
		// --zippassword VALUE
		{regexp.MustCompile(`(?i)(--zippassword[=\s]+)(?:"[^"]*"|'[^']*'|\S+)`), "${1}" + Mask},
		// user:VALUE@host  (keep the leading boundary and the @host)
		{regexp.MustCompile(`(?i)([/\s][^\s/:@]+:)[^\s@]+(@)`), "${1}" + Mask + "${2}"},
		// /password:VALUE is already covered by the first pattern.
	}
	return &Redactor{patterns: pats}
}

// MinSecretLength is the shortest secret that can be masked: a shorter one
// would mask incidental substrings all over the evidence. Callers that collect
// a password must refuse a shorter one (see AddSecret).
const MinSecretLength = 3

// AddSecret registers an exact secret string to be masked everywhere. It
// returns false, and registers nothing, for an empty or too short string
// (MinSecretLength): such a secret could not be cleaned from the output files
// without destroying them, so the caller must not accept it.
func (r *Redactor) AddSecret(s string) bool {
	if utf8.RuneCountInString(strings.TrimSpace(s)) < MinSecretLength {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.exact {
		if e == s {
			return true
		}
	}
	r.exact = append(r.exact, s)
	// Longest first: a secret that contains another one is masked whole, not
	// left half visible after the shorter one was replaced.
	r.forms = append(r.forms, secretForms(s)...)
	sort.SliceStable(r.forms, func(i, j int) bool { return len(r.forms[i].pattern) > len(r.forms[j].pattern) })
	return true
}

// maskForms replaces every form of every secret in a text line (the same
// encodings ScrubFile handles in files), so the execution log, the live display
// and the diagnostics are as clean as the files.
func (r *Redactor) maskForms(s string) string {
	for _, f := range r.forms {
		s = strings.ReplaceAll(s, string(f.pattern), string(f.mask))
	}
	return s
}

// Redact returns s with all known secrets and credential patterns masked.
func (r *Redactor) Redact(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	s = r.maskForms(s)
	for _, p := range r.patterns {
		s = p.re.ReplaceAllString(s, p.tmpl)
	}
	return s
}

// RedactExactOnly masks only the registered exact secrets, not the structural
// patterns. It is safe to apply to raw tool output files (it removes known
// credential strings without risking corruption of legitimate content that
// merely resembles a credential pattern).
func (r *Redactor) RedactExactOnly(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.maskForms(s)
}

// HasExact reports whether any exact secret is registered.
func (r *Redactor) HasExact() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.exact) > 0
}

// form is one byte representation of a secret (and the mask in the same
// encoding) as it can appear in a file written by a tool.
type form struct{ pattern, mask []byte }

func utf16Bytes(s string, bigEndian bool) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		if bigEndian {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return b
}

// secretForms lists the encodings a tool's output can use: UTF-8, UTF-16 (both
// byte orders) and, on Windows, the machine's OEM and ANSI code pages (what a
// console program writes to a redirected file when it prints accented letters).
func secretForms(secret string) []form {
	var out []form
	seen := map[string]bool{}
	add := func(p, m []byte) {
		if len(p) == 0 || seen[string(p)] {
			return
		}
		seen[string(p)] = true
		out = append(out, form{p, m})
	}
	for _, v := range secretVariants(secret) {
		add([]byte(v), []byte(Mask))
		add(utf16Bytes(v, false), utf16Bytes(Mask, false))
		add(utf16Bytes(v, true), utf16Bytes(Mask, true))
		for _, cp := range codePages() {
			if p, ok := encodeCodePage(cp, v); ok {
				add(p, []byte(Mask))
			}
		}
	}
	return out
}

// ScrubFile rewrites a file in place, masking every registered exact secret in
// every encoding the file may use (see secretForms). Everything else in the file
// is kept byte for byte. It is a no-op (and does not touch the file) when no
// exact secrets are registered or none is found. The file is read in blocks, so
// there is no limit on line length or file size. An error means the file could
// not be cleaned and may still hold a secret.
func (r *Redactor) ScrubFile(path string) error {
	if !r.HasExact() {
		return nil
	}
	in, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer in.Close()

	r.mu.RLock()
	forms := append([]form(nil), r.forms...)
	r.mu.RUnlock()
	keep := 0
	for _, f := range forms {
		if len(f.pattern) > keep {
			keep = len(f.pattern)
		}
	}
	keep-- // a match can straddle two blocks by at most len-1 bytes

	mode := os.FileMode(0o644)
	if fi, statErr := in.Stat(); statErr == nil {
		mode = fi.Mode().Perm()
	}
	tmp := path + ".scrub"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	cleanup := func() { out.Close(); os.Remove(tmp) }
	w := bufio.NewWriterSize(out, 1<<20)
	changed := false
	var carry []byte
	block := make([]byte, 1<<20)
	for {
		n, rerr := in.Read(block)
		buf := append(carry, block[:n]...)
		for _, f := range forms {
			if bytes.Contains(buf, f.pattern) {
				buf = bytes.ReplaceAll(buf, f.pattern, f.mask)
				changed = true
			}
		}
		last := rerr != nil
		cut := len(buf)
		if !last && cut > keep {
			cut -= keep
		} else if !last {
			cut = 0
		}
		if _, werr := w.Write(buf[:cut]); werr != nil {
			cleanup()
			return werr
		}
		carry = append([]byte(nil), buf[cut:]...)
		if last {
			if rerr != io.EOF {
				cleanup()
				return rerr
			}
			break
		}
	}
	if err := w.Flush(); err != nil {
		cleanup()
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if !changed {
		os.Remove(tmp)
		return nil
	}
	in.Close()
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp) // never leave a second copy of the log behind
		return err
	}
	return nil
}

// RedactArgs redacts a slice of command arguments, returning a safe copy for
// logging/display. The original slice is not modified.
func (r *Redactor) RedactArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = r.Redact(a)
	}
	return out
}

package logx

import (
	"encoding/json"
	"encoding/xml"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

// Confirmation tests for the 1.2.1 audit.
// Each test states the CORRECT behaviour, so it fails while the defect is
// present. The secrets are invented.

func scrubFile(t *testing.T, secret string, content []byte) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tool.stdout.log")
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRedactor()
	r.AddSecret(secret)
	_ = r.ScrubFile(p)
	b, _ := os.ReadFile(p)
	return b
}

func TestAuditControlPlainTextIsCleaned(t *testing.T) {
	got := scrubFile(t, "Invented-Pw-0006", []byte("user ok\r\npassword Invented-Pw-0006\r\n"))
	if strings.Contains(string(got), "Invented-Pw-0006") {
		t.Fatal("control failed: the plain text case is not cleaned")
	}
}

func TestAuditUtf16LogIsCleaned(t *testing.T) {
	secret := "Invented-Pw-0007"
	u := utf16.Encode([]rune("password " + secret + "\r\n"))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	got := scrubFile(t, secret, b)
	// Look for the secret as UTF-16 text.
	enc := []byte{}
	for _, c := range utf16.Encode([]rune(secret)) {
		enc = append(enc, byte(c), byte(c>>8))
	}
	if strings.Contains(string(got), string(enc)) {
		t.Fatal("a UTF-16 log still holds the secret after cleanup")
	}
}

func TestAuditVeryLongLineIsCleaned(t *testing.T) {
	secret := "Invented-Pw-0008"
	long := strings.Repeat("a", 9*1024*1024)
	got := scrubFile(t, secret, []byte(long+"\r\nlater line with "+secret+"\r\n"))
	if strings.Contains(string(got), secret) {
		t.Fatal("a log with a line over 8 MB still holds the secret after cleanup")
	}
}

// A password too short to be cleaned from the output must be refused when it
// is registered, never accepted and then left in the files.
func TestAuditShortSecretIsNotAcceptedSilently(t *testing.T) {
	r := NewRedactor()
	if r.AddSecret("ab") {
		p := filepath.Join(t.TempDir(), "tool.stdout.log")
		if err := os.WriteFile(p, []byte("the password is ab\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = r.ScrubFile(p)
		if b, _ := os.ReadFile(p); strings.Contains(string(b), "is ab") {
			t.Fatal("a two-character password was accepted but stayed in the log after cleanup")
		}
	}
}

// Review findings on the redactor.
func TestAuditRedactLineMasksUTF16Form(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("Invented-Pw-0021")
	line := string(utf16Bytes("password is Invented-Pw-0021 ok", false))
	if got := r.Redact(line); strings.Contains(got, string(utf16Bytes("Invented-Pw-0021", false))) {
		t.Fatalf("the UTF-16 form of the secret survived line redaction: %q", got)
	}
}

func TestAuditRedactOverlappingSecretsMaskTheLongOne(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("Invented-Pw")
	r.AddSecret("Invented-Pw-0022-tail")
	got := r.Redact("x Invented-Pw-0022-tail y")
	if strings.Contains(got, "0022") || strings.Contains(got, "tail") {
		t.Fatalf("part of the longer secret stayed visible: %q", got)
	}
}

func TestAuditShortNonASCIISecretIsRefused(t *testing.T) {
	r := NewRedactor()
	if r.AddSecret("éé") { // two characters, four bytes
		t.Fatal("a two-character secret was accepted")
	}
}

// A password that a tool prints in an escaped form must be
// removed too. The password holds every character that escaping changes:
// " \ & < > % ^ and a space. The escaped forms below come from independent
// encoders (the standard library, and the Windows command-line rules written
// out by hand), not from the code under test.
const escapedSecret = `In"v\ent&<ed>%9^ pw`

func escapedForms(t *testing.T) map[string]string {
	t.Helper()
	var jsonNoHTML strings.Builder
	enc := json.NewEncoder(&jsonNoHTML)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(escapedSecret); err != nil {
		t.Fatal(err)
	}
	jsonHTML, _ := json.Marshal(escapedSecret)
	var xmlText strings.Builder
	_ = xml.EscapeText(&xmlText, []byte(escapedSecret))
	return map[string]string{
		"json":            strings.Trim(strings.TrimSpace(jsonNoHTML.String()), `"`),
		"json html-safe":  strings.Trim(string(jsonHTML), `"`),
		"json hex upper":  strings.ReplaceAll(strings.Trim(string(jsonHTML), `"`), `<`, `<`),
		"xml":             xmlText.String(),
		"xml named":       `In&quot;v\ent&amp;&lt;ed&gt;%9^ pw`,
		"url query":       url.QueryEscape(escapedSecret),
		"url path":        url.PathEscape(escapedSecret),
		"url lower hex":   regexp.MustCompile(`%[0-9A-F]{2}`).ReplaceAllStringFunc(url.QueryEscape(escapedSecret), strings.ToLower),
		"command line":    `"In\"v\ent&<ed>%9^ pw"`,
		"command line in": `In\"v\ent&<ed>%9^ pw`,
		"batch":           `In^"v\ent^&^<ed^>%%9^^ pw`,
		"csv":             `In""v\ent&<ed>%9^ pw`,
		"powershell":      "In\"v\\ent&<ed>%9^ pw",
	}
}

func TestAuditRedactEscapedFormsOfAPassword(t *testing.T) {
	r := NewRedactor()
	if !r.AddSecret(escapedSecret) {
		t.Fatal("the secret was refused")
	}
	for name, form := range escapedForms(t) {
		line := "output [" + form + "] end"
		if got := r.Redact(line); strings.Contains(got, form) || strings.Contains(got, "ent") && strings.Contains(got, "pw") {
			t.Errorf("%s form survived line redaction: %q", name, got)
		}
	}
}

func TestAuditScrubFileRemovesEscapedFormsOfAPassword(t *testing.T) {
	r := NewRedactor()
	r.AddSecret(escapedSecret)
	for name, form := range escapedForms(t) {
		p := filepath.Join(t.TempDir(), "tool.log")
		if err := os.WriteFile(p, []byte("start\r\n"+form+"\r\nend\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.ScrubFile(p); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), form) || strings.Contains(string(b), "ent") && strings.Contains(string(b), "pw") {
			t.Errorf("%s form survived the file scrub: %q", name, b)
		}
		if !strings.Contains(string(b), "start") || !strings.Contains(string(b), "end") {
			t.Errorf("%s: the rest of the file was damaged: %q", name, b)
		}
	}
}

// A password of letters and digits has no escaped forms: nothing extra is
// searched, so normal text is never touched.
func TestAuditPlainPasswordHasOneVariant(t *testing.T) {
	if v := secretVariants("Invented-Pw-0041"); len(v) != 1 {
		t.Fatalf("a plain password has %d variants: %q", len(v), v)
	}
}

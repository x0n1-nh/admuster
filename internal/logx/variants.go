package logx

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf16"
)

// secretVariants lists the ways a secret can appear in text once a tool has
// escaped it for some format: JSON, XML, a URL, a Windows command line, a
// PowerShell string, a batch file or a CSV file. The plain secret comes first.
// A secret made only of letters and digits has just one variant.
//
// Nothing here guesses at the secret itself: every variant is a deterministic
// rewriting of the exact string the operator typed, so a match is a leak.
func secretVariants(secret string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	add(secret)

	// JSON: encoders differ on <, >, & (HTML-safe), the apostrophe (PowerShell
	// 5.1), non-ASCII letters (\uXXXX) and the case of the hex digits.
	cmdBody := commandLineBody(secret)
	for _, base := range []string{secret, cmdBody} {
		for _, html := range []bool{false, true} {
			for _, apos := range []bool{false, true} {
				for _, ascii := range []bool{false, true} {
					for _, upper := range []bool{false, true} {
						add(jsonEscape(base, html, apos, ascii, upper))
					}
				}
			}
		}
	}

	// XML / HTML.
	// The angle brackets and the ampersand, and the two quote characters, are
	// escaped in different styles by different encoders (the standard library
	// writes &amp; but &#34;), so every pair of styles is searched.
	styles := []string{"named", "dec", "hex", "HEX"}
	for _, style := range styles {
		add(xmlEscape(secret, "&<>", style, ""))
		for _, quoteStyle := range styles {
			add(xmlEscape(secret, "&<>", style, quoteStyle))
		}
	}

	// URL encoding: upper and lower case hex, space as %20 or +, and the two
	// encoders of Go's net/url (which other tools mimic).
	for _, upper := range []bool{true, false} {
		for _, plus := range []bool{false, true} {
			add(percentEncode(secret, upper, plus))
		}
	}
	add(url.QueryEscape(secret))
	add(url.PathEscape(secret))

	// Command line and shells.
	add(cmdBody) // inside a quoted Windows argument
	if strings.ContainsAny(secret, " 	\"") {
		add(`"` + cmdBody + `"`) // the whole quoted argument
	}
	add(strings.ReplaceAll(secret, "'", "''"))                     // PowerShell single-quoted string
	add(strings.ReplaceAll(secret, `"`, `""`))                     // CSV field, or PowerShell double-quoted string
	add(strings.ReplaceAll(secret, "`", "``"))                     // PowerShell escape character
	add(batchEscape(secret))                                       // cmd.exe: ^& ^< ^> ^| ^^ ^" and %%
	add(strings.NewReplacer(`\`, `\\`).Replace(secret))            // doubled backslashes (regex, C strings)
	add(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(secret)) // C string literal
	return out
}

// commandLineBody is the secret as it appears inside a quoted argument on a
// Windows command line (the rules CommandLineToArgvW uses): a quote becomes \"
// and the backslashes right before it are doubled.
func commandLineBody(s string) string {
	var b strings.Builder
	slashes := 0
	for _, r := range s {
		switch r {
		case '\\':
			slashes++
			b.WriteRune(r)
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			b.WriteRune(r)
			slashes = 0
		default:
			slashes = 0
			b.WriteRune(r)
		}
	}
	// Backslashes at the very end would meet the closing quote: double them.
	b.WriteString(strings.Repeat(`\`, slashes))
	return b.String()
}

func batchEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&', '<', '>', '|', '^', '"':
			b.WriteRune('^')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func jsonEscape(s string, html, apos, ascii, upper bool) string {
	hex := "%04x"
	if upper {
		hex = "%04X"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u`+hex, r)
		case html && (r == '<' || r == '>' || r == '&'):
			fmt.Fprintf(&b, `\u`+hex, r)
		case apos && r == '\'':
			fmt.Fprintf(&b, `\u`+hex, r)
		case ascii && r > 0x7e:
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, `\u`+hex, u)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// xmlEscape escapes the characters in set in the given style, and the two quote
// characters in quoteStyle ("" leaves them alone).
func xmlEscape(s, set, style, quoteStyle string) string {
	named := map[rune]string{'&': "&amp;", '<': "&lt;", '>': "&gt;", '"': "&quot;", '\'': "&apos;"}
	var b strings.Builder
	for _, r := range s {
		st := style
		switch {
		case strings.ContainsRune(set, r):
		case (r == '"' || r == '\'') && quoteStyle != "":
			st = quoteStyle
		default:
			b.WriteRune(r)
			continue
		}
		switch st {
		case "named":
			b.WriteString(named[r])
		case "dec":
			fmt.Fprintf(&b, "&#%d;", r)
		case "hex":
			fmt.Fprintf(&b, "&#x%x;", r)
		default:
			fmt.Fprintf(&b, "&#x%X;", r)
		}
	}
	return b.String()
}

// percentEncode encodes every byte except the unreserved characters
// (letters, digits, - . _ ~).
func percentEncode(s string, upper, plus bool) string {
	hex := "%%%02x"
	if upper {
		hex = "%%%02X"
	}
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == ' ' && plus:
			b.WriteByte('+')
		default:
			fmt.Fprintf(&b, hex, c)
		}
	}
	return b.String()
}

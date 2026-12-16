package catalog

import (
	"regexp"
	"strings"
	"unicode"
)

// Hidden is true for a character that does not show as itself: control,
// invisible and text-direction characters, and every space but the plain one.
func Hidden(r rune) bool {
	return !unicode.IsPrint(r) || r == 0x2800 ||
		unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// placeholderRe matches {{token}} parameter placeholders.
var placeholderRe = regexp.MustCompile(`\{\{(\w+)\}\}`)

// placeholders are the template tokens a task's args may contain.
const placeholderNames = "domain, dc, dc_ip, client, campaign, workdir, output_dir, username, password"

var placeholders = func() map[string]bool {
	m := map[string]bool{}
	for _, name := range strings.Split(placeholderNames, ", ") {
		m[name] = true
	}
	return m
}()

// A password given as a literal value: "-p VALUE", "--password=VALUE",
// "/password:VALUE", where VALUE is not a {{placeholder}}.
// The option may have more words, as in -AdminPassword.
const passwordName = `(?:p|pass|[a-z_-]*(?:password|passwd|passphrase|pwd))`

var (
	passwordFlagRe    = regexp.MustCompile(`(?i)^[-/]{1,2}` + passwordName + `$`)
	passwordInlineRe  = regexp.MustCompile(`(?i)^[-/]{1,2}` + passwordName + `[=:](.+)$`)
	onlyPlaceholderRe = regexp.MustCompile(`^\{\{\w+\}\}$`)
)

// LiteralPassword reports whether args carry a password typed in clear instead
// of the {{password}} placeholder (which is resolved at run time and never saved).
func LiteralPassword(args []string) bool {
	for i, a := range args {
		if m := passwordInlineRe.FindStringSubmatch(a); m != nil && !onlyPlaceholderRe.MatchString(m[1]) {
			return true
		}
		if passwordFlagRe.MatchString(a) && i+1 < len(args) && !onlyPlaceholderRe.MatchString(args[i+1]) {
			return true
		}
	}
	return false
}

// ValidateArgs returns what is wrong with a task's arguments, or "": a
// {{placeholder}} that is not recognised, or a password typed in clear.
func ValidateArgs(args []string) string {
	if LiteralPassword(args) {
		return "a password must not be typed here: use {{password}}, which is asked at run time and never saved"
	}
	for _, a := range args {
		for _, m := range placeholderRe.FindAllStringSubmatch(a, -1) {
			if !placeholders[m[1]] {
				return "unknown placeholder {{" + m[1] + "}} (known: " + placeholderNames + ")"
			}
		}
	}
	return ""
}

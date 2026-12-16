package output

import (
	"bufio"
	"os"
	"regexp"
	"strings"
)

// maxDiagnostic caps the synthetic diagnostic length (runes).
const maxDiagnostic = 300

// psLocationRe matches the PowerShell ErrorRecord position line, in any UI
// language: "At C:\x\script.ps1:12 char:5", "In C:\x\script.ps1:2 car:28", ...
var psLocationRe = regexp.MustCompile(`^\S+ .+:\d+ \S+:\d+\s*$`)

// psLocStartRe matches the start of a position line that PowerShell wrapped at
// the console width ("In C:\long\path\scrip" + newline + "t.ps1:3 car:1"). The
// wrap can fall anywhere, also right before the last word ("...sim.ps1:3 " +
// newline + "char:1"), so the remainder is not matched on its own: the two
// lines are joined, with and without a space, and tested as a whole.
var psLocStartRe = regexp.MustCompile(`^\S{1,12} (?:[A-Za-z]:\\|\\\\)`)

// joinsAsLocation reports whether tail continues a wrapped position line.
func joinsAsLocation(start, tail string) bool {
	tail = strings.TrimSpace(tail)
	return tail != "" && (psLocationRe.MatchString(start+tail) || psLocationRe.MatchString(start+" "+tail))
}

// genericErrRe picks likely error lines in non-PowerShell output.
var genericErrRe = regexp.MustCompile(`(?i)error|exception|fail|denied|not found|unable|cannot|could not|not available|invalid`)

// Diagnose extracts a short, human-readable failure cause from a task's
// captured output: the last PowerShell error record message if stderr contains
// one, otherwise the most relevant stderr line, otherwise the most relevant
// stdout line. extraStderr holds lines seen only on the live stream (e.g.
// wrapper diagnostics for credentialed launches). The original files are only
// read — never modified — so the full evidence stays intact.
func Diagnose(stdoutPath, stderrPath string, extraStderr []string) string {
	errLines := readLines(stderrPath)
	if len(errLines) == 0 {
		errLines = extraStderr
	}
	if d := diagnoseLines(errLines, true); d != "" {
		return d
	}
	return diagnoseLines(readLines(stdoutPath), false)
}

// diagnoseLines implements Diagnose over in-memory lines.
func diagnoseLines(lines []string, isStderr bool) string {
	var records []string
	var cur []string
	inMeta := false
	flush := func() {
		if len(cur) > 0 {
			records = append(records, strings.Join(cur, " "))
		}
		cur = nil
	}
	skipNext := false
	for i, ln := range lines {
		tl := strings.TrimSpace(ln)
		if skipNext {
			skipNext = false
			continue // tail of a wrapped "At C:\...\x.ps1:3 char:1" line
		}
		// A position line split by console-width wrapping: only when the next
		// line really is its "<rest>:<line> <word>:<col>" tail.
		wrappedLoc := psLocStartRe.MatchString(tl) && !psLocationRe.MatchString(tl) && i+1 < len(lines) &&
			joinsAsLocation(tl, lines[i+1])
		switch {
		case tl == "":
			inMeta = false
			continue
		case psLocationRe.MatchString(tl):
			flush()
			inMeta = true
		case wrappedLoc:
			flush()
			inMeta = true
			skipNext = true
		case strings.HasPrefix(tl, "+") || strings.HasPrefix(tl, "~"):
			flush()
			inMeta = true
		case inMeta && strings.HasPrefix(ln, "    "):
			// wrapped continuation of a "+ CategoryInfo" / "+ FullyQualifiedErrorId" line
		default:
			if inMeta {
				inMeta = false
			}
			cur = append(cur, tl)
		}
	}
	if len(records) > 0 {
		return clampDiag(records[len(records)-1])
	}
	// No PowerShell error record: pick the last line that looks like an error,
	// else (stderr only) the last non-empty line.
	var last, lastErr string
	for _, ln := range lines {
		tl := strings.TrimSpace(ln)
		if tl == "" {
			continue
		}
		last = tl
		if genericErrRe.MatchString(tl) {
			lastErr = tl
		}
	}
	if lastErr != "" {
		return clampDiag(lastErr)
	}
	if isStderr {
		return clampDiag(last)
	}
	return ""
}

func clampDiag(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > maxDiagnostic {
		return string(r[:maxDiagnostic-1]) + "…"
	}
	return s
}

func readLines(path string) []string {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		out = append(out, strings.TrimPrefix(sc.Text(), "\ufeff"))
	}
	return out
}

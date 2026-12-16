package console

import (
	"os"

	"github.com/x0n1-nh/admuster/internal/model"
)

// Style colours text by what it means. The words never change with it, and the
// zero value changes nothing, so colour is never the only signal and text sent
// to a file is the same as without it.
type Style struct{ on bool }

// StyleFor is the style for a display: colour only where the live view is drawn
// in place, which needs a console that accepts escape sequences, and only if the
// operator did not turn it off with NO_COLOR.
func StyleFor(d Display) Style { return Style{on: d.Dynamic && os.Getenv("NO_COLOR") == ""} }

func (s Style) paint(c color, text string) string {
	if !s.on || text == "" {
		return text
	}
	return string(c) + text + string(cReset)
}

// Bad is for what failed or timed out.
func (s Style) Bad(text string) string { return s.paint(cRed, text) }

// Attention is for what needs the operator: blocked, skipped, cancelled, missing.
func (s Style) Attention(text string) string { return s.paint(cYellow, text) }

// Good is for what is done or ready.
func (s Style) Good(text string) string { return s.paint(cGreen, text) }

// Info is for what is only information.
func (s Style) Info(text string) string { return s.paint(cDim, text) }

// Title is for headings.
func (s Style) Title(text string) string { return s.paint(cBold, text) }

// Status colours text by the outcome of a task.
func (s Style) Status(st model.Status, text string) string { return s.paint(statusColour(st), text) }

func statusColour(s model.Status) color {
	switch s {
	case model.StatusCompleted:
		return cGreen
	case model.StatusRunning:
		return cCyan
	case model.StatusFailed, model.StatusTimeout:
		return cRed
	case model.StatusCancelled, model.StatusSkipped, model.StatusBlocked, model.StatusManual:
		return cYellow
	}
	return cDim
}

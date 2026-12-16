package console

import (
	"strings"
	"testing"
)

// Off, the kit is a pass-through: the plain screens keep every byte.
func TestThemeOffChangesNothing(t *testing.T) {
	th := Theme{Width: 80}
	for _, got := range []string{th.Paint(ToneGood, "a"), th.Badge(ToneBad, "a"), th.Bold("a"), th.Tag("AlphaCheck", "a")} {
		if got != "a" {
			t.Errorf("changed: %q", got)
		}
	}
	if got := th.Card("Title", ToneInfo, []string{"one", "two"}); strings.Join(got, "|") != "one|two" {
		t.Errorf("card off: %q", got)
	}
	if got := th.Rule("X"); got != "X" {
		t.Errorf("rule off: %q", got)
	}
}

func TestCardFitsWidth(t *testing.T) {
	for _, w := range []int{60, 100} {
		for _, uni := range []bool{true, false} {
			th := Theme{On: true, Unicode: uni, Width: w}
			lines := th.Card("Title", ToneAttention, []string{strings.Repeat("x", 200), "short"})
			if len(lines) != 4 {
				t.Fatalf("w=%d uni=%v: %d lines", w, uni, len(lines))
			}
			for _, l := range lines {
				if visibleLen(l) != w {
					t.Errorf("w=%d uni=%v: width %d: %q", w, uni, visibleLen(l), l)
				}
			}
			if !strings.Contains(lines[1], th.Glyph("ellipsis")) {
				t.Errorf("w=%d uni=%v: long line not cut with an ellipsis: %q", w, uni, lines[1])
			}
		}
	}
}

func TestGlyphsFollowUnicode(t *testing.T) {
	uni, asc := Theme{On: true, Unicode: true}, Theme{On: true}
	if uni.Glyph("ok") != "✔" || asc.Glyph("ok") != "OK" {
		t.Errorf("ok: %q %q", uni.Glyph("ok"), asc.Glyph("ok"))
	}
	if uni.Spinner(0) == uni.Spinner(1) || uni.Spinner(0) != uni.Spinner(10) || asc.Spinner(0) != asc.Spinner(4) {
		t.Error("spinner frames: 10 in Unicode, 4 in ASCII")
	}
	if asc.Glyph("nonexistent") != "" {
		t.Error("an unknown glyph is empty")
	}
}

func TestPaletteCodes(t *testing.T) {
	th := Theme{On: true}
	if got := th.Paint(ToneGood, "a"); got != "\x1b[38;5;78ma\x1b[0m" {
		t.Errorf("good: %q", got)
	}
	if got := th.Paint(ToneAttention, "a"); got != "\x1b[38;5;221ma\x1b[0m" {
		t.Errorf("attention: %q", got)
	}
	if th.Paint(ToneGood, "") != "" {
		t.Error("empty text gets no codes")
	}
}

func TestTagIsStable(t *testing.T) {
	th := Theme{On: true}
	if th.Tag("AlphaCheck", "x") != th.Tag("AlphaCheck", "x") {
		t.Fatal("not stable")
	}
	seen := map[string]bool{}
	for _, n := range []string{"AlphaCheck", "BravoCollect", "CharlieScan", "DeltaReport", "EchoLookup", "Foxtrot View"} {
		seen[th.Tag(n, "x")] = true
	}
	if len(seen) < 2 {
		t.Error("every tool gets the same colour")
	}
}

func TestStepsMarkTheCurrentOne(t *testing.T) {
	th := Theme{On: true, Unicode: true, Width: 100}
	s := th.Steps([]string{"Scope", "Rights", "Tools"}, 2)
	plain := StripEscapes(s)
	if !strings.Contains(plain, "✔ Scope") || !strings.Contains(plain, "2 Rights") || !strings.Contains(plain, "3 Tools") {
		t.Errorf("steps: %q", plain)
	}
}

func TestFitAndPadCountWhatIsSeen(t *testing.T) {
	th := Theme{On: true}
	s := th.Paint(ToneGood, "abcdef")
	if visibleLen(Fit(s, 4, "…")) != 4 || visibleLen(Pad(s, 10)) != 10 {
		t.Errorf("fit %q pad %q", Fit(s, 4, "…"), Pad(s, 10))
	}
	if StripEscapes(s) != "abcdef" {
		t.Errorf("strip: %q", StripEscapes(s))
	}
}

func TestThemeForFollowsTheDisplay(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	if th := ThemeFor(Display{Dynamic: true, ASCII: true}, 90); !th.On || th.Unicode || th.Width != 90 {
		t.Errorf("dynamic ascii: %+v", th)
	}
	if th := ThemeFor(Display{Dynamic: false, ASCII: true}, 90); th.On {
		t.Error("plain display is off")
	}
	t.Setenv("NO_COLOR", "1")
	if th := ThemeFor(Display{Dynamic: true}, 90); th.On {
		t.Error("NO_COLOR is off")
	}
}

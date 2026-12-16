package edition

import "testing"

func TestValue(t *testing.T) {
	const text = "name\r\ndocument A.md\r\ndetected-as  Some:Name/X \r\n"
	for word, want := range map[string]string{"detected-as": "Some:Name/X", "document": "A.md", "detected": "", "name": ""} {
		if got := value(text, word); got != want {
			t.Errorf("%s: %q, want %q", word, got, want)
		}
	}
}

func TestNameIsTheFirstLine(t *testing.T) {
	for text, want := range map[string]string{"internal\ndocument X\n": "internal", " public \n": "public", "": ""} {
		if got := name(text); got != want {
			t.Errorf("name(%q) = %q", text, got)
		}
	}
	if Name() != "public" && Name() != "internal" {
		t.Errorf("Name() = %q", Name())
	}
}

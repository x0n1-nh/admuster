package console

import "testing"

// The console reports keys as records; the menus see keys.
func TestKeyRecordDecoding(t *testing.T) {
	for _, c := range []struct {
		down       bool
		vk, char   uint16
		want       Key
		meaningful bool
	}{
		{true, 0x26, 0, Key{Code: KeyUp}, true},
		{true, 0x28, 0, Key{Code: KeyDown}, true},
		{true, 0x0D, '\r', Key{Code: KeyEnter}, true},
		{true, 0x08, 8, Key{Code: KeyBackspace}, true},
		{true, 0x20, ' ', Key{Code: KeySpace}, true},
		{true, 0x37, '7', Key{Code: KeyRune, Rune: '7'}, true},
		{true, 0x43, 3, Key{Code: KeyInterrupt}, true},
		{false, 0x26, 0, Key{}, false}, // key released
		{true, 0x10, 0, Key{}, false},  // shift alone
	} {
		got, ok := decodeKey(keyEventRecord{KeyDown: b2i(c.down), VirtualKeyCode: c.vk, UnicodeChar: c.char})
		if ok != c.meaningful || got != c.want {
			t.Errorf("vk %#x char %d down %v: %+v %v, want %+v %v", c.vk, c.char, c.down, got, ok, c.want, c.meaningful)
		}
	}
}

func b2i(b bool) int32 {
	if b {
		return 1
	}
	return 0
}

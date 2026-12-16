package console

// KeyCode is a key the menus understand.
type KeyCode int

const (
	KeyNone KeyCode = iota
	KeyUp
	KeyDown
	KeyEnter
	KeyBackspace
	KeySpace
	KeyRune
	KeyEsc
	KeyInterrupt // Ctrl+C
)

// Key is one key pressed; Rune is set for KeyRune.
type Key struct {
	Code KeyCode
	Rune rune
}

// KeyReader reads single keys from the console. Close gives the console its
// previous mode back; it is safe to call more than once.
type KeyReader interface {
	ReadKey() (Key, error)
	Close() error
}

package output

import (
	"archive/zip"
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// RFC 6070 PBKDF2-HMAC-SHA1 test vector: P="password", S="salt", c=1, dkLen=20.
func TestPBKDF2SHA1KnownVector(t *testing.T) {
	dk := pbkdf2SHA1([]byte("password"), []byte("salt"), 1, 20)
	want := "0c60c80f961f0e71f3a9b524af6012062fe037a6"
	if got := hex.EncodeToString(dk); got != want {
		t.Fatalf("pbkdf2 got %s want %s", got, want)
	}
	// Second RFC 6070 vector: c=2.
	dk2 := pbkdf2SHA1([]byte("password"), []byte("salt"), 2, 20)
	want2 := "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
	if got := hex.EncodeToString(dk2); got != want2 {
		t.Fatalf("pbkdf2 c=2 got %s want %s", got, want2)
	}
}

func TestAESCTRLEIsItsOwnInverse(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	plain := []byte("the quick brown fox jumps over the lazy dog — and then some more bytes")
	ct, err := aesCTRLE(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatal("ciphertext equals plaintext")
	}
	back, err := aesCTRLE(key, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, plain) {
		t.Fatal("CTR round-trip mismatch")
	}
}

// TestAESZipRoundTrip builds an encrypted archive via CreateArchive, re-opens it,
// reads the raw method-99 entries, and decrypts them back to the originals.
func TestAESZipRoundTrip(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"a.txt":          "hello world",
		"sub/b.csv":      "col1,col2\n1,2\n3,4\n",
		"empty.txt":      "",
		"sub/deep/c.xml": "<root><x>1</x></root>",
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	dest := filepath.Join(t.TempDir(), "enc.zip")
	const pw = "Str0ng-Archive-Pass!"
	res, err := CreateArchive(root, dest, pw)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Encrypted {
		t.Fatal("expected Encrypted=true")
	}
	if !res.Verified {
		t.Fatalf("expected Verified=true, note=%s", res.Note)
	}
	if res.SHA256 == "" {
		t.Fatal("missing archive hash")
	}

	// Re-open and decrypt every entry via OpenRaw (archive/zip cannot decompress
	// method 99 itself, but it can hand us the raw stored bytes).
	r, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(r.File) != len(files) {
		t.Fatalf("entry count = %d want %d", len(r.File), len(files))
	}
	for _, f := range r.File {
		if f.Method != zipMethodAES {
			t.Fatalf("entry %s not AES (method %d)", f.Name, f.Method)
		}
		rc, err := f.OpenRaw()
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := aesDecryptEntry(payload, []byte(pw))
		if err != nil {
			t.Fatalf("decrypt %s: %v", f.Name, err)
		}
		want := files[f.Name]
		if string(plain) != want {
			t.Fatalf("entry %s content mismatch: got %q want %q", f.Name, plain, want)
		}
	}
}

func TestAESUnicodeNameAndFlags(t *testing.T) {
	root := t.TempDir()
	// A filename with spaces and non-ASCII (Unicode) characters.
	name := "räpport côté client (2026).txt"
	if err := os.WriteFile(filepath.Join(root, name), []byte("contenuto"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "u.zip")
	if _, err := CreateArchive(root, dest, "pw-123456"); err != nil {
		t.Fatal(err)
	}
	r, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f := r.File[0]
	if f.Flags&0x0001 == 0 {
		t.Fatal("encrypted flag (bit 0) not set")
	}
	if f.Flags&0x0800 == 0 {
		t.Fatal("UTF-8 flag (bit 11) not set for non-ASCII name")
	}
	rc, _ := f.OpenRaw()
	payload, _ := io.ReadAll(rc)
	plain, err := aesDecryptEntry(payload, []byte("pw-123456"))
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(plain) != "contenuto" {
		t.Fatalf("content mismatch: %q", plain)
	}
}

func TestAESWrongPasswordFails(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "secret.txt"), []byte("classified"), 0o644)
	dest := filepath.Join(t.TempDir(), "enc.zip")
	if _, err := CreateArchive(root, dest, "correct-password"); err != nil {
		t.Fatal(err)
	}
	r, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rc, _ := r.File[0].OpenRaw()
	payload, _ := io.ReadAll(rc)
	if _, err := aesDecryptEntry(payload, []byte("WRONG-password")); err == nil {
		t.Fatal("expected wrong-password decryption to fail")
	}
}

package output

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// This file implements WinZip AES-256 (AE-2) encrypted ZIP creation using only
// the Go standard library. It removes the previous external dependency on
// 7-Zip for producing password-protected archives of sensitive output. The
// resulting .zip is interoperable: 7-Zip, WinZip and other AE-2-aware tools
// open it with the password. (Go's own archive/zip cannot *read* method-99
// AES entries, so verification of encrypted archives is a structural check plus
// the round-trip self-test in the package tests.)
//
// Format reference: WinZip AES, strength 3 (AES-256):
//   per entry data = salt(16) || pwdVerify(2) || AES-CTR(deflate(data)) || HMAC-SHA1(mac)[0:10]
//   keys = PBKDF2-HMAC-SHA1(password, salt, 1000, 32+32+2):
//          encKey=dk[0:32], macKey=dk[32:64], pwdVerify=dk[64:66]
//   CTR counter: 128-bit little-endian, starting at 1, +1 per 16-byte block.

const (
	aesSaltLen       = 16 // AES-256 strength
	aesKeyLen        = 32
	aesMacKeyLen     = 32
	aesPwdVerLen     = 2
	aesAuthLen       = 10
	pbkdf2Iter       = 1000
	zipMethodAES     = 99
	zipMethodDeflate = 8
)

// aesZipTree writes an AES-256 encrypted zip of every file under root into dest.
func aesZipTree(root, dest, password string) error {
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)

	walkErr := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		if sameFile(p, dest) || strings.HasSuffix(p, ".part") || strings.HasSuffix(p, ".tmp") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return writeAESEntry(zw, filepath.ToSlash(rel), raw, fi.ModTime(), []byte(password))
	})
	if walkErr != nil {
		_ = zw.Close()
		return walkErr
	}
	return zw.Close()
}

// writeAESEntry adds one AES-256 encrypted, deflate-compressed entry.
func writeAESEntry(zw *zip.Writer, name string, raw []byte, mod time.Time, password []byte) error {
	// 1. Deflate the plaintext.
	var comp bytes.Buffer
	fw, err := flate.NewWriter(&comp, flate.DefaultCompression)
	if err != nil {
		return err
	}
	if _, err := fw.Write(raw); err != nil {
		return err
	}
	if err := fw.Close(); err != nil {
		return err
	}

	// 2. Derive keys from a fresh random salt.
	salt := make([]byte, aesSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	dk := pbkdf2SHA1(password, salt, pbkdf2Iter, aesKeyLen+aesMacKeyLen+aesPwdVerLen)
	encKey := dk[:aesKeyLen]
	macKey := dk[aesKeyLen : aesKeyLen+aesMacKeyLen]
	pwdVer := dk[aesKeyLen+aesMacKeyLen:]

	// 3. Encrypt (AES-CTR, WinZip little-endian counter) and authenticate.
	ciphertext, err := aesCTRLE(encKey, comp.Bytes())
	if err != nil {
		return err
	}
	mac := hmac.New(sha1.New, macKey)
	mac.Write(ciphertext)
	authCode := mac.Sum(nil)[:aesAuthLen]

	// 4. Assemble the entry payload.
	payload := make([]byte, 0, len(salt)+aesPwdVerLen+len(ciphertext)+aesAuthLen)
	payload = append(payload, salt...)
	payload = append(payload, pwdVer...)
	payload = append(payload, ciphertext...)
	payload = append(payload, authCode...)

	// 5. Build the AES extra field (0x9901).
	extra := []byte{
		0x01, 0x99, // header id 0x9901 (LE)
		0x07, 0x00, // data size = 7
		0x02, 0x00, // AE-2
		'A', 'E', // vendor
		0x03,                                           // strength 3 = AES-256
		zipMethodDeflate & 0xff, zipMethodDeflate >> 8, // actual method
	}

	fh := &zip.FileHeader{
		Name:     name,
		Method:   zipMethodAES,
		Modified: mod,
		Extra:    extra,
	}
	fh.CRC32 = 0 // AE-2 stores no CRC
	fh.UncompressedSize64 = uint64(len(raw))
	fh.CompressedSize64 = uint64(len(payload))
	// General-purpose flags: bit 0 = encrypted (WinZip AES sets it), bit 11 =
	// UTF-8 filename (set for non-ASCII names so readers decode paths correctly).
	fh.Flags |= 0x0001
	if !isASCII(name) {
		fh.Flags |= 0x0800
	}

	w, err := zw.CreateRaw(fh)
	if err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// aesCTRLE encrypts data with AES in CTR mode using WinZip's 128-bit
// little-endian counter starting at 1. Decryption is the identical operation.
func aesCTRLE(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	counter := make([]byte, aes.BlockSize)
	counter[0] = 1 // little-endian 1
	ks := make([]byte, aes.BlockSize)
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Encrypt(ks, counter)
		end := i + aes.BlockSize
		if end > len(data) {
			end = len(data)
		}
		for j := i; j < end; j++ {
			out[j] = data[j] ^ ks[j-i]
		}
		incLE(counter)
	}
	return out, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// incLE increments a little-endian counter in place.
func incLE(c []byte) {
	for i := 0; i < len(c); i++ {
		c[i]++
		if c[i] != 0 {
			break
		}
	}
}

// pbkdf2SHA1 implements PBKDF2 (RFC 2898) with HMAC-SHA1 — the KDF WinZip AES
// uses. Implemented here to avoid a dependency on golang.org/x/crypto/pbkdf2.
func pbkdf2SHA1(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha1.New, password)
	hLen := prf.Size()
	numBlocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, numBlocks*hLen)

	buf := make([]byte, 4)
	T := make([]byte, hLen)
	U := make([]byte, hLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(block))
		prf.Write(buf)
		U = prf.Sum(U[:0])
		copy(T, U)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(U)
			U = prf.Sum(U[:0])
			for i := range T {
				T[i] ^= U[i]
			}
		}
		dk = append(dk, T...)
	}
	return dk[:keyLen]
}

// aesDecryptEntry reverses writeAESEntry's payload for a single entry. Used by
// archive verification (and the tests) to prove every entry decrypts and
// authenticates with the operator's password. Returns the original
// plaintext or an error (including a password/authentication mismatch).
func aesDecryptEntry(payload, password []byte) ([]byte, error) {
	if len(payload) < aesSaltLen+aesPwdVerLen+aesAuthLen {
		return nil, fmt.Errorf("payload too short")
	}
	salt := payload[:aesSaltLen]
	pwdVer := payload[aesSaltLen : aesSaltLen+aesPwdVerLen]
	ciphertext := payload[aesSaltLen+aesPwdVerLen : len(payload)-aesAuthLen]
	authCode := payload[len(payload)-aesAuthLen:]

	dk := pbkdf2SHA1(password, salt, pbkdf2Iter, aesKeyLen+aesMacKeyLen+aesPwdVerLen)
	encKey := dk[:aesKeyLen]
	macKey := dk[aesKeyLen : aesKeyLen+aesMacKeyLen]
	expectVer := dk[aesKeyLen+aesMacKeyLen:]
	if !hmac.Equal(pwdVer, expectVer) {
		return nil, fmt.Errorf("password verification failed")
	}
	mac := hmac.New(sha1.New, macKey)
	mac.Write(ciphertext)
	if !hmac.Equal(mac.Sum(nil)[:aesAuthLen], authCode) {
		return nil, fmt.Errorf("authentication code mismatch")
	}
	comp, err := aesCTRLE(encKey, ciphertext)
	if err != nil {
		return nil, err
	}
	fr := flate.NewReader(bytes.NewReader(comp))
	defer fr.Close()
	return io.ReadAll(fr)
}

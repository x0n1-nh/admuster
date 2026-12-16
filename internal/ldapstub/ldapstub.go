// Package ldapstub answers like the root entry of a directory, so that the
// example integration can be tried without a domain controller. It is used by
// tests only and knows three things: anonymous bind, one search, unbind.
package ldapstub

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
)

// rootDSE is what the stand-in says of itself for a domain such as corp.example.
func rootDSE(domain string) [][2]string {
	dn := "DC=" + strings.ReplaceAll(domain, ".", ",DC=")
	return [][2]string{
		{"defaultNamingContext", dn},
		{"rootDomainNamingContext", dn},
		{"dnsHostName", "dc01." + domain},
		{"domainFunctionality", "7"},
		{"forestFunctionality", "7"},
		{"domainControllerFunctionality", "7"},
	}
}

// Start answers for a domain on the LDAP port of this machine until the test ends. Only this
// machine can reach it.
func Start(t testing.TB, domain string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:389")
	if err != nil {
		t.Skipf("the LDAP port of this machine is not free: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	go serve(l, rootDSE(domain))
}

// serve answers every connection until the listener is closed.
func serve(l net.Listener, entry [][2]string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go answer(c, entry)
	}
}

const (
	bindRequest, bindResponse     = 0x60, 0x61
	unbindRequest                 = 0x42
	searchRequest                 = 0x63
	searchResultEntry, searchDone = 0x64, 0x65
)

func answer(c net.Conn, root [][2]string) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		_, message, err := read(r)
		if err != nil || len(message) < 3 || int(message[1])+2 >= len(message) {
			return
		}
		id, op := message[:2+int(message[1])], message[2+int(message[1])]
		success := []byte{0x0a, 1, 0, 0x04, 0, 0x04, 0}
		switch op {
		case bindRequest:
			_, err = c.Write(tlv(0x30, id, tlv(bindResponse, success)))
		case searchRequest:
			var list []byte
			for _, a := range root {
				list = append(list, tlv(0x30, tlv(0x04, []byte(a[0])), tlv(0x31, tlv(0x04, []byte(a[1]))))...)
			}
			entry := tlv(0x30, id, tlv(searchResultEntry, tlv(0x04), tlv(0x30, list)))
			_, err = c.Write(append(entry, tlv(0x30, id, tlv(searchDone, success))...))
		case unbindRequest:
			return
		}
		if err != nil {
			return
		}
	}
}

// tlv is one BER element: tag, length, content.
func tlv(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	n := len(body)
	if n < 0x80 {
		return append([]byte{tag, byte(n)}, body...)
	}
	return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, body...)
}

// read returns the next element. Messages to the stand-in are short: anything
// over 64 KiB ends the connection.
func read(r *bufio.Reader) (tag byte, body []byte, err error) {
	if tag, err = r.ReadByte(); err != nil {
		return
	}
	b, err := r.ReadByte()
	if err != nil {
		return
	}
	n := int(b)
	if b >= 0x80 {
		n = 0
		for range b & 0x7f {
			if b, err = r.ReadByte(); err != nil {
				return
			}
			if n = n<<8 | int(b); n > 1<<16 {
				return tag, nil, io.ErrUnexpectedEOF
			}
		}
	}
	body = make([]byte, n)
	_, err = io.ReadFull(r, body)
	return
}

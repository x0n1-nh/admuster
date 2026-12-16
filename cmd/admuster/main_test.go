package main

import (
	"io"
	"testing"
)

func TestParseArgs(t *testing.T) {
	for _, c := range []struct {
		args []string
		ack  bool
		ok   bool
	}{
		{nil, false, true},
		{[]string{"--protection-ack"}, true, true},
		{[]string{"-protection-ack"}, true, true},
		{[]string{"--protection-akc"}, false, false},
		{[]string{"--protection-ack", "extra"}, false, false},
		{[]string{"protection-ack"}, false, false},
	} {
		opts, err := parseArgs(c.args, io.Discard)
		if (err == nil) != c.ok || (c.ok && opts.ProtectionAck != c.ack) {
			t.Errorf("%v: opts=%+v err=%v", c.args, opts, err)
		}
	}
}

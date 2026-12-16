package logx

import "testing"

func TestRedactExactSecret(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("Sup3rSecret!")
	got := r.Redact("using password Sup3rSecret! now")
	if want := "using password " + Mask + " now"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRedactShortSecretIgnored(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("ab") // too short, ignored
	in := "value ab here"
	if got := r.Redact(in); got != in {
		t.Fatalf("short secret should not be masked, got %q", got)
	}
}

func TestRedactPasswordFlag(t *testing.T) {
	r := NewRedactor()
	cases := []string{
		`tool -p MyPass123`,
		`tool --password MyPass123`,
		`tool /password:MyPass123`,
	}
	for _, c := range cases {
		got := r.Redact(c)
		if contains(got, "MyPass123") {
			t.Fatalf("password not redacted in %q -> %q", c, got)
		}
		if !contains(got, Mask) {
			t.Fatalf("expected mask in %q -> %q", c, got)
		}
	}
}

func TestRedactUserColonPassAtHost(t *testing.T) {
	r := NewRedactor()
	got := r.Redact("domain.tld/user:Secret99@dc.domain.tld")
	if contains(got, "Secret99") {
		t.Fatalf("password not redacted: %q", got)
	}
	if !contains(got, "@dc.domain.tld") {
		t.Fatalf("host suffix should be preserved: %q", got)
	}
}

func TestRedactZipPassword(t *testing.T) {
	r := NewRedactor()
	got := r.Redact("BravoCollect.exe --zippassword ClientName --other x")
	if contains(got, "ClientName") {
		t.Fatalf("zip password not redacted: %q", got)
	}
}

func TestRedactArgsCopy(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("hunter2xyz")
	in := []string{"-p", "hunter2xyz", "-x"}
	out := r.RedactArgs(in)
	if in[1] != "hunter2xyz" {
		t.Fatalf("original slice modified: %v", in)
	}
	if out[1] != Mask {
		t.Fatalf("arg not redacted: %v", out)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

package catalog

import "testing"

func TestValidateArgsKnownPlaceholders(t *testing.T) {
	ok := []string{"--server", "{{domain}}", "-o", "out_{{client}}", "-u", "{{username}}", "-p", "{{password}}"}
	if bad := ValidateArgs(ok); bad != "" {
		t.Fatalf("known placeholders should validate, got: %s", bad)
	}
}

func TestValidateArgsRejectsUnknownPlaceholder(t *testing.T) {
	bad := ValidateArgs([]string{"--server", "{{dominio}}"})
	if bad == "" {
		t.Fatal("unknown placeholder must be rejected")
	}
}

func TestValidateArgsPlainArgsOK(t *testing.T) {
	if bad := ValidateArgs([]string{"look", "/everything", "--no-upper-limit"}); bad != "" {
		t.Fatalf("plain args should validate, got: %s", bad)
	}
}

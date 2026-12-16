package preflight

import (
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

func TestMissingEmbeddedToolSaysHowToGetIt(t *testing.T) {
	hint := acquireHint(&model.ToolDef{Source: model.Source{Type: model.SourceEmbedded}})
	if !strings.Contains(hint, "carried inside the program") || !strings.Contains(hint, "Tool Manager") {
		t.Fatalf("hint=%q", hint)
	}
}

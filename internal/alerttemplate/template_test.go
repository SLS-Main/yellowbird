package alerttemplate

import (
	"strings"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

func TestCustomTemplate(t *testing.T) {
	renderer, err := Compile("test", `{{ index .Variables "organization" }} {{ upper .Protocol }} from {{ .RemoteIP }}: {{ index .Metadata "site" | default "unknown" }}`, "")
	if err != nil {
		t.Fatal(err)
	}
	output, err := renderer.Render(FromEvent(events.Event{Service: "ssh", RemoteAddr: "192.0.2.5:42311", OccurredAt: time.Now(), Metadata: map[string]string{"site": "hq"}}, map[string]string{"organization": "ACME"}))
	if err != nil {
		t.Fatal(err)
	}
	if output != "ACME SSH from 192.0.2.5: hq" {
		t.Fatalf("output = %q", output)
	}
}

func TestUnknownVariableIsRejected(t *testing.T) {
	if _, err := Compile("test", `{{ .DoesNotExist }}`, ""); err == nil {
		t.Fatal("expected unknown variable error")
	}
}

func TestQuoteProducesJSONSafeValue(t *testing.T) {
	renderer, err := Compile("test", `{"message":{{ quote .Action }}}`, "")
	if err != nil {
		t.Fatal(err)
	}
	output, err := renderer.Render(Event{Action: "line\n\"quoted\""})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"line\n\"quoted\""`) {
		t.Fatalf("unsafe output: %s", output)
	}
}

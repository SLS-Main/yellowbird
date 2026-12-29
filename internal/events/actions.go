package events

import (
	_ "embed"
	"encoding/json"
)

// Shared with the Worker ingestion allowlist and dashboard.
//
//go:embed actions.json
var actionData []byte

var actions map[string]struct{ Label string }

func init() {
	if err := json.Unmarshal(actionData, &actions); err != nil {
		panic(err)
	}
}

func ActionLabel(action string) string { return actions[action].Label }

package orchestrator

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-canary-platform/canary/internal/config"
)

func TestConfigurationContract(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantError bool
	}{
		{"valid", 200, `{"version":1}`, false},
		{"unchanged", 304, "", false},
		{"trailing document", 200, `{} {}`, true},
		{"oversize", 200, `{}` + strings.Repeat(" ", config.MaxRemoteBytes), true},
		{"partial", 206, `{}`, true},
		{"redirect", 307, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/agents/test/configuration" || r.Header.Get("Authorization") != "Bearer scoped" || r.Header.Get("If-None-Match") != `"old"` {
					t.Error("incorrect configuration request")
				}
				w.Header().Set("ETag", `"new"`)
				w.Header().Set("Location", "/other")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer s.Close()
			c, err := New(config.Config{Agent: config.AgentConfig{ID: "test"}, Orchestrator: config.OrchestratorConfig{URL: s.URL + "/api/", Token: "scoped"}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.http.Transport = s.Client().Transport
			body, tag, changed, err := c.Configuration(context.Background(), `"old"`)
			if (err != nil) != tc.wantError {
				t.Fatalf("error=%v", err)
			}
			if !tc.wantError && tc.status == 200 {
				if !changed || string(body) != tc.body || tag != `"new"` {
					t.Fatal("missing new config or ETag")
				}
			} else if changed || tag != `"old"` || body != nil {
				t.Fatal("unsuccessful request changed state")
			}
		})
	}
}

package alerts

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

func boolValue(value bool) *bool { return &value }

func TestFileAlertFilter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	manager, err := New(config.AlertsConfig{
		Console: config.ConsoleAlertConfig{Enabled: boolValue(false)},
		File:    config.FileAlertConfig{Enabled: boolValue(true), Path: path, Filter: config.AlertFilter{Protocols: []string{"ssh"}}},
	}, t.TempDir(), 10, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	manager.Notify(events.Event{Service: "ftp", ServiceID: "transfer"})
	manager.Notify(events.Event{Service: "ssh", ServiceID: "shell"})
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var event events.Event
	if err := json.Unmarshal(body, &event); err != nil {
		t.Fatal(err)
	}
	if event.ServiceID != "shell" || event.ID == "" {
		t.Fatalf("unexpected file event: %#v", event)
	}
}

func TestWebhookIsQueuedAndAcknowledged(t *testing.T) {
	received := make(chan events.Event, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value := r.Header.Get("X-Sensor"); value != "agent-1" {
			t.Errorf("X-Sensor = %q", value)
		}
		var event events.Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		received <- event
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	dataDir := t.TempDir()
	manager, err := New(config.AlertsConfig{
		Console:  config.ConsoleAlertConfig{Enabled: boolValue(false)},
		Webhooks: []config.WebhookAlertConfig{{ID: "soc", URL: server.URL, Headers: map[string]string{"X-Sensor": "{{ .AgentID }}"}, BodyTemplate: `{"agent_id":{{ quote .AgentID }},"service_id":{{ quote .ServiceID }},"service":{{ quote .Protocol }}}`}},
	}, dataDir, 10, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	manager.webhooks[0].client = server.Client()
	manager.Notify(events.Event{AgentID: "agent-1", Service: "ssh", ServiceID: "shell"})
	pending, err := manager.webhooks[0].spool.List(10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("event was not queued: %#v, %v", pending, err)
	}
	manager.webhooks[0].flush(context.Background())
	if event := <-received; event.ServiceID != "shell" {
		t.Fatalf("unexpected webhook event: %#v", event)
	}
	pending, err = manager.webhooks[0].spool.List(10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("acknowledged event remains queued: %#v, %v", pending, err)
	}
}

package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

func boolValue(value bool) *bool { return &value }

func TestScanNotification(t *testing.T) {
	var output bytes.Buffer
	manager, err := New(config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{
		ID: "scan", URL: "https://example.test/alert", Filter: config.AlertFilter{Actions: []string{"port_scan"}},
	}}}, t.TempDir(), 10, slog.New(slog.NewTextHandler(&output, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	manager.Notify(events.Event{Service: "ssh", Action: "connection"})
	manager.Notify(events.Event{Service: "tcp", ServiceID: "tcp", Action: "port_scan", RemoteAddr: "192.0.2.2", LocalAddr: "192.0.2.1",
		Metadata: map[string]string{"severity": "high", "scan_ports": "22,445", "scan_services": "ssh,smb", "scan_duration_ms": "100", "scan_connected": "1"}})
	if !strings.Contains(output.String(), "ports=22,445 services=ssh,smb duration=100ms") || !strings.Contains(output.String(), "severity=high") {
		t.Fatal(output.String())
	}
	items, err := manager.webhooks[0].spool.List(10)
	if err != nil || len(items) != 1 || items[0].Event.Metadata["scan_ports"] != "22,445" {
		t.Fatal(items, err)
	}
}

func TestICMPNotification(t *testing.T) {
	var output bytes.Buffer
	manager, err := New(config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{
		ID: "echo", URL: "https://example.test/alert", Filter: config.AlertFilter{Protocols: []string{"icmp"}},
	}}}, t.TempDir(), 10, slog.New(slog.NewTextHandler(&output, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	manager.Notify(events.Event{Service: "icmp", ServiceID: "icmp", Action: "icmp_probe", RemoteAddr: "2001:db8::2", LocalAddr: "2001:db8::1",
		Metadata: map[string]string{"icmp_type": "128", "icmp_count": "3", "icmp_duration_ms": "500"}})
	if !strings.Contains(output.String(), "ICMP probing detected from 2001:db8::2 to 2001:db8::1 type=128 requests=3 duration=500ms") || strings.Contains(output.String(), "ICMP ICMP") {
		t.Fatal(output.String())
	}
	items, err := manager.webhooks[0].spool.List(10)
	if err != nil || len(items) != 1 || items[0].Event.Metadata["icmp_count"] != "3" {
		t.Fatal(items, err)
	}
}

func TestDownloadAlertRouting(t *testing.T) {
	var log bytes.Buffer
	dir := t.TempDir()
	manager, err := New(config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{
		ID: "downloads", URL: "https://example.test/alert", Filter: config.AlertFilter{Actions: []string{"file_download"}},
		BodyTemplate: `{{.ActionLabel}} {{.Hostname}} {{.Share}} {{.DecoyPath}} {{.FileSize}}`,
	}}}, dir, 10, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	for _, action := range []string{"file_open", "file_read", "file_download"} {
		manager.Notify(events.Event{Service: "smb", ServiceID: "files", Action: action, Metadata: map[string]string{"decoy_hostname": "nas", "decoy_share": "Finance", "decoy_path": "/Sales.csv", "file_size": "42"}})
	}
	if !strings.Contains(log.String(), "SMB file downloaded /Sales.csv (42 bytes)") {
		t.Fatal(log.String())
	}
	w := manager.webhooks[0]
	items, err := w.spool.List(10)
	if err != nil || len(items) != 1 {
		t.Fatalf("incorrect queue: %v %v", items, err)
	}
	req, err := w.request(context.Background(), items[0].Event)
	if err != nil {
		t.Fatal(err)
	}
	defer req.Body.Close()
	body, err := io.ReadAll(req.Body)
	if err != nil || string(body) != "file downloaded nas Finance /Sales.csv 42" {
		t.Fatalf("bad body %q %v", body, err)
	}
}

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
	select {
	case event := <-received:
		if event.ServiceID != "shell" {
			t.Fatalf("unexpected webhook event: %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("missing webhook")
	}
	pending, err = manager.webhooks[0].spool.List(10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("acknowledged event remains queued: %#v, %v", pending, err)
	}
}

func TestWebhookRetryAndDestinationIsolation(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusTemporaryRedirect)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/original" {
			t.Error("webhook followed redirect")
			return
		}
		w.Header().Set("Location", "/other")
		w.WriteHeader(int(status.Load()))
	}))
	defer server.Close()
	dir := t.TempDir()
	open := func(path string) *webhook {
		t.Helper()
		m, err := New(config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{ID: "soc", URL: server.URL + path}}}, dir, 4, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		w := m.webhooks[0]
		w.client.Transport = server.Client().Transport
		return w
	}
	w := open("/original")
	if err := w.spool.Put(events.Event{ID: "retry"}); err != nil {
		t.Fatal(err)
	}
	w.flush(context.Background())
	other := open("/other")
	if got, err := other.spool.List(10); err != nil || len(got) != 0 {
		t.Fatal("inherited a different destination's alerts")
	}
	restarted := open("/original")
	if got, err := restarted.spool.List(10); err != nil || len(got) != 1 {
		t.Fatal("redirect acknowledged an event")
	}
	status.Store(http.StatusNoContent)
	restarted.flush(context.Background())
	if got, err := restarted.spool.List(10); err != nil || len(got) != 0 {
		t.Fatal("retry failed")
	}
}

func TestUnrenderableWebhookDoesNotBlockNextEvent(t *testing.T) {
	var sent atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	cfg := config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{
		ID: "test", URL: server.URL, Headers: map[string]string{"X-Label": `{{ index .Metadata "label" }}`},
	}}}
	manager, err := New(cfg, t.TempDir(), 3, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	w := manager.webhooks[0]
	w.client.Transport = server.Client().Transport
	manager.Notify(events.Event{Metadata: map[string]string{"label": "bad\nvalue"}})
	manager.Notify(events.Event{Metadata: map[string]string{"label": "good"}})
	w.flush(context.Background())
	if left, err := w.spool.List(2); err != nil || len(left) != 0 || sent.Load() != 1 {
		t.Fatalf("sent %d remaining %d error %v", sent.Load(), len(left), err)
	}
}

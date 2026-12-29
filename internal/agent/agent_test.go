package agent

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
	"github.com/open-canary-platform/canary/internal/orchestrator"
)

func bootstrap(t *testing.T, server *httptest.Server) config.Config {
	t.Helper()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(fmt.Sprintf(`{
		"agent":{"id":"a","data_dir":%q,"shutdown_timeout":"1s"},
		"orchestrator":{"url":%q,"token":"test","ca_file":%q,"heartbeat_interval":"25ms"}
	}`, dir, server.URL, ca)))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newAgent(t *testing.T, cfg config.Config) *Agent {
	t.Helper()
	a, err := New(cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestStandaloneIgnoresRemoteState(t *testing.T) {
	cfg, err := config.Parse([]byte(`{"agent":{"id":"lab"}}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Agent.DataDir = t.TempDir()
	path := filepath.Join(cfg.Agent.DataDir, "configuration.remote.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"revision":"stale","services":[{"id":"web","type":"http","listen":":8001"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newAgent(t, cfg)
	if revision, count := a.snapshot(); revision != "" || count != 0 || a.spool != nil {
		t.Fatalf("inherited managed state: %s", a.Status())
	}
	a.record(events.Event{Service: "http"})
	if _, err := os.Stat(filepath.Join(cfg.Agent.DataDir, "events")); !os.IsNotExist(err) {
		t.Fatal("standalone created an undeliverable queue")
	}
}

func TestLiveConfigurationAndRecovery(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	free.Close()
	var step atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := step.Load()
		var extra string
		if n == 2 {
			extra = fmt.Sprintf(`,{"id":"busy","type":"ftp","listen":%q}`, occupied.Addr())
		}
		if n > 1 && r.Header.Get("If-None-Match") != `"1"` {
			t.Errorf("unexpected If-None-Match %q", r.Header.Get("If-None-Match"))
		}
		w.Header().Set("ETag", fmt.Sprintf(`"%d"`, n))
		fmt.Fprintf(w, `{"version":1,"revision":"r%d","services":[{"id":"web","type":"http","listen":%q,"banner":"web-%d"}%s]}`, n, addr, n, extra)
	}))
	defer server.Close()
	cfg := bootstrap(t, server)
	a := newAgent(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	defer a.client.Close()
	if err := a.apply(ctx, cfg, "", nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if a.manager != nil {
			a.manager.Stop(ctx)
		}
	}()
	probe := func(want string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("Server"); got != want {
			t.Fatalf("banner %q, want %q", got, want)
		}
	}
	step.Store(1)
	a.pollConfiguration(ctx)
	probe("web-1")
	first := a.manager
	step.Store(2)
	a.pollConfiguration(ctx)
	if a.manager != first || a.revision != "r1" {
		t.Fatal("bind failure displaced live services")
	}
	probe("web-1")
	step.Store(3)
	cache := a.cachePath
	a.cachePath = filepath.Join(cfg.Agent.DataDir, "missing", "cache")
	a.pollConfiguration(ctx)
	if a.manager != first || a.revision != "r1" {
		t.Fatal("persistence failure displaced live services")
	}
	a.cachePath = cache
	a.pollConfiguration(ctx)
	probe("web-3")
	unchanged := a.manager
	next := a.current
	off := false
	next.ICMP.Enabled = &off
	if err := a.apply(ctx, next, "icmp-off", nil); err != nil || a.manager != unchanged || a.scans.ICMPCoverage() != "disabled" {
		t.Fatalf("ICMP-only update interrupted listeners or failed: %v", err)
	}
	probe("web-3")
	if err := a.manager.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	a.manager = nil
	restarted := newAgent(t, cfg)
	defer restarted.client.Close()
	if err := restarted.restore(ctx); err != nil {
		t.Fatal(err)
	}
	defer restarted.manager.Stop(ctx)
	if restarted.revision != "r3" {
		t.Fatal("failed to restore revision")
	}
	probe("web-3")
	cfg.Agent.ID = "different"
	other := newAgent(t, cfg)
	defer other.client.Close()
	if err := other.restore(ctx); !os.IsNotExist(err) {
		t.Fatalf("unexpected shared state: %v", err)
	}
	if pending, err := other.spool.List(10); err != nil || len(pending) != 0 {
		t.Fatal("inherited events")
	}
}

func TestHeartbeatIndependentOfBlockedRequests(t *testing.T) {
	beats := make(chan orchestrator.Heartbeat, 10)
	poll, upload := make(chan struct{}), make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/agents/a/heartbeat":
			var beat orchestrator.Heartbeat
			if err := json.NewDecoder(r.Body).Decode(&beat); err != nil {
				t.Error(err)
			}
			select {
			case beats <- beat:
			default:
			}
			w.WriteHeader(204)
			return
		case "/v1/agents/a/configuration":
			close(poll)
		case "/v1/agents/a/events":
			var got []events.Event
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil || len(got) != 1 || got[0].ID != "retry" {
				t.Error("unexpected upload")
			}
			close(upload)
		default:
			t.Error("unexpected route")
			return
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	a := newAgent(t, bootstrap(t, server))
	a.record(events.Event{AgentID: "a", ID: "retry"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	for _, ch := range []chan struct{}{poll, upload} {
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatal("request was blocked")
		}
	}
	for range 3 {
		select {
		case beat := <-beats:
			if beat.AgentID != "a" || beat.Version != "test" {
				t.Fatalf("bad heartbeat: %#v", beat)
			}
		case <-ctx.Done():
			t.Fatal("missing heartbeats during slow requests")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("agent did not shut down")
	}
	if pending, err := a.spool.List(1); err != nil || len(pending) != 1 {
		t.Fatal("canceled upload lost event")
	}
}

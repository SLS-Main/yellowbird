package service

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

func TestHTTPListenerEmitsEvent(t *testing.T) {
	received := make(chan events.Event, 1)
	listener := newHTTP(listenerBase{
		config:       config.ServiceConfig{ID: "web", Type: "http", Listen: "127.0.0.1:0"},
		agentID:      "agent-1",
		captureBytes: 32,
		connections:  make(chan struct{}, 4),
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		sink:         func(event events.Event) { received <- event },
	})
	if err := listener.Start(); err != nil {
		t.Fatal(err)
	}
	defer listener.Stop(context.Background())

	response, err := http.Get("http://" + listener.listener.Addr().String() + "/probe")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	select {
	case event := <-received:
		if event.ServiceID != "web" || event.Metadata["path"] != "/probe" {
			t.Fatalf("unexpected event: %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not emit an event")
	}
}

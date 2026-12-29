package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

func TestHTTPSDecoy(t *testing.T) {
	const addr = "127.0.0.1:0"
	cfg := config.Config{
		Agent:    config.AgentConfig{ID: "agent", MaxConnections: 2, CaptureBytes: 2},
		Services: []config.ServiceConfig{{ID: "secure", Type: "https", Listen: addr}},
	}
	got := make(chan events.Event, 2)
	m, err := Prepare(context.Background(), cfg, nil, func(e events.Event) { got <- e }, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	m.Start()
	defer m.Stop(context.Background())
	target := m.bindings[addr].raw.Addr().String()
	// Trust only the in-memory certificate presented by this local listener.
	pool := x509.NewCertPool()
	conn, err := tls.Dial("tcp", target, &tls.Config{RootCAs: pool})
	if err == nil {
		conn.Close()
		t.Fatal("unexpected trusted self-signed certificate")
	}
	verify, ok := err.(*tls.CertificateVerificationError)
	if !ok || len(verify.UnverifiedCertificates) != 1 {
		t.Fatal(err)
	}
	select {
	case e := <-got:
		if e.Action != "connection" || e.Service != "https" {
			t.Fatalf("unexpected TLS probe event: %#v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("failed TLS handshake went undetected")
	}
	pool.AddCert(verify.UnverifiedCertificates[0])
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Post("https://"+target+"/", "text/plain", strings.NewReader("abcd"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	select {
	case e := <-got:
		if e.Payload != "YWI=" || e.Service != "https" {
			t.Fatalf("unexpected event: %+v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("missing HTTPS alert")
	}
}

func TestHTTPListenerEmitsEvent(t *testing.T) {
	received := make(chan events.Event, 1)
	cfg := config.Config{
		Agent:    config.AgentConfig{ID: "agent-1", MaxConnections: 4},
		Services: []config.ServiceConfig{{ID: "web", Type: "http", Listen: "127.0.0.1:0"}},
	}
	listener, err := Prepare(context.Background(), cfg, nil, func(event events.Event) { received <- event }, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	listener.Start()
	defer listener.Stop(context.Background())

	addr := listener.bindings["127.0.0.1:0"].raw.Addr().String()
	response, err := http.Post("http://"+addr+"/probe?token=secret", "text/plain", strings.NewReader("private"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	select {
	case event := <-received:
		if event.ServiceID != "web" || event.Metadata["path"] != "/probe" || event.Payload != "" || event.LocalAddr != addr {
			t.Fatalf("unexpected event: %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not emit an event")
	}
}

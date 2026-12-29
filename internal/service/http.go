package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

type httpListener struct {
	listenerBase
	server  *http.Server
	done    chan struct{}
	pending sync.Map // net.Conn -> accept time until the first request
	clients sync.WaitGroup
}

type connKey struct{}

// A failed TLS handshake, an invalid request, and a connect-only probe all
// bypass ServeHTTP. Record one connection event if no request was handled.
func (h *httpListener) connectionState(conn net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		h.clients.Add(1)
		h.pending.Store(conn, time.Now().UTC())
	case http.StateClosed, http.StateHijacked:
		defer h.clients.Done()
		if at, ok := h.pending.LoadAndDelete(conn); ok {
			h.sink(events.Event{
				AgentID: h.agentID, ServiceID: h.config.ID, Service: h.config.Type,
				OccurredAt: at.(time.Time), RemoteAddr: conn.RemoteAddr().String(),
				LocalAddr: conn.LocalAddr().String(), Action: "connection",
				Metadata: h.eventMetadata(),
			})
		}
	}
}

func (h *httpListener) start(ln net.Listener) {
	h.done = make(chan struct{})
	h.server = &http.Server{
		Handler: h,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, conn)
		},
		ConnState:         h.connectionState,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		defer close(h.done)
		if err := h.server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			h.fail(fmt.Errorf("HTTP listener %s: %w", h.config.ID, err))
		}
	}()
}

func (h *httpListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.pending.Delete(r.Context().Value(connKey{}))
	at := time.Now().UTC()
	body, _ := io.ReadAll(io.LimitReader(r.Body, int64(h.captureBytes)))
	metadata := h.eventMetadata()
	status := http.StatusOK
	if page := h.config.Page; page != nil && page.Status != 0 {
		status = page.Status
	}
	metadata["status"] = strconv.Itoa(status)
	metadata["method"] = r.Method
	metadata["host"] = r.Host
	// Query parameters frequently contain credentials and tokens.
	metadata["path"] = r.URL.EscapedPath()
	metadata["user_agent"] = r.UserAgent()
	local := h.config.Listen
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		local = addr.String()
	}
	h.sink(events.Event{
		AgentID: h.agentID, ServiceID: h.config.ID, Service: h.config.Type,
		OccurredAt: at, RemoteAddr: r.RemoteAddr, LocalAddr: local, Action: "http_request",
		Payload: base64.StdEncoding.EncodeToString(body), Metadata: metadata,
	})
	banner := h.config.Banner
	expand := func(value string) string {
		if h.config.Hostname == "" {
			return value
		}
		return strings.ReplaceAll(value, "{hostname}", h.config.Hostname)
	}
	if h.config.Hostname != "" {
		w.Header().Set("X-Served-By", h.config.Hostname)
	}
	if banner == "" {
		banner = "nginx"
	}
	w.Header().Set("Server", expand(banner))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if page := h.config.Page; page != nil {
		title := page.Title
		if title == "" {
			title = http.StatusText(status)
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		w.WriteHeader(status)
		fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%[1]s</title><style>body{font:16px/1.6 system-ui;color:#243446;max-width:46rem;margin:12vh auto;padding:2rem}h1{font-size:1.7rem;border-bottom:1px solid #ddd;padding-bottom:.7rem}p{white-space:pre-wrap;overflow-wrap:anywhere}</style></head><body><h1>%[1]s</h1><p>%[2]s</p></body></html>`, html.EscapeString(expand(title)), html.EscapeString(expand(page.Message)))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<!doctype html><html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>\n")
}

func (h *httpListener) Stop(ctx context.Context) error {
	err := h.server.Shutdown(ctx)
	if err != nil {
		_ = h.server.Close()
	}
	<-h.done
	// Serve has returned: no more StateNew callbacks can add clients.
	done := make(chan struct{})
	go func() { h.clients.Wait(); close(done) }()
	select {
	case <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func certificate(certPath, keyPath, name string) (tls.Certificate, error) {
	if certPath != "" {
		return tls.LoadX509KeyPair(certPath, keyPath)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
	}
	if name != "" {
		tmpl.Subject.CommonName = name
		tmpl.DNSNames = []string{name}
		tmpl.IPAddresses = nil
		if ip := net.ParseIP(name); ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
			tmpl.DNSNames = nil
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func cloneMap(source map[string]string) map[string]string {
	result := make(map[string]string, len(source)+4)
	for k, v := range source {
		result[k] = v
	}
	return result
}

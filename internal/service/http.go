package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

type httpListener struct {
	listenerBase
	server   *http.Server
	listener net.Listener
}

func newHTTP(base listenerBase) *httpListener { return &httpListener{listenerBase: base} }

func (h *httpListener) Start() error {
	ln, err := net.Listen("tcp", h.config.Listen)
	if err != nil {
		return err
	}
	ln = limitedListener{Listener: ln, slots: h.connections}
	if h.config.Type == "https" {
		certPath, keyPath := h.config.Certificate, h.config.PrivateKey
		temporary := certPath == ""
		if temporary {
			certPath, keyPath, err = temporaryCertificate()
			if err != nil {
				ln.Close()
				return err
			}
			defer os.Remove(certPath)
			defer os.Remove(keyPath)
		}
		certificate, loadErr := tls.LoadX509KeyPair(certPath, keyPath)
		if loadErr != nil {
			ln.Close()
			return fmt.Errorf("load TLS certificate: %w", loadErr)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	}
	h.listener = ln
	h.server = &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		serveErr := h.server.Serve(ln)
		if serveErr != nil && serveErr != http.ErrServerClosed {
			h.logger.Error("http listener stopped", "id", h.config.ID, "error", serveErr)
		}
	}()
	return nil
}

func (h *httpListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, int64(h.captureBytes)))
	metadata := cloneMap(h.config.Metadata)
	metadata["method"] = r.Method
	metadata["host"] = r.Host
	metadata["path"] = r.URL.RequestURI()
	metadata["user_agent"] = r.UserAgent()
	h.sink(events.Event{AgentID: h.agentID, ServiceID: h.config.ID, Service: h.config.Type, OccurredAt: time.Now().UTC(), RemoteAddr: r.RemoteAddr, LocalAddr: h.config.Listen, Action: "http_request", Payload: base64.StdEncoding.EncodeToString(body), Metadata: metadata})
	banner := h.config.Banner
	if banner == "" {
		banner = "nginx"
	}
	w.Header().Set("Server", banner)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<!doctype html><html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>\n")
}

func (h *httpListener) Stop(ctx context.Context) error { return h.server.Shutdown(ctx) }

func temporaryCertificate() (string, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	tmpl := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	certFile, err := os.CreateTemp("", "canary-cert-*.pem")
	if err != nil {
		return "", "", err
	}
	keyFile, err := os.CreateTemp("", "canary-key-*.pem")
	if err != nil {
		certFile.Close()
		os.Remove(certFile.Name())
		return "", "", err
	}
	cleanup := func(e error) (string, string, error) {
		certFile.Close()
		keyFile.Close()
		os.Remove(certFile.Name())
		os.Remove(keyFile.Name())
		return "", "", e
	}
	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return cleanup(err)
	}
	if err := pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		return cleanup(err)
	}
	if err := certFile.Chmod(0o600); err != nil {
		return cleanup(err)
	}
	if err := keyFile.Chmod(0o600); err != nil {
		return cleanup(err)
	}
	if err := certFile.Close(); err != nil {
		return cleanup(err)
	}
	if err := keyFile.Close(); err != nil {
		os.Remove(certFile.Name())
		os.Remove(keyFile.Name())
		return "", "", err
	}
	return certFile.Name(), keyFile.Name(), nil
}

func cloneMap(source map[string]string) map[string]string {
	result := make(map[string]string, len(source)+4)
	for k, v := range source {
		result[k] = v
	}
	return result
}

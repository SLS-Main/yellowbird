package orchestrator

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
	"github.com/open-canary-platform/canary/internal/outbound"
)

type Client struct {
	baseURL string
	agentID string
	token   string
	http    *http.Client
}

type Heartbeat struct {
	AgentID        string    `json:"agent_id"`
	Version        string    `json:"version"`
	OS             string    `json:"os"`
	Architecture   string    `json:"architecture"`
	ServiceCount   int       `json:"service_count"`
	ScanCoverage   string    `json:"scan_coverage"`
	ICMPCoverage   string    `json:"icmp_coverage"`
	ConfigRevision string    `json:"config_revision,omitempty"`
	SentAt         time.Time `json:"sent_at"`
}

func New(cfg config.Config) (*Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Orchestrator.CAFile != "" {
		pem, err := os.ReadFile(cfg.Orchestrator.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read orchestrator CA: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("orchestrator CA contains no certificates")
		}
		tlsConfig.RootCAs = pool
	}
	if cfg.Orchestrator.ClientCertificate != "" {
		cert, err := tls.LoadX509KeyPair(cfg.Orchestrator.ClientCertificate, cfg.Orchestrator.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load orchestrator client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	return &Client{
		baseURL: strings.TrimRight(cfg.Orchestrator.URL, "/"),
		agentID: cfg.Agent.ID, token: cfg.Orchestrator.Token,
		http: outbound.Client(tlsConfig, 15*time.Second),
	}, nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) SendEvents(ctx context.Context, pending []events.Pending) error {
	items := make([]events.Event, len(pending))
	for i := range pending {
		items[i] = pending[i].Event
	}
	return c.post(ctx, "events", items)
}

func (c *Client) Heartbeat(ctx context.Context, version, revision string, serviceCount int, coverage, icmp string) error {
	body := Heartbeat{AgentID: c.agentID, Version: version, OS: runtime.GOOS, Architecture: runtime.GOARCH, ServiceCount: serviceCount, ConfigRevision: revision, ScanCoverage: coverage, ICMPCoverage: icmp, SentAt: time.Now().UTC()}
	return c.post(ctx, "heartbeat", body)
}

func (c *Client) Configuration(ctx context.Context, etag string) ([]byte, string, bool, error) {
	resp, err := c.request(ctx, http.MethodGet, "configuration", nil, etag)
	if err != nil {
		return nil, etag, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		return nil, etag, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, etag, false, fmt.Errorf("configuration returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, config.MaxRemoteBytes+1))
	if err != nil {
		return nil, etag, false, err
	}
	if len(body) > config.MaxRemoteBytes || !json.Valid(body) {
		return nil, etag, false, fmt.Errorf("invalid or oversized configuration response")
	}
	return body, resp.Header.Get("ETag"), true, nil
}

func (c *Client) post(ctx context.Context, action string, input any) error {
	data, err := json.Marshal(input)
	if err != nil {
		return err
	}
	resp, err := c.request(ctx, http.MethodPost, action, bytes.NewReader(data), "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s returned HTTP %d", action, resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

func (c *Client) request(ctx context.Context, method, action string, body io.Reader, etag string) (*http.Response, error) {
	path := "/v1/agents/" + url.PathEscape(c.agentID) + "/" + action
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "canary-agent/"+runtime.GOOS)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	return c.http.Do(req)
}

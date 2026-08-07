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
	transport := &http.Transport{TLSClientConfig: tlsConfig, Proxy: http.ProxyFromEnvironment, MaxIdleConns: 4, IdleConnTimeout: 60 * time.Second}
	return &Client{baseURL: strings.TrimRight(cfg.Orchestrator.URL, "/"), agentID: cfg.Agent.ID, token: cfg.Orchestrator.Token, http: &http.Client{Transport: transport, Timeout: 15 * time.Second}}, nil
}

func (c *Client) SendEvents(ctx context.Context, pending []events.Pending) error {
	items := make([]events.Event, len(pending))
	for i := range pending {
		items[i] = pending[i].Event
	}
	return c.jsonRequest(ctx, http.MethodPost, c.agentPath("events"), items, nil, "")
}

func (c *Client) Heartbeat(ctx context.Context, version, revision string, serviceCount int) error {
	body := Heartbeat{AgentID: c.agentID, Version: version, OS: runtime.GOOS, Architecture: runtime.GOARCH, ServiceCount: serviceCount, ConfigRevision: revision, SentAt: time.Now().UTC()}
	return c.jsonRequest(ctx, http.MethodPost, c.agentPath("heartbeat"), body, nil, "")
}

func (c *Client) Configuration(ctx context.Context, etag string) ([]byte, string, bool, error) {
	var body json.RawMessage
	responseETag := ""
	err := c.jsonRequest(ctx, http.MethodGet, c.agentPath("configuration"), nil, &body, etag, func(resp *http.Response) { responseETag = resp.Header.Get("ETag") })
	if err == errNotModified {
		return nil, etag, false, nil
	}
	if err != nil {
		return nil, etag, false, err
	}
	return body, responseETag, true, nil
}

var errNotModified = fmt.Errorf("not modified")

func (c *Client) jsonRequest(ctx context.Context, method, path string, input any, output any, etag string, hooks ...func(*http.Response)) error {
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "canary-agent/"+runtime.GOOS)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	for _, hook := range hooks {
		hook(resp)
	}
	if resp.StatusCode == http.StatusNotModified {
		return errNotModified
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("orchestrator returned %s: %s", resp.Status, strings.TrimSpace(string(message)))
	}
	if output != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(output); err != nil {
			return fmt.Errorf("decode orchestrator response: %w", err)
		}
	}
	return nil
}

func (c *Client) agentPath(action string) string {
	return "/v1/agents/" + url.PathEscape(c.agentID) + "/" + action
}

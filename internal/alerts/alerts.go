package alerts

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/alerttemplate"
	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
	"github.com/open-canary-platform/canary/internal/outbound"
	"github.com/open-canary-platform/canary/internal/storage"
)

type Manager struct {
	config       config.AlertsConfig
	logger       *slog.Logger
	file         *os.File
	fileMu       sync.Mutex
	console      *alerttemplate.Renderer
	fileTemplate *alerttemplate.Renderer
	webhooks     []*webhook
	wg           sync.WaitGroup
}

type webhook struct {
	config    config.WebhookAlertConfig
	spool     *events.Spool
	client    *http.Client
	logger    *slog.Logger
	body      *alerttemplate.Renderer
	headers   map[string]*alerttemplate.Renderer
	variables map[string]string
}

func New(cfg config.AlertsConfig, dataDir string, maxSpoolEvents int, logger *slog.Logger) (*Manager, error) {
	m := &Manager{config: cfg, logger: logger}
	var err error
	m.console, err = alerttemplate.Compile("alerts.console", cfg.Console.Template, alerttemplate.DefaultConsole)
	if err != nil {
		return nil, err
	}
	m.fileTemplate, err = alerttemplate.Compile("alerts.file", cfg.File.Template, alerttemplate.DefaultJSON)
	if err != nil {
		return nil, err
	}
	for _, webhookConfig := range cfg.Webhooks {
		if !webhookConfig.IsEnabled() {
			continue
		}
		queueDir := storage.Scope(filepath.Join(dataDir, "webhooks"), webhookConfig.ID, webhookConfig.URL)
		if err := os.MkdirAll(filepath.Join(queueDir, "events"), 0o700); err != nil {
			return nil, fmt.Errorf("create webhook queue %q: %w", webhookConfig.ID, err)
		}
		body, err := alerttemplate.Compile("webhook "+webhookConfig.ID+" body", webhookConfig.BodyTemplate, alerttemplate.DefaultJSON)
		if err != nil {
			return nil, err
		}
		headers := make(map[string]*alerttemplate.Renderer, len(webhookConfig.Headers))
		for name, source := range webhookConfig.Headers {
			headers[name], err = alerttemplate.Compile("webhook "+webhookConfig.ID+" header "+name, source, source)
			if err != nil {
				return nil, err
			}
		}
		m.webhooks = append(m.webhooks, &webhook{
			config: webhookConfig, spool: events.NewSpool(queueDir, maxSpoolEvents),
			client: outbound.Client(nil, 10*time.Second), logger: logger,
			body: body, headers: headers, variables: cfg.Variables,
		})
	}
	if cfg.File.IsEnabled() {
		file, err := os.OpenFile(cfg.File.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open alert file: %w", err)
		}
		m.file = file
	}
	return m, nil
}

func (m *Manager) Start(ctx context.Context) {
	for _, destination := range m.webhooks {
		m.wg.Add(1)
		go func(w *webhook) { defer m.wg.Done(); w.run(ctx) }(destination)
	}
}

func (m *Manager) Notify(event events.Event) {
	events.Normalize(&event)
	view := alerttemplate.FromEvent(event, m.config.Variables)
	if m.config.Console.IsEnabled() && matches(m.config.Console.Filter, event) {
		message, err := m.console.Render(view)
		if err != nil {
			m.logger.Error("render console alert", "error", err)
		} else if event.Action == "port_scan" {
			m.logger.Error(message, "severity", "high")
		} else {
			m.logger.Warn(message)
		}
	}
	if m.file != nil && matches(m.config.File.Filter, event) {
		rendered, err := m.fileTemplate.Render(view)
		if err != nil {
			m.logger.Error("render file alert", "error", err)
		} else if err := m.writeFile(rendered); err != nil {
			m.logger.Error("write standalone alert", "error", err)
		}
	}
	for _, destination := range m.webhooks {
		if matches(destination.config.Filter, event) {
			if err := destination.spool.Put(event); err != nil {
				m.logger.Error("queue webhook alert", "webhook", destination.config.ID, "error", err)
			}
		}
	}
}

func (m *Manager) Close() error {
	m.wg.Wait()
	for _, w := range m.webhooks {
		w.client.CloseIdleConnections()
	}
	m.fileMu.Lock()
	defer m.fileMu.Unlock()
	if m.file != nil {
		return m.file.Close()
	}
	return nil
}

func (m *Manager) writeFile(rendered string) error {
	m.fileMu.Lock()
	defer m.fileMu.Unlock()
	if _, err := m.file.WriteString(rendered + "\n"); err != nil {
		return err
	}
	return m.file.Sync()
}

func (w *webhook) run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	w.flush(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.flush(ctx)
		}
	}
}

func (w *webhook) flush(ctx context.Context) {
	pending, err := w.spool.List(50)
	if err != nil {
		w.logger.Error("read webhook queue", "webhook", w.config.ID, "error", err)
		return
	}
	for _, item := range pending {
		if ctx.Err() != nil {
			return
		}
		req, err := w.request(ctx, item.Event)
		if err != nil {
			if moveErr := w.spool.Quarantine(item); moveErr != nil {
				w.logger.Error("quarantine webhook event", "webhook", w.config.ID, "error", moveErr)
				return
			}
			w.logger.Error("quarantined unrenderable webhook event", "webhook", w.config.ID, "event_id", item.Event.ID, "error", err)
			continue
		}
		if err := w.send(req); err != nil {
			if ctx.Err() == nil {
				w.logger.Warn("webhook delivery failed", "webhook", w.config.ID, "error", err)
			}
			return
		}
		if err := w.spool.Remove([]events.Pending{item}); err != nil {
			w.logger.Error("acknowledge webhook alert", "webhook", w.config.ID, "error", err)
			return
		}
	}
}

func (w *webhook) request(ctx context.Context, event events.Event) (*http.Request, error) {
	view := alerttemplate.FromEvent(event, w.variables)
	body, err := w.body.Render(view)
	if err != nil {
		return nil, fmt.Errorf("render body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.config.URL, strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("invalid webhook request")
	}
	contentType := w.config.ContentType
	if contentType == "" {
		contentType = "application/json"
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "canary-agent")
	for key, renderer := range w.headers {
		value, err := renderer.Render(view)
		if err != nil || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("invalid rendered header %s", key)
		}
		req.Header.Set(key, value)
	}
	return req, nil
}

func (w *webhook) send(req *http.Request) error {
	resp, err := w.client.Do(req)
	if err != nil {
		// Webhook URLs often contain a secret in the path or query.
		if e, ok := err.(*url.Error); ok {
			return e.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("endpoint returned HTTP %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

func matches(filter config.AlertFilter, event events.Event) bool {
	return containsOrEmpty(filter.Services, event.ServiceID) && containsOrEmpty(filter.Protocols, event.Service) && containsOrEmpty(filter.Actions, event.Action)
}

func containsOrEmpty(values []string, value string) bool {
	if len(values) == 0 {
		return true
	}
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

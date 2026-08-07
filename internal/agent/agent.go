package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/alerts"
	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
	"github.com/open-canary-platform/canary/internal/orchestrator"
	"github.com/open-canary-platform/canary/internal/service"
)

type Agent struct {
	logger   *slog.Logger
	spool    *events.Spool
	client   *orchestrator.Client
	manager  *service.Manager
	alerts   *alerts.Manager
	config   config.Config
	version  string
	revision string
	etag     string
	mu       sync.RWMutex
	control  sync.WaitGroup
}

func New(cfg config.Config, version string, logger *slog.Logger) (*Agent, error) {
	if err := cfg.Prepare(); err != nil {
		return nil, err
	}
	a := &Agent{logger: logger, config: cfg, version: version, spool: events.NewSpool(cfg.Agent.DataDir, cfg.Agent.MaxSpoolEvents)}
	a.loadPersistedRemote()
	alertManager, err := alerts.New(a.config.Alerts, a.config.Agent.DataDir, a.config.Agent.MaxSpoolEvents, logger)
	if err != nil {
		return nil, err
	}
	a.alerts = alertManager
	a.manager = service.NewManagerWithLimit(a.config.Agent.ID, a.config.Agent.CaptureBytes, a.config.Agent.MaxConnections, logger, a.record)
	if a.config.Orchestrator.URL != "" {
		client, err := orchestrator.New(a.config)
		if err != nil {
			_ = a.alerts.Close()
			return nil, err
		}
		a.client = client
	}
	return a, nil
}

func (a *Agent) Run(ctx context.Context) error {
	alertCtx, stopAlerts := context.WithCancel(context.Background())
	a.alerts.Start(alertCtx)
	a.mu.RLock()
	services := a.config.ActiveServices()
	a.mu.RUnlock()
	if err := a.manager.Start(services); err != nil {
		stopAlerts()
		_ = a.alerts.Close()
		return err
	}
	a.logger.Info("agent started", "id", a.config.Agent.ID, "services", len(services), "standalone", a.client == nil)
	if a.client != nil {
		a.control.Add(1)
		go func() { defer a.control.Done(); a.controlLoop(ctx) }()
	}
	<-ctx.Done()
	a.control.Wait()
	shutdown, cancel := context.WithTimeout(context.Background(), a.config.Agent.ShutdownTimeout)
	defer cancel()
	err := a.manager.Stop(shutdown)
	stopAlerts()
	if alertErr := a.alerts.Close(); err == nil {
		err = alertErr
	}
	return err
}

func (a *Agent) record(event events.Event) {
	events.Normalize(&event)
	if err := a.spool.Put(event); err != nil {
		a.logger.Error("failed to persist alert", "service", event.ServiceID, "error", err)
	}
	a.alerts.Notify(event)
}

func (a *Agent) controlLoop(ctx context.Context) {
	a.mu.RLock()
	heartbeatEvery := a.config.Orchestrator.HeartbeatInterval
	pollEvery := a.config.Orchestrator.ConfigPollInterval
	a.mu.RUnlock()
	heartbeat := time.NewTicker(heartbeatEvery)
	poll := time.NewTicker(pollEvery)
	flush := time.NewTicker(2 * time.Second)
	defer heartbeat.Stop()
	defer poll.Stop()
	defer flush.Stop()
	a.sendHeartbeat(ctx)
	a.pollConfiguration(ctx)
	for {
		select {
		case <-ctx.Done():
			a.flush(ctx)
			return
		case <-flush.C:
			a.flush(ctx)
		case <-heartbeat.C:
			a.sendHeartbeat(ctx)
		case <-poll.C:
			a.pollConfiguration(ctx)
		}
	}
}

func (a *Agent) flush(ctx context.Context) {
	pending, err := a.spool.List(100)
	if err != nil {
		a.logger.Error("read event spool", "error", err)
		return
	}
	if len(pending) == 0 {
		return
	}
	if err := a.client.SendEvents(ctx, pending); err != nil {
		a.logger.Warn("event delivery failed", "count", len(pending), "error", err)
		return
	}
	if err := a.spool.Remove(pending); err != nil {
		a.logger.Error("remove delivered events", "error", err)
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	a.mu.RLock()
	revision, count := a.revision, len(a.config.ActiveServices())
	a.mu.RUnlock()
	if err := a.client.Heartbeat(ctx, a.version, revision, count); err != nil {
		a.logger.Warn("heartbeat failed", "error", err)
	}
}

func (a *Agent) pollConfiguration(ctx context.Context) {
	a.mu.RLock()
	etag, current := a.etag, a.config
	a.mu.RUnlock()
	body, nextETag, changed, err := a.client.Configuration(ctx, etag)
	if err != nil {
		a.logger.Warn("configuration poll failed", "error", err)
		return
	}
	if !changed {
		return
	}
	next, revision, err := config.ParseRemote(body, current)
	if err != nil {
		a.logger.Error("remote configuration rejected", "error", err)
		return
	}
	if err := a.replaceServices(ctx, current, next); err != nil {
		a.logger.Error("remote configuration apply failed", "revision", revision, "error", err)
		return
	}
	a.mu.Lock()
	a.config, a.revision, a.etag = next, revision, nextETag
	a.mu.Unlock()
	if err := a.persistRemote(body); err != nil {
		a.logger.Error("persist remote configuration", "error", err)
	}
	a.logger.Info("remote configuration applied", "revision", revision, "services", len(next.ActiveServices()))
}

func (a *Agent) replaceServices(ctx context.Context, old, next config.Config) error {
	timeout, cancel := context.WithTimeout(ctx, old.Agent.ShutdownTimeout)
	defer cancel()
	if err := a.manager.Stop(timeout); err != nil {
		return fmt.Errorf("stop current services: %w", err)
	}
	replacement := service.NewManagerWithLimit(next.Agent.ID, next.Agent.CaptureBytes, next.Agent.MaxConnections, a.logger, a.record)
	if err := replacement.Start(next.ActiveServices()); err != nil {
		rollback := service.NewManagerWithLimit(old.Agent.ID, old.Agent.CaptureBytes, old.Agent.MaxConnections, a.logger, a.record)
		if rollbackErr := rollback.Start(old.ActiveServices()); rollbackErr != nil {
			return fmt.Errorf("start replacement: %v; rollback failed: %w", err, rollbackErr)
		}
		a.manager = rollback
		return err
	}
	a.manager = replacement
	return nil
}

func (a *Agent) persistRemote(body []byte) error {
	path := filepath.Join(a.config.Agent.DataDir, "configuration.remote.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *Agent) loadPersistedRemote() {
	path := filepath.Join(a.config.Agent.DataDir, "configuration.remote.json")
	body, err := os.ReadFile(path)
	if err != nil {
		return
	}
	next, revision, err := config.ParseRemote(body, a.config)
	if err != nil {
		a.logger.Warn("ignoring invalid persisted configuration", "error", err)
		return
	}
	a.config, a.revision = next, revision
}

func (a *Agent) Status() []byte {
	a.mu.RLock()
	defer a.mu.RUnlock()
	b, _ := json.Marshal(map[string]any{"agent_id": a.config.Agent.ID, "revision": a.revision, "services": len(a.config.ActiveServices())})
	return b
}

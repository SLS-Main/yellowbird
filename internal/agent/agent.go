package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/alerts"
	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
	"github.com/open-canary-platform/canary/internal/orchestrator"
	"github.com/open-canary-platform/canary/internal/scan"
	"github.com/open-canary-platform/canary/internal/service"
	"github.com/open-canary-platform/canary/internal/storage"
)

type Agent struct {
	logger    *slog.Logger
	bootstrap config.Config
	version   string
	alerts    *alerts.Manager
	client    *orchestrator.Client
	spool     *events.Spool
	cachePath string
	failed    chan error
	scans     *scan.Detector

	// Only the configuration worker changes listeners. Heartbeats and
	// Status read the published snapshot without waiting for network I/O.
	manager  *service.Manager
	etag     string
	mu       sync.RWMutex
	current  config.Config
	revision string
}

func New(cfg config.Config, version string, logger *slog.Logger) (*Agent, error) {
	if err := cfg.Prepare(); err != nil {
		return nil, err
	}
	a := &Agent{
		logger: logger, bootstrap: cfg, current: cfg, version: version,
		failed: make(chan error, 1),
		scans:  scan.New(cfg.Agent.ID),
	}
	if cfg.Orchestrator.URL != "" {
		client, err := orchestrator.New(cfg)
		if err != nil {
			return nil, err
		}
		a.client = client
		dir := storage.Scope(filepath.Join(cfg.Agent.DataDir, "managed"), cfg.Agent.ID, strings.TrimRight(cfg.Orchestrator.URL, "/"))
		if err := os.MkdirAll(filepath.Join(dir, "events"), 0o700); err != nil {
			return nil, fmt.Errorf("create managed state: %w", err)
		}
		a.spool = events.NewSpool(dir, cfg.Agent.MaxSpoolEvents)
		a.cachePath = filepath.Join(dir, "configuration.remote.json")
	}
	var err error
	a.alerts, err = alerts.New(cfg.Alerts, cfg.Agent.DataDir, cfg.Agent.MaxSpoolEvents, logger)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Agent) Run(parent context.Context) (err error) {
	ctx, cancel := context.WithCancel(parent)
	defer func() {
		cancel()
		if a.client != nil {
			a.client.Close()
		}
		err = errors.Join(err, a.alerts.Close())
	}()
	stopScans := a.scans.Start(ctx, a.logger, a.record)
	defer stopScans()
	if a.client != nil {
		if err := a.restore(ctx); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.logger.Warn("cached configuration unavailable; using bootstrap", "error", err)
		}
	}
	if a.manager == nil {
		if err := a.apply(ctx, a.bootstrap, "", nil); err != nil {
			return err
		}
	}
	a.alerts.Start(ctx)
	a.logger.Info("agent started", "id", a.bootstrap.Agent.ID, "services", len(a.current.ActiveServices()), "standalone", a.client == nil, "scan_coverage", a.scans.Coverage(), "icmp_coverage", a.scans.ICMPCoverage())

	var workers sync.WaitGroup
	if a.client != nil {
		schedule := func(interval time.Duration, task func(context.Context)) {
			workers.Add(1)
			go func() {
				defer workers.Done()
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for ctx.Err() == nil {
					task(ctx)
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
					}
				}
			}()
		}
		schedule(a.bootstrap.Orchestrator.HeartbeatInterval, a.sendHeartbeat)
		schedule(a.bootstrap.Orchestrator.ConfigPollInterval, a.pollConfiguration)
		schedule(2*time.Second, a.flush)
	}
	select {
	case <-ctx.Done():
	case err = <-a.failed:
		// Stop claiming health after a listener dies. systemd can restart us.
	}
	cancel()
	workers.Wait()
	shutdown, stop := context.WithTimeout(context.Background(), a.bootstrap.Agent.ShutdownTimeout)
	defer stop()
	return errors.Join(err, a.manager.Stop(shutdown))
}

func (a *Agent) fail(err error) {
	select {
	case a.failed <- err:
	default:
	}
}

func (a *Agent) record(event events.Event) {
	if a.scans.Repeated(event) {
		return
	}
	events.Normalize(&event)
	if a.spool != nil {
		if err := a.spool.Put(event); err != nil {
			a.logger.Error("failed to persist alert", "service", event.ServiceID, "error", err)
		}
	}
	a.alerts.Notify(event)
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
		if ctx.Err() == nil {
			a.logger.Warn("event delivery failed", "count", len(pending), "error", err)
		}
		return
	}
	if err := a.spool.Remove(pending); err != nil {
		a.logger.Error("remove delivered events", "error", err)
	}
}

func (a *Agent) snapshot() (string, int) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.revision, len(a.current.ActiveServices())
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	revision, count := a.snapshot()
	if err := a.client.Heartbeat(ctx, a.version, revision, count, a.scans.Coverage(), a.scans.ICMPCoverage()); err != nil && ctx.Err() == nil {
		a.logger.Warn("heartbeat failed", "error", err)
	}
}

func (a *Agent) pollConfiguration(ctx context.Context) {
	body, etag, changed, err := a.client.Configuration(ctx, a.etag)
	if err != nil {
		if ctx.Err() == nil {
			a.logger.Warn("configuration poll failed", "error", err)
		}
		return
	}
	if !changed {
		return
	}
	next, revision, err := config.ParseRemote(body, a.bootstrap)
	if err == nil {
		err = a.apply(ctx, next, revision, body)
	}
	if err != nil {
		a.logger.Error("remote configuration rejected", "error", err)
		return
	}
	a.etag = etag
}

func (a *Agent) restore(ctx context.Context) error {
	body, err := os.ReadFile(a.cachePath)
	if err != nil {
		return err
	}
	next, revision, err := config.ParseRemote(body, a.bootstrap)
	if err != nil {
		return err
	}
	return a.apply(ctx, next, revision, nil)
}

// apply performs all fallible preparation before retiring any listeners.
// A nil body means startup from local or already-persisted configuration.
func (a *Agent) apply(ctx context.Context, next config.Config, revision string, body []byte) error {
	// ICMP policy changes do not require replacing TCP listeners or draining
	// active file transfers.
	previous := a.current
	previous.ICMP = next.ICMP
	changed := a.manager == nil || !reflect.DeepEqual(next, previous)
	if !changed && revision == a.revision && reflect.DeepEqual(next.ICMP, a.current.ICMP) {
		return nil
	}
	var staged *service.Manager
	if changed {
		var err error
		staged, err = service.Prepare(ctx, next, a.manager, a.record, a.fail)
		if err != nil {
			return err
		}
	}
	err := ctx.Err()
	if err == nil && body != nil {
		err = storage.Write(a.cachePath, body)
	}
	if err != nil {
		if staged != nil {
			staged.Discard()
		}
		return err
	}
	// Wait for the first managed policy before observing host-wide ICMP.
	if a.client == nil || revision != "" {
		a.scans.ConfigureICMP(ctx, a.logger, next.ICMP)
	}
	if staged != nil {
		old := a.manager
		a.manager = staged
		for _, e := range staged.Monitor(a.scans, next) {
			a.record(e)
		}
		staged.Start()
		if old != nil {
			drain, cancel := context.WithTimeout(ctx, a.bootstrap.Agent.ShutdownTimeout)
			defer cancel()
			if err := old.Stop(drain); err != nil {
				a.logger.Warn("forced previous listeners closed", "error", err)
			}
		}
	}
	a.mu.Lock()
	a.current, a.revision = next, revision
	a.mu.Unlock()
	a.logger.Info("configuration active", "revision", revision, "services", len(next.ActiveServices()))
	return nil
}

func (a *Agent) Status() []byte {
	revision, count := a.snapshot()
	b, _ := json.Marshal(map[string]any{"agent_id": a.bootstrap.Agent.ID, "revision": revision, "services": count, "scan_coverage": a.scans.Coverage(), "icmp_coverage": a.scans.ICMPCoverage()})
	return b
}

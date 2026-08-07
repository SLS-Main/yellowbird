package service

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

type Sink func(events.Event)

type runner interface {
	Start() error
	Stop(context.Context) error
}

type Manager struct {
	logger       *slog.Logger
	sink         Sink
	agentID      string
	captureBytes int
	connections  chan struct{}
	mu           sync.Mutex
	runners      []runner
}

func NewManagerWithLimit(agentID string, captureBytes, maxConnections int, logger *slog.Logger, sink Sink) *Manager {
	return &Manager{agentID: agentID, captureBytes: captureBytes, connections: make(chan struct{}, maxConnections), logger: logger, sink: sink}
}

func (m *Manager) Start(services []config.ServiceConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	started := make([]runner, 0, len(services))
	for _, cfg := range services {
		base := listenerBase{config: cfg, agentID: m.agentID, captureBytes: m.captureBytes, connections: m.connections, logger: m.logger, sink: m.sink}
		var r runner
		if cfg.Type == "http" || cfg.Type == "https" {
			r = newHTTP(base)
		} else {
			r = newTCP(base)
		}
		if err := r.Start(); err != nil {
			for _, active := range started {
				_ = active.Stop(context.Background())
			}
			return fmt.Errorf("start service %q: %w", cfg.ID, err)
		}
		started = append(started, r)
		m.logger.Info("service listening", "id", cfg.ID, "type", cfg.Type, "address", cfg.Listen)
	}
	m.runners = started
	return nil
}

func (m *Manager) Stop(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var first error
	for _, r := range m.runners {
		if err := r.Stop(ctx); err != nil && first == nil {
			first = err
		}
	}
	m.runners = nil
	return first
}

type listenerBase struct {
	config       config.ServiceConfig
	agentID      string
	captureBytes int
	logger       *slog.Logger
	sink         Sink
	connections  chan struct{}
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: conn, release: func() { <-l.slots }}, nil
		default:
			_ = conn.Close()
		}
	}
}

type limitedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

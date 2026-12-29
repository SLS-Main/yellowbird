package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
	"github.com/open-canary-platform/canary/internal/scan"
)

type Sink func(events.Event)

type runner interface {
	start(net.Listener)
	Stop(context.Context) error
}

type listenerBase struct {
	config       config.ServiceConfig
	agentID      string
	captureBytes int
	sink         Sink
	fail         func(error)
}

func (l listenerBase) eventMetadata() map[string]string {
	m := cloneMap(l.config.Metadata)
	if l.config.Hostname != "" {
		m["decoy_hostname"] = l.config.Hostname
	}
	if l.config.Type == "smb" && len(l.config.Files) > 0 {
		m["decoy_share"] = l.config.Share
		if m["decoy_share"] == "" {
			m["decoy_share"] = "Public"
		}
	}
	return m
}

type binding struct {
	raw      *net.TCPListener
	limited  *limitedListener
	listener net.Listener
	runner   runner
}

// A Manager owns one generation of sockets. The agent serializes Prepare,
// Start and Stop; only the protocol handlers run concurrently.
type Manager struct {
	bindings map[string]binding
}

// Prepare reserves every socket and loads all TLS material before starting
// any handler. A rejected update leaves the previous generation untouched.
func Prepare(ctx context.Context, cfg config.Config, previous *Manager, sink Sink, fail func(error)) (*Manager, error) {
	m := &Manager{bindings: make(map[string]binding)}
	slots := make(chan struct{}, cfg.Agent.MaxConnections)
	for _, s := range cfg.ActiveServices() {
		base := listenerBase{s, cfg.Agent.ID, cfg.Agent.CaptureBytes, sink, fail}
		b, err := prepareBinding(ctx, base, previous, slots)
		if err != nil {
			m.Discard()
			return nil, fmt.Errorf("prepare service %q: %w", s.ID, err)
		}
		m.bindings[s.Listen] = b
	}
	return m, nil
}

func prepareBinding(ctx context.Context, base listenerBase, previous *Manager, slots chan struct{}) (binding, error) {
	s := base.config
	raw, err := reserve(ctx, s.Listen, previous)
	if err != nil {
		return binding{}, err
	}
	limited := &limitedListener{Listener: raw, slots: slots}
	b := binding{raw: raw, limited: limited, listener: limited}
	switch s.Type {
	case "http", "https":
		if s.Type == "https" {
			name := s.TLSName
			if name == "" {
				name = s.Hostname
			}
			cert, err := certificate(s.Certificate, s.PrivateKey, name)
			if err != nil {
				raw.Close()
				return binding{}, fmt.Errorf("load TLS certificate: %w", err)
			}
			b.listener = tls.NewListener(b.listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		}
		b.runner = &httpListener{listenerBase: base}
	default:
		b.runner = newTCP(base)
	}
	return b, nil
}

func reserve(ctx context.Context, addr string, previous *Manager) (*net.TCPListener, error) {
	if previous != nil {
		if old, ok := previous.bindings[addr]; ok {
			// Independent descriptor for the same listening socket. Closing
			// either generation cannot release the port under the other.
			f, err := old.raw.File()
			if err != nil {
				return nil, err
			}
			defer f.Close()
			ln, err := net.FileListener(f)
			if err != nil {
				return nil, err
			}
			return ln.(*net.TCPListener), nil
		}
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return ln.(*net.TCPListener), nil
}

// Discard releases a prepared generation that has never been started.
func (m *Manager) Discard() {
	for _, b := range m.bindings {
		_ = b.raw.Close()
	}
}

// Monitor installs the accept hook below TLS and reports the actual bound
// addresses, including resolved hostnames and dual-stack wildcard listeners.
func (m *Manager) Monitor(d *scan.Detector, cfg config.Config) []events.Event {
	var targets []scan.Target
	for _, s := range cfg.ActiveServices() {
		b := m.bindings[s.Listen]
		b.limited.observe = d.Accepted
		addr := b.raw.Addr().(*net.TCPAddr).AddrPort()
		targets = append(targets, scan.Target{Address: netip.AddrPortFrom(addr.Addr().Unmap().WithZone(""), addr.Port()), Protocol: s.Type, ID: s.ID, Hostname: s.Hostname})
	}
	return d.Configure(targets)
}

func (m *Manager) Start() {
	for _, b := range m.bindings {
		b.runner.start(b.listener)
	}
}

func (m *Manager) Stop(ctx context.Context) error {
	results := make(chan error, len(m.bindings))
	for _, b := range m.bindings {
		go func() { results <- b.runner.Stop(ctx) }()
	}
	var err error
	for range m.bindings {
		err = errors.Join(err, <-results)
	}
	return err
}

type limitedListener struct {
	net.Listener
	slots   chan struct{}
	observe func(netip.AddrPort, netip.AddrPort)
}

func (l limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.observe != nil {
			l.observe(conn.RemoteAddr().(*net.TCPAddr).AddrPort(), conn.LocalAddr().(*net.TCPAddr).AddrPort())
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

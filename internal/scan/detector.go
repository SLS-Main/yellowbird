// Package scan correlates ICMP requests, inbound SYNs and accepted TCP connections.
package scan

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

const (
	window     = 10 * time.Second
	settle     = 2 * time.Second
	grace      = 3 * time.Second
	cooldown   = time.Minute
	maxSources = 4096
	maxPorts   = 64
)

type Target struct {
	Address                netip.AddrPort
	ID, Protocol, Hostname string
}

type pair struct{ source, destination netip.Addr }

type hit struct {
	target                                   Target
	remote                                   netip.AddrPort
	at                                       time.Time
	connected, pending, reported, connection bool
}

type burst struct {
	ping               time.Time
	ports              map[uint16]*hit
	first, last, until time.Time
}

type Detector struct {
	icmpMonitor
	mu       sync.Mutex
	agent    string
	targets  map[netip.AddrPort]Target
	sources  map[pair]*burst
	ip4, ip6 bool
}

func New(agent string) *Detector {
	return &Detector{agent: agent, sources: make(map[pair]*burst)}
}

// Replace the monitored endpoints only after the new listener set is ready.
func (d *Detector) Configure(targets []Target) []events.Event {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := make(map[netip.AddrPort]Target, len(targets))
	for _, t := range targets {
		next[t.Address] = t
	}
	if maps.Equal(next, d.targets) {
		return nil
	}
	out := d.collectLocked(time.Now(), true)
	d.targets = next
	clear(d.sources)
	return out
}

func (d *Detector) Coverage() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.ip4 && d.ip6:
		return "syn"
	case d.ip4:
		return "syn4"
	case d.ip6:
		return "syn6"
	default:
		return "connect"
	}
}

func (d *Detector) Accepted(src, dst netip.AddrPort) {
	d.observe(src, dst, true, time.Now())
}

func address(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

func (d *Detector) observe(src, dst netip.AddrPort, accepted bool, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := pair{address(src.Addr()), address(dst.Addr())}
	port := dst.Port()
	target, ok := d.targets[netip.AddrPortFrom(key.destination, port)]
	if !ok {
		any := netip.IPv6Unspecified()
		if key.destination.Is4() {
			any = netip.IPv4Unspecified()
		}
		target, ok = d.targets[netip.AddrPortFrom(any, port)]
		// A wildcard Go TCP listener can cover both address families.
		if !ok && key.destination.Is4() {
			target, ok = d.targets[netip.AddrPortFrom(netip.IPv6Unspecified(), port)]
		}
		if !ok {
			return
		}
	}
	b := d.sources[key]
	if b == nil || (!b.until.IsZero() && !now.Before(b.until)) {
		if b == nil && len(d.sources) >= maxSources {
			return
		}
		b = &burst{ports: make(map[uint16]*hit), first: now}
		d.sources[key] = b
	}
	if !b.until.IsZero() {
		return
	}
	// Concurrent socket callbacks can enter the mutex out of timestamp order.
	if now.Before(b.last) {
		now = b.last
	}
	if now.Before(b.first) {
		now = b.first
	}
	if len(b.ports) == 1 && now.Sub(b.first) > window {
		clear(b.ports)
		b.first = now
	}
	if len(b.ports) > 1 && now.Sub(b.first) > window {
		return
	}
	if h := b.ports[port]; h != nil {
		// A retransmission, a second connection, or the accept corresponding
		// to a SYN must never count as a second destination port.
		if accepted {
			h.connected = true
			if h.remote.Port() == src.Port() {
				h.pending = false
			}
		}
		if len(b.ports) == 1 && h.remote.Port() != src.Port() {
			// A later SYN from a different source port can itself be a
			// half-open probe, even after an earlier successful connection.
			if !h.pending {
				h.remote, h.at, h.pending = src, now, !accepted
			}
			b.first = now
			b.ping = d.priorPing(key, now)
		}
		return
	}
	if len(b.ports) >= maxPorts {
		return
	}
	b.ports[port] = &hit{target: target, remote: src, at: now, connected: accepted, pending: !accepted}
	if len(b.ports) == 1 {
		b.ping = d.priorPing(key, b.first)
	}
	b.last = now
}

// Keep the first bare connection per port during a scan, and all application
// interactions. A connection carrying an explicitly requested sample is kept.
func (d *Detector) Repeated(e events.Event) bool {
	if e.Action != "connection" || e.Payload != "" {
		return false
	}
	src, err := netip.ParseAddrPort(e.RemoteAddr)
	if err != nil {
		return false
	}
	dst, err := netip.ParseAddrPort(e.LocalAddr)
	if err != nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.sources[pair{address(src.Addr()), address(dst.Addr())}]
	if b == nil {
		return false
	}
	h := b.ports[dst.Port()]
	if h == nil {
		return false
	}
	repeated := h.connection && len(b.ports) > 1
	h.connection = true
	return repeated
}

func (d *Detector) collect(now time.Time, closing bool) []events.Event {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append(d.collectLocked(now, closing), d.collectICMP(now, closing)...)
}

func (d *Detector) collectLocked(now time.Time, closing bool) []events.Event {
	var result []events.Event
	for key, b := range d.sources {
		if !b.until.IsZero() {
			if !now.Before(b.until) {
				delete(d.sources, key)
			}
			continue
		}
		if len(b.ports) == 1 {
			for port, h := range b.ports {
				if h.pending && !h.reported && now.Sub(h.at) >= grace {
					h.reported = true
					meta := map[string]string{}
					if h.target.Hostname != "" {
						meta["decoy_hostname"] = h.target.Hostname
					}
					result = append(result, events.Event{AgentID: d.agent, ServiceID: h.target.ID, Service: h.target.Protocol,
						RemoteAddr: h.remote.String(), LocalAddr: netip.AddrPortFrom(key.destination, port).String(),
						OccurredAt: h.at.UTC(), Action: "syn_probe", Metadata: meta})
				}
			}
			if now.Sub(b.first) > window {
				delete(d.sources, key)
			}
			continue
		}
		if !closing && now.Sub(b.last) < settle && now.Sub(b.first) < window {
			continue
		}
		ports := make([]int, 0, len(b.ports))
		for port := range b.ports {
			ports = append(ports, int(port))
		}
		sort.Ints(ports)
		var numbers, services []string
		accepted := 0
		for _, port := range ports {
			h := b.ports[uint16(port)]
			if h.connected {
				accepted++
			}
			numbers = append(numbers, strconv.Itoa(port))
			services = append(services, h.target.Protocol)
		}
		result = append(result, events.Event{AgentID: d.agent, ServiceID: "tcp", Service: "tcp", Action: "port_scan",
			OccurredAt: b.last.UTC(), RemoteAddr: key.source.String(), LocalAddr: key.destination.String(),
			Metadata: map[string]string{"severity": "high", "scan_ports": strings.Join(numbers, ","),
				"scan_services": strings.Join(services, ","), "scan_duration_ms": strconv.FormatInt(b.last.Sub(b.first).Milliseconds(), 10),
				"scan_connected": strconv.Itoa(accepted)}})
		if !b.ping.IsZero() {
			meta := result[len(result)-1].Metadata
			meta["ping_before_scan_ms"] = strconv.FormatInt(b.first.Sub(b.ping).Milliseconds(), 10)
			meta["reconnaissance"] = "true"
		}
		b.until = now.Add(cooldown)
	}
	return result
}

// Start returns a stop function. Drain outstanding scans after the listeners
// stop, without holding the detector mutex across logging or disk writes.
func (d *Detector) Start(ctx context.Context, logger *slog.Logger, sink func(events.Event)) func() {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	d.capture(ctx, logger, &wg)
	emit := func(closing bool) {
		for _, e := range d.collect(time.Now(), closing) {
			sink(e)
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				emit(false)
			}
		}
	}()
	return func() { cancel(); d.stopICMP(); wg.Wait(); emit(true) }
}

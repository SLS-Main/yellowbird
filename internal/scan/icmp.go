package scan

import (
	"context"
	"log/slog"
	"net/netip"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

type requestKey struct {
	pair
	kind byte
}

type requests struct {
	first, last, seen time.Time
	count             int
}

// Policy changes and shutdown are serialized by the agent. Packet callbacks,
// heartbeat reads and collection share the detector mutex.
type icmpMonitor struct {
	policy       config.ICMPConfig
	trusted      map[netip.Addr]bool
	requests     map[requestKey]*requests
	icmp4, icmp6 bool
	stop         func()
}

func (d *Detector) stopICMP() {
	if d.stop != nil {
		d.stop()
		d.stop = nil
	}
}

func (d *Detector) ConfigureICMP(ctx context.Context, logger *slog.Logger, policy config.ICMPConfig) {
	if reflect.DeepEqual(d.policy, policy) && d.requests != nil {
		return
	}
	d.stopICMP()
	d.mu.Lock()
	d.policy = policy
	d.trusted = make(map[netip.Addr]bool)
	for _, ip := range policy.TrustedIPs {
		d.trusted[address(ip)] = true
	}
	d.requests = make(map[requestKey]*requests)
	for _, b := range d.sources {
		b.ping = time.Time{}
	}
	d.mu.Unlock()
	if !policy.IsEnabled() {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	d.captureICMP(ctx, logger, &wg)
	d.stop = func() { cancel(); wg.Wait() }
}

func (d *Detector) ICMPCoverage() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.requests == nil || !d.policy.IsEnabled():
		return "disabled"
	case d.icmp4 && d.icmp6:
		return "dual"
	case d.icmp4:
		return "ipv4"
	case d.icmp6:
		return "ipv6"
	default:
		return "unavailable"
	}
}

func (d *Detector) request(src, dst netip.Addr, kind byte, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.requests == nil || !d.policy.IsEnabled() || d.trusted[src] {
		return
	}
	k := requestKey{pair{src, dst}, kind}
	r := d.requests[k]
	if r == nil {
		if len(d.requests) >= maxSources {
			return
		}
		r = &requests{first: now}
		d.requests[k] = r
	}
	r.seen = now
	if r.count == 0 && !r.last.IsZero() {
		// Continue tracking the most recent echo for TCP correlation.
		if now.Sub(r.first) < cooldown {
			return
		}
		r.first = now
	}
	if now.Sub(r.first) <= time.Duration(d.policy.WindowSeconds)*time.Second && r.count < 1_000_000_000 {
		r.last = now
		r.count++
	}
}

func (d *Detector) priorPing(key pair, now time.Time) time.Time {
	kind := byte(8)
	if key.source.Is6() {
		kind = 128
	}
	if r := d.requests[requestKey{key, kind}]; r != nil && !now.Before(r.seen) && now.Sub(r.seen) <= time.Minute {
		return r.seen
	}
	return time.Time{}
}

func (d *Detector) collectICMP(now time.Time, closing bool) []events.Event {
	var out []events.Event
	for key, r := range d.requests {
		if r.count > 0 && (closing || now.Sub(r.first) >= time.Duration(d.policy.WindowSeconds)*time.Second) {
			action := "ping"
			if key.kind == 13 || key.kind == 17 {
				action = "icmp_unusual"
			} else if r.count >= d.policy.Threshold {
				action = "icmp_probe"
			}
			duration := r.last.Sub(r.first).Milliseconds()
			out = append(out, events.Event{AgentID: d.agent, ServiceID: "icmp", Service: "icmp", Action: action,
				RemoteAddr: key.source.String(), LocalAddr: key.destination.String(), OccurredAt: r.first.UTC(),
				Metadata: map[string]string{"icmp_type": strconv.Itoa(int(key.kind)), "icmp_count": strconv.Itoa(r.count), "icmp_duration_ms": strconv.FormatInt(duration, 10)}})
			r.count = 0
		}
		if now.Sub(r.seen) >= cooldown {
			delete(d.requests, key)
		}
	}
	return out
}

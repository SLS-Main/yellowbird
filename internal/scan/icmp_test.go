package scan

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
)

func icmpFixture() *Detector {
	d := fixture()
	d.policy = config.ICMPConfig{Threshold: 3, WindowSeconds: 5}
	d.requests = make(map[requestKey]*requests)
	return d
}

func TestICMPGrouping(t *testing.T) {
	d := icmpFixture()
	now := time.Now()
	for i := 0; i < 3; i++ {
		d.request(src.Addr(), web.Addr(), 8, now.Add(time.Duration(i)*time.Second))
	}
	if got := d.collect(now.Add(4*time.Second), false); len(got) != 0 {
		t.Fatal(got)
	}
	got := d.collect(now.Add(5*time.Second), false)
	if len(got) != 1 {
		t.Fatal(got)
	}
	e := got[0]
	if e.Action != "icmp_probe" || e.Service != "icmp" || e.Payload != "" || e.Metadata["icmp_type"] != "8" || e.Metadata["icmp_count"] != "3" || e.Metadata["icmp_duration_ms"] != "2000" || e.RemoteAddr != src.Addr().String() || e.LocalAddr != web.Addr().String() {
		t.Fatal(e)
	}
	d.request(src.Addr(), web.Addr(), 8, now.Add(15*time.Second))
	if got := d.collect(now.Add(20*time.Second), false); len(got) != 0 {
		t.Fatal(got)
	}
	d.request(src.Addr(), web.Addr(), 8, now.Add(time.Minute))
	if got := d.collect(now.Add(65*time.Second), false); len(got) != 1 || got[0].Action != "ping" || got[0].Metadata["icmp_count"] != "1" {
		t.Fatal(got)
	}
	d.collect(now.Add(2*time.Minute), false)
	if len(d.requests) != 0 {
		t.Fatal("expired requests retained")
	}
}

func TestICMPPolicyIsolation(t *testing.T) {
	d := icmpFixture()
	now := time.Now()
	d.trusted = map[netip.Addr]bool{src.Addr(): true}
	d.request(src.Addr(), web.Addr(), 8, now)
	if len(d.requests) != 0 {
		t.Fatal("trusted ping recorded")
	}
	other := netip.MustParseAddr("192.0.2.111")
	for _, kind := range []byte{13, 17} {
		d.request(other, web.Addr(), kind, now)
	}
	got := d.collect(now, true)
	if len(got) != 2 || got[0].Action != "icmp_unusual" || got[1].Action != "icmp_unusual" {
		t.Fatal(got)
	}
	off := false
	d.ConfigureICMP(context.Background(), slog.Default(), config.ICMPConfig{Enabled: &off, Threshold: 3, WindowSeconds: 10})
	d.request(other, web.Addr(), 8, now)
	if d.ICMPCoverage() != "disabled" || len(d.requests) > 0 {
		t.Fatal("disabled monitor retained state")
	}
}

func TestPingScanCorrelation(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		offset time.Duration
		source netip.Addr
		kind   byte
		want   string
	}{
		{-time.Second, src.Addr(), 8, "1000"},
		{-time.Minute - 1, src.Addr(), 8, ""},
		{time.Second, src.Addr(), 8, ""},
		{-time.Second, src.Addr(), 13, ""},
		{-time.Second, netip.MustParseAddr("192.0.2.99"), 8, ""},
	} {
		d := icmpFixture()
		d.request(tc.source, web.Addr(), tc.kind, now.Add(tc.offset))
		d.observe(src, web, true, now)
		d.observe(src, files, true, now.Add(time.Second))
		got := d.collect(now.Add(3*time.Second), false)
		if len(got) < 1 || got[0].Action != "port_scan" || got[0].Metadata["ping_before_scan_ms"] != tc.want || got[0].Metadata["severity"] != "high" {
			t.Fatal(tc, got)
		}
	}
}

package scan

import (
	"net/netip"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

var (
	src   = netip.MustParseAddrPort("192.0.2.10:5555")
	web   = netip.MustParseAddrPort("192.0.2.1:8080")
	files = netip.MustParseAddrPort("192.0.2.1:445")
)

func fixture() *Detector {
	d := New("test")
	d.Configure([]Target{{Address: web, ID: "web", Protocol: "http", Hostname: "www.example.test"},
		{Address: netip.MustParseAddrPort("0.0.0.0:445"), ID: "files", Protocol: "smb"}})
	return d
}

func TestGroupedScan(t *testing.T) {
	d := fixture()
	now := time.Now()
	d.observe(src, web, false, now)
	d.observe(src, web, true, now)
	conn := events.Event{Action: "connection", RemoteAddr: src.String(), LocalAddr: web.String()}
	if d.Repeated(conn) {
		t.Fatal("lost first connection")
	}
	d.observe(src, files, false, now.Add(500*time.Millisecond))
	if !d.Repeated(conn) {
		t.Fatal("duplicate connection during burst")
	}
	conn.Action = "http_request"
	if d.Repeated(conn) {
		t.Fatal("suppressed application event")
	}
	if got := d.collect(now.Add(settle), false); len(got) != 0 {
		t.Fatal(got)
	}
	got := d.collect(now.Add(3*time.Second), false)
	if len(got) != 1 {
		t.Fatal(got)
	}
	e := got[0]
	if e.AgentID != "test" || e.Action != "port_scan" || e.Service != "tcp" || e.RemoteAddr != "192.0.2.10" || e.LocalAddr != "192.0.2.1" || e.Metadata["severity"] != "high" || e.Metadata["scan_ports"] != "445,8080" || e.Metadata["scan_services"] != "smb,http" || e.Metadata["scan_duration_ms"] != "500" || e.Metadata["scan_connected"] != "1" || e.Payload != "" {
		t.Fatal(e)
	}
	d.observe(src, web, false, now.Add(window))
	d.observe(src, files, false, now.Add(window))
	if got := d.collect(now.Add(2*window), false); len(got) != 0 {
		t.Fatal(got)
	}
	now = now.Add(2 * cooldown)
	d.observe(src, web, false, now)
	d.observe(src, files, false, now)
	if got := d.collect(now.Add(grace), false); len(got) != 1 || got[0].Metadata["scan_connected"] != "0" {
		t.Fatal(got)
	}
}

func TestSingleSYNAndAcceptOrdering(t *testing.T) {
	now := time.Now()
	for _, acceptFirst := range []bool{false, true} {
		d := fixture()
		d.observe(src, web, acceptFirst, now)
		d.observe(src, web, !acceptFirst, now)
		if got := d.collect(now.Add(grace), false); len(got) != 0 {
			t.Fatal(got)
		}
	}
	d := fixture()
	d.observe(src, web, false, now)
	d.observe(src, web, false, now.Add(time.Second))
	if got := d.collect(now.Add(time.Second), false); len(got) != 0 {
		t.Fatal(got)
	}
	got := d.collect(now.Add(grace), false)
	if len(got) != 1 || got[0].Action != "syn_probe" || got[0].ServiceID != "web" || got[0].Metadata["decoy_hostname"] != "www.example.test" || got[0].RemoteAddr != src.String() {
		t.Fatal(got)
	}
	if got := d.collect(now.Add(window), false); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestIsolationAndExpiry(t *testing.T) {
	now := time.Now()
	d := fixture()
	d.observe(src, web, true, now)
	d.observe(src, netip.MustParseAddrPort("192.0.2.1:9999"), false, now)
	d.observe(src, netip.MustParseAddrPort("192.0.2.2:445"), true, now)
	d.observe(netip.MustParseAddrPort("192.0.2.11:5555"), files, true, now)
	d.observe(src, files, true, now.Add(window+time.Second))
	if got := d.collect(now.Add(3*window), false); len(got) != 0 || len(d.sources) != 0 {
		t.Fatal(got)
	}
	d.observe(src, web, true, now)
	d.observe(src, files, true, now)
	if got := d.Configure(nil); len(got) != 1 || got[0].Action != "port_scan" {
		t.Fatal(got)
	}
	d.observe(src, files, false, now)
	if len(d.sources) != 0 {
		t.Fatal("retired target still monitored")
	}
}

func TestBoundedState(t *testing.T) {
	d := fixture()
	now := time.Now()
	for i := 0; i < maxSources+5; i++ {
		ip := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		d.observe(netip.AddrPortFrom(ip, 1234), web, true, now)
	}
	if len(d.sources) != maxSources {
		t.Fatal(len(d.sources))
	}
	d.collect(now.Add(window+1), false)
	if len(d.sources) != 0 {
		t.Fatal("state retained")
	}
}

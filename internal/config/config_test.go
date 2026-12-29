package config

import (
	"fmt"
	"testing"
)

func TestBootstrapLimits(t *testing.T) {
	cfg, err := Parse([]byte(`{"agent":{"id":"lab","capture_bytes":0,"max_connections":3}}`))
	if err != nil || cfg.Agent.CaptureBytes != 0 {
		t.Fatalf("capture disabled: %#v %v", cfg.Agent, err)
	}
	for _, extra := range []string{
		``, `,"services":null`, `,"services":[],"capture_bytes":1`,
		`,"services":[],"max_connections":4`, `,"services":[],"max_connections":0`,
		`,"services":[{"id":"web","type":"https","listen":":443","certificate":"cert","private_key":"key"}]`,
		`,"services":[],"agent":{"id":"other"}`,
	} {
		if _, _, err := ParseRemote([]byte(`{"version":1,"revision":"v2"`+extra+`}`), cfg); err == nil {
			t.Errorf("accepted remote fields %s", extra)
		}
	}
	next, _, err := ParseRemote([]byte(`{"version":1,"revision":"v2","services":[],"capture_bytes":0}`), cfg)
	if err != nil || next.Agent.CaptureBytes != 0 || len(next.Services) != 0 {
		t.Fatalf("explicit empty service list: %#v %v", next, err)
	}
}

func TestICMPPolicy(t *testing.T) {
	base, err := Parse([]byte(`{"agent":{"id":"lab"},"icmp":{"enabled":false,"trusted_ips":["192.0.2.1"]}}`))
	if err != nil || base.ICMP.Threshold != 3 || base.ICMP.WindowSeconds != 10 {
		t.Fatal(base.ICMP, err)
	}
	const remote = `{"version":1,"revision":"2","services":[],"icmp":%s}`
	for _, invalid := range []string{`{"threshold":1}`, `{"threshold":1001}`, `{"window_seconds":0}`, `{"window_seconds":61}`, `{"trusted_ips":["host"]}`, `{"trusted_ips":["fe80::1%eth0"]}`} {
		if _, _, err := ParseRemote([]byte(fmt.Sprintf(remote, invalid)), base); err == nil {
			t.Fatal(invalid)
		}
	}
	cfg, _, err := ParseRemote([]byte(fmt.Sprintf(remote, `{"enabled":true,"threshold":5,"window_seconds":4,"trusted_ips":["2001:db8::1"]}`)), base)
	if err != nil || cfg.ICMP.IsEnabled() || base.ICMP.IsEnabled() || cfg.ICMP.Threshold != 5 || cfg.ICMP.WindowSeconds != 4 || len(cfg.ICMP.TrustedIPs) != 2 {
		t.Fatal(cfg.ICMP, err)
	}
}

func TestInvalidEndpointsAndPorts(t *testing.T) {
	for _, endpoint := range []string{"http://localhost", "https://", "https://user:pass@local", "https://host#fragment", "https://host:70000", "https://host?a=b"} {
		body := fmt.Sprintf(`{"agent":{"id":"lab"},"orchestrator":{"url":%q,"token":"abc"}}`, endpoint)
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("accepted orchestrator URL %s", endpoint)
		}
	}
	if _, err := Parse([]byte(`{"agent":{"id":"lab"},"orchestrator":{"url":"https://host"}}`)); err == nil {
		t.Error("accepted unauthenticated control plane")
	}
	for _, port := range []string{"", "0", "http", "-1", "65536"} {
		body := fmt.Sprintf(`{"agent":{"id":"lab"},"services":[{"id":"web","type":"http","listen":":%s"}]}`, port)
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("accepted invalid port %s", port)
		}
	}
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`{"version":1,"agent":{"id":"node-1","data_dir":"/tmp/canary"},"orchestrator":{},"services":[{"id":"ssh","type":"ssh","listen":"127.0.0.1:2222"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agent.CaptureBytes != 512 {
		t.Fatalf("capture bytes = %d", cfg.Agent.CaptureBytes)
	}
	if cfg.Agent.ShutdownTimeout == 0 {
		t.Fatal("shutdown timeout was not defaulted")
	}
}

func TestParseRejectsDuplicateAddress(t *testing.T) {
	_, err := Parse([]byte(`{"version":1,"agent":{"id":"node-1"},"orchestrator":{},"services":[{"id":"one","type":"ssh","listen":"127.0.0.1:22"},{"id":"two","type":"ftp","listen":"127.0.0.1:22"}]}`))
	if err == nil {
		t.Fatal("expected duplicate address error")
	}
}

func TestRemoteCannotReplaceBootstrapIdentity(t *testing.T) {
	base, err := Parse([]byte(`{"version":1,"agent":{"id":"node-1"},"orchestrator":{},"services":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	next, revision, err := ParseRemote([]byte(`{"version":1,"revision":"r2","services":[{"id":"web","type":"http","listen":"127.0.0.1:8080"}]}`), base)
	if err != nil {
		t.Fatal(err)
	}
	if revision != "r2" || next.Agent.ID != "node-1" {
		t.Fatalf("unexpected remote result: %q %q", revision, next.Agent.ID)
	}
}

func TestDisabledServiceIsNotActive(t *testing.T) {
	cfg, err := Parse([]byte(`{"version":1,"agent":{"id":"node-1"},"orchestrator":{},"alerts":{},"services":[{"id":"on","enabled":true,"type":"ssh","listen":"127.0.0.1:2222"},{"id":"off","enabled":false,"type":"ftp","listen":"127.0.0.1:2121"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	active := cfg.ActiveServices()
	if len(active) != 1 || active[0].ID != "on" {
		t.Fatalf("unexpected active services: %#v", active)
	}
}

func TestAlertFilterValidation(t *testing.T) {
	if err := validateFilter("test", AlertFilter{Actions: []string{"file_open", "file_download"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := validateFilter("test", AlertFilter{Actions: []string{"file_dowload"}}, nil); err == nil {
		t.Fatal("accepted misspelled alert action")
	}
	_, err := Parse([]byte(`{"version":1,"agent":{"id":"node-1"},"orchestrator":{},"alerts":{"file":{"enabled":true,"filter":{"protocols":["smtp"]}}},"services":[]}`))
	if err == nil {
		t.Fatal("expected invalid alert protocol error")
	}
}

func TestAlertTemplateValidation(t *testing.T) {
	_, err := Parse([]byte(`{"version":1,"agent":{"id":"node-1"},"orchestrator":{},"alerts":{"console":{"template":"{{ .Unknown }}"}},"services":[]}`))
	if err == nil {
		t.Fatal("expected invalid alert template error")
	}
}

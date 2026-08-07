package config

import "testing"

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

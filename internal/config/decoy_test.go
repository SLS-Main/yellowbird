package config

import (
	"strings"
	"testing"
)

func TestDecoyOptions(t *testing.T) {
	base, err := Parse([]byte(`{"agent":{"id":"node"}}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := ParseRemote([]byte(`{"version":1,"revision":"1","services":[{"id":"files","listen":":4450","type":"smb","share":"Plans","files":[{"path":"Sales/April.csv","content":"one,two\n","modified":"2025-02-15"}]}]}`), base)
	if err != nil || cfg.Services[0].Files[0].Content != "one,two\n" {
		t.Fatalf("remote: %v", err)
	}
	for _, s := range []ServiceConfig{
		{Type: "http", Hostname: "bad\r\nHeader: value"},
		{Type: "ssh", Hostname: "-bad"},
		{Type: "ssh", Hostname: strings.Repeat("x", 64)},
		{Type: "ftp", Files: []DecoyFile{{Path: "../outside"}}},
		{Type: "ftp", Files: []DecoyFile{{Path: "/etc/passwd"}}},
		{Type: "ftp", Files: []DecoyFile{{Path: `folder\bad`}}},
		{Type: "ftp", Files: []DecoyFile{{Path: "A"}, {Path: "a/b"}}},
		{Type: "smb", Files: []DecoyFile{{Path: "A/b"}, {Path: "a"}}},
		{Type: "smb", Files: []DecoyFile{{Path: "A"}, {Path: "a"}}},
		{Type: "smb", Files: []DecoyFile{{Path: "A", Modified: "2025-02-29"}}},
		{Type: "smb", Files: []DecoyFile{{Path: "A", Content: strings.Repeat("x", 4097)}}},
		{Type: "ftp", Share: "wrong"},
		{Type: "ssh", Files: []DecoyFile{{Path: "A"}}},
		{Type: "http", Page: &Page{Status: 302}},
		{Type: "https", TLSName: "invalid name"},
		{Type: "mysql", ServerVersion: "8.0.33\x00"},
		{Type: "mssql", ServerVersion: "15.2.99999"},
		{Type: "rdp", RDPSecurity: "bad"},
	} {
		if s.validateDecoy() == nil {
			t.Errorf("accepted invalid settings for %s", s.Type)
		}
	}
}

func TestCustomGreeting(t *testing.T) {
	s := ServiceConfig{Type: "ssh", Hostname: "bastion-1", Banner: "SSH-2.0-OpenSSH_9.2"}
	if s.Greeting() != "SSH-2.0-OpenSSH_9.2 bastion-1" {
		t.Fatal(s.Greeting())
	}
	s.Banner = "SSH-2.0-OpenSSH_9.2 host={hostname}"
	if s.Greeting() != "SSH-2.0-OpenSSH_9.2 host=bastion-1" {
		t.Fatal(s.Greeting())
	}
}

package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

func TestProtocolHandshakes(t *testing.T) {
	for _, kind := range []string{"ftp", "ssh", "mysql", "mssql", "smb", "rdp"} {
		initial, response := handshake(kind, "")
		if len(initial) == 0 && len(response) == 0 {
			t.Errorf("%s has no handshake", kind)
		}
	}
	initial, _ := handshake("ssh", "custom\r\n")
	if !bytes.Equal(initial, []byte("custom\r\n")) {
		t.Fatalf("custom banner was ignored: %q", initial)
	}
}

func TestFrameLengths(t *testing.T) {
	mysql, _ := handshake("mysql", "")
	if int(mysql[0]) != len(mysql)-4 {
		t.Fatal("bad MySQL frame length")
	}
	_, smb := handshake("smb", "")
	if int(binary.BigEndian.Uint32(smb)) != len(smb)-4 || len(smb) < 68 {
		t.Fatal("short SMB header")
	}
	for _, kind := range []string{"rdp", "mssql"} {
		_, frame := handshake(kind, "")
		if int(binary.BigEndian.Uint16(frame[2:4])) != len(frame) {
			t.Errorf("bad %s frame length", kind)
		}
	}
}

func TestTCPDecoys(t *testing.T) {
	for _, kind := range []string{"ssh", "ftp", "mysql", "mssql", "smb", "rdp"} {
		t.Run(kind, func(t *testing.T) {
			const addr = "127.0.0.1:0"
			cfg := config.Config{
				Agent:    config.AgentConfig{ID: "node", MaxConnections: 1},
				Services: []config.ServiceConfig{{ID: "test", Type: kind, Listen: addr}},
			}
			got := make(chan events.Event, 1)
			m, err := Prepare(context.Background(), cfg, nil, func(e events.Event) { got <- e }, func(err error) { t.Error(err) })
			if err != nil {
				t.Fatal(err)
			}
			m.Start()
			defer m.Stop(context.Background())
			conn, err := net.DialTimeout("tcp", m.bindings[addr].raw.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(time.Second))
			read := func(want []byte) {
				t.Helper()
				buf := make([]byte, len(want))
				if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, want) {
					t.Fatalf("bad response %x: %v", buf, err)
				}
			}
			initial, response := handshake(kind, "")
			read(initial)
			if _, err := conn.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			read(response)
			select {
			case e := <-got:
				if e.Payload != "" || e.Service != kind || e.LocalAddr != conn.RemoteAddr().String() {
					t.Fatalf("bad alert: %+v", e)
				}
			case <-time.After(time.Second):
				t.Fatal("missing alert")
			}
		})
	}
}

func TestStopInterruptsIdleClient(t *testing.T) {
	const addr = "127.0.0.1:0"
	cfg := config.Config{
		Agent:    config.AgentConfig{ID: "node", MaxConnections: 1},
		Services: []config.ServiceConfig{{ID: "test", Type: "ssh", Listen: addr, Banner: "SSH-2.0-Test"}},
	}
	m, err := Prepare(context.Background(), cfg, nil, func(events.Event) {}, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	m.Start()
	conn, err := net.DialTimeout("tcp", m.bindings[addr].raw.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	want := "SSH-2.0-Test\r\n"
	b := make([]byte, len(want))
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != want {
		t.Fatalf("bad custom banner: %q %v", b, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}

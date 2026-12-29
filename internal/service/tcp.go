package service

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

type tcpListener struct {
	listenerBase
	listener net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	active   map[io.Closer]struct{}
	root     *entry
}

func newTCP(base listenerBase) *tcpListener {
	t := &tcpListener{listenerBase: base, active: make(map[io.Closer]struct{})}
	if len(base.config.Files) > 0 {
		t.root = virtualTree(base.config.Files)
	}
	return t
}

func (t *tcpListener) start(ln net.Listener) {
	t.listener = ln
	t.wg.Add(1)
	go t.accept()
}

func (t *tcpListener) accept() {
	defer t.wg.Done()
	for {
		conn, err := t.listener.Accept()
		if err != nil {
			t.mu.Lock()
			stopped := t.active == nil
			t.mu.Unlock()
			if !stopped {
				t.fail(fmt.Errorf("TCP listener %s: %w", t.config.ID, err))
			}
			return
		}
		t.mu.Lock()
		if t.active == nil {
			t.mu.Unlock()
			conn.Close()
			return
		}
		t.active[conn] = struct{}{}
		t.mu.Unlock()
		t.wg.Add(1)
		go t.handle(conn)
	}
}

func (t *tcpListener) handle(conn net.Conn) {
	defer t.wg.Done()
	defer func() {
		conn.Close()
		t.mu.Lock()
		delete(t.active, conn)
		t.mu.Unlock()
	}()
	at := time.Now().UTC()
	if t.root != nil {
		// Never retain session traffic, including FTP commands or SMB setup blobs.
		notify := func(action string, file *entry) {
			metadata := t.eventMetadata()
			delete(metadata, "decoy_path")
			delete(metadata, "file_size")
			if file != nil {
				metadata["decoy_path"] = file.path
				if !file.dir() {
					metadata["file_size"] = strconv.Itoa(len(file.content))
				}
			}
			t.sink(events.Event{AgentID: t.agentID, ServiceID: t.config.ID, Service: t.config.Type,
				OccurredAt: time.Now().UTC(), RemoteAddr: conn.RemoteAddr().String(), LocalAddr: conn.LocalAddr().String(),
				Action: action, Metadata: metadata})
		}
		notify("connection", nil)
		if t.config.Type == "ftp" {
			t.serveFTP(conn, notify)
		} else {
			t.serveSMB(conn, notify)
		}
		return
	}
	_ = conn.SetDeadline(at.Add(8 * time.Second))
	custom := t.config.Banner
	switch t.config.Type {
	case "ftp", "ssh":
		custom = t.config.Greeting()
	case "mysql", "mssql":
		custom = t.config.ServerVersion
	case "rdp":
		custom = t.config.RDPSecurity
	}
	initial, response := handshake(t.config.Type, custom)
	if len(initial) > 0 {
		_, _ = conn.Write(initial)
	}
	// Even when capture is disabled, wait for input on client-first services.
	buf := make([]byte, max(1, t.captureBytes))
	n, _ := conn.Read(buf)
	if n > 0 && len(response) > 0 {
		_, _ = conn.Write(response)
	}
	t.sink(events.Event{
		AgentID: t.agentID, ServiceID: t.config.ID, Service: t.config.Type,
		OccurredAt: at, RemoteAddr: conn.RemoteAddr().String(), LocalAddr: conn.LocalAddr().String(),
		Action: "connection", Payload: base64.StdEncoding.EncodeToString(buf[:min(n, t.captureBytes)]),
		Metadata: t.eventMetadata(),
	})
}

func (t *tcpListener) Stop(ctx context.Context) error {
	t.mu.Lock()
	active := t.active
	t.active = nil
	t.mu.Unlock()
	_ = t.listener.Close()
	for conn := range active {
		_ = conn.Close()
	}
	done := make(chan struct{})
	go func() { t.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func handshake(kind, custom string) ([]byte, []byte) {
	switch kind {
	case "ftp":
		if custom == "" {
			custom = "220 FTP Server ready."
		}
		return []byte(strings.TrimRight(custom, "\r\n") + "\r\n"), []byte("530 Login incorrect.\r\n")
	case "ssh":
		if custom == "" {
			custom = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
		}
		return []byte(strings.TrimRight(custom, "\r\n") + "\r\n"), nil
	case "mysql":
		// Protocol 10 greeting. The length excludes the four-byte packet header.
		if custom == "" {
			custom = "8.0.36"
		}
		p := []byte("\x00\x00\x00\x00\x0a" + custom + "\x00\x2a\x00\x00\x00")
		p = append(p, "server01\x00\x01\x82\x21\x02\x00\x08\x00\x15"...)
		p = append(p, make([]byte, 10)...)
		p = append(p, "server123456\x00mysql_native_password\x00"...)
		p[0] = byte(len(p) - 4)
		return p, nil
	case "rdp":
		p := []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}
		if custom != "" {
			// RDP_NEG_FAILURE: SSL_REQUIRED_BY_SERVER or HYBRID_REQUIRED_BY_SERVER.
			code := byte(1)
			if custom == "nla" {
				code = 5
			}
			p = append(p, 3, 0, 8, 0, code, 0, 0, 0)
			p[3], p[4] = 19, 14
		}
		return nil, p
	case "mssql":
		// TDS PRELOGIN, VERSION option at offset six after the terminator.
		major, minor, build := 15, 0, 0
		if custom != "" {
			fmt.Sscanf(custom, "%d.%d.%d", &major, &minor, &build)
		}
		return nil, []byte{4, 1, 0, 20, 0, 0, 1, 0, 0, 0, 6, 0, 6, 0xff, byte(major), byte(minor), byte(build >> 8), byte(build), 0, 0}
	case "smb":
		// SMB2 NEGOTIATE error: STATUS_NOT_SUPPORTED. Never request authentication.
		p := make([]byte, 4+64+9)
		p[3] = byte(len(p) - 4)
		copy(p[4:], "\xfeSMB\x40\x00\x00\x00\xbb\x00\x00\xc0")
		p[18], p[20], p[68] = 1, 1, 9
		return nil, p
	default:
		return nil, nil
	}
}

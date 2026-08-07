package service

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

type tcpListener struct {
	listenerBase
	listener net.Listener
	wg       sync.WaitGroup
	stop     chan struct{}
}

func newTCP(base listenerBase) *tcpListener {
	return &tcpListener{listenerBase: base, stop: make(chan struct{})}
}

func (t *tcpListener) Start() error {
	ln, err := net.Listen("tcp", t.config.Listen)
	if err != nil {
		return err
	}
	ln = limitedListener{Listener: ln, slots: t.connections}
	t.listener = ln
	t.wg.Add(1)
	go t.accept()
	return nil
}

func (t *tcpListener) accept() {
	defer t.wg.Done()
	for {
		conn, err := t.listener.Accept()
		if err != nil {
			select {
			case <-t.stop:
				return
			default:
			}
			t.logger.Warn("accept failed", "id", t.config.ID, "error", err)
			continue
		}
		t.wg.Add(1)
		go t.handle(conn)
	}
}

func (t *tcpListener) handle(conn net.Conn) {
	defer t.wg.Done()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	initial, response := handshake(t.config.Type, t.config.Banner)
	if len(initial) > 0 {
		_, _ = conn.Write(initial)
	}
	buf := make([]byte, t.captureBytes)
	n, err := conn.Read(buf)
	if err != nil && !errors.Is(err, net.ErrClosed) {
		if n == 0 {
			buf = nil
		}
	}
	if len(response) > 0 {
		_, _ = conn.Write(response)
	}
	t.sink(events.Event{AgentID: t.agentID, ServiceID: t.config.ID, Service: t.config.Type, OccurredAt: time.Now().UTC(), RemoteAddr: conn.RemoteAddr().String(), LocalAddr: conn.LocalAddr().String(), Action: "connection", Payload: base64.StdEncoding.EncodeToString(buf[:n]), Metadata: cloneMap(t.config.Metadata)})
}

func (t *tcpListener) Stop(ctx context.Context) error {
	close(t.stop)
	_ = t.listener.Close()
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
	if custom != "" {
		return []byte(custom), nil
	}
	switch kind {
	case "ftp":
		return []byte("220 FTP Server ready.\r\n"), []byte("530 Login incorrect.\r\n")
	case "ssh":
		return []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"), nil
	case "mysql":
		return []byte{0x4a, 0x00, 0x00, 0x00, 0x0a, '8', '.', '0', '.', '3', '6', 0x00, 0x2a, 0x00, 0x00, 0x00, 'c', 'a', 'n', 'a', 'r', 'y', '1', '2', 0x00, 0xff, 0xf7, 0x21, 0x02, 0x00, 0xff, 0x81, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 'c', 'a', 'n', 'a', 'r', 'y', '3', '4', '5', '6', '7', '8', '9', '0', 0x00, 'm', 'y', 's', 'q', 'l', '_', 'n', 'a', 't', 'i', 'v', 'e', '_', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', 0x00}, nil
	case "rdp":
		return nil, []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}
	case "mssql":
		return nil, []byte{0x04, 0x01, 0x00, 0x14, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	case "smb":
		return nil, []byte{0x00, 0x00, 0x00, 0x25, 0xfe, 'S', 'M', 'B', 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	default:
		return nil, nil
	}
}

package service

import (
	"bytes"
	"testing"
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

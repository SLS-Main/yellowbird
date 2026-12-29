package service

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/events"
)

func TestFTPReadOnly(t *testing.T) {
	const addr = "127.0.0.1:0"
	cfg := config.Config{Agent: config.AgentConfig{ID: "lab", MaxConnections: 2, CaptureBytes: 100},
		Services: []config.ServiceConfig{{Type: "ftp", ID: "ftp", Hostname: "reports.example.test", Listen: addr, Files: []config.DecoyFile{{Path: "Sales/April.csv", Content: "sales,10\n"}}}}}
	got := make(chan events.Event, 32)
	m, err := Prepare(context.Background(), cfg, nil, func(e events.Event) { got <- e }, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	m.Start()
	defer m.Stop(context.Background())
	c, err := net.Dial("tcp", m.bindings[addr].raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	send := func(cmd, want string) string {
		t.Helper()
		if cmd != "" {
			fmt.Fprintf(c, "%s\r\n", cmd)
		}
		line, err := r.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, want) {
			t.Fatalf("%s: %s %v", cmd, line, err)
		}
		return line
	}
	send("", "220 reports.example.test ")
	send("USER staff", "530")
	send("USER anonymous", "230")
	send("PORT 127,0,0,1,0,80", "550")
	send("STOR hidden", "550")
	send("RETR ../../etc/passwd", "550")
	send("CWD Sales", "250")
	send("SIZE April.csv", "213")
	send("MLST April.csv", "250-Listing")
	send("", " type=file;size=9;")
	send("", "250 End")
	send("SITE CHMOD 777 April.csv", "550")
	send("RETR April.csv", "425")
	send("DELE April.csv", "550")
	send("RNFR April.csv", "550")
	send("MKD New", "550")
	for _, tc := range []struct{ cmd, want string }{{"NLST", "April.csv\r\n"}, {"RETR April.csv", "sales,10\n"}} {
		var port int
		fmt.Sscanf(send("EPSV", "229"), "229 Entering Extended Passive Mode (|||%d|)", &port)
		data, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		data.SetDeadline(time.Now().Add(2 * time.Second))
		send(tc.cmd, "150")
		raw, err := io.ReadAll(data)
		data.Close()
		if err != nil || string(raw) != tc.want {
			t.Fatalf("%s: %q %v", tc.cmd, raw, err)
		}
		send("", "226")
	}
	send("QUIT", "221")
	for _, action := range []string{
		"connection", "login_denied", "guest_login", "access_denied", "write_denied", "path_missing",
		"directory_open", "metadata_query", "metadata_query", "attributes_denied", "file_open",
		"transfer_failed", "delete_denied", "rename_denied", "mkdir_denied", "directory_list",
		"file_open", "file_read", "file_download",
	} {
		select {
		case e := <-got:
			if e.Action != action || events.ActionLabel(action) == "" || e.Payload != "" || (action == "file_download" && (e.Metadata["decoy_path"] != "/Sales/April.csv" || e.Metadata["file_size"] != "9")) || (action == "path_missing" && e.Metadata["decoy_path"] != "") {
				t.Fatalf("expected %s, got %+v", action, e)
			}
		case <-time.After(time.Second):
			t.Fatal("missing " + action)
		}
	}
}

func TestSMBGuestShare(t *testing.T) {
	var alerts []string
	s := smbSession{root: virtualTree([]config.DecoyFile{{Path: "April.csv", Content: "sales,10\n"}}), hostname: "nas-01", share: "Reports", handles: map[uint64]*smbHandle{}, notify: func(a string, e *entry) {
		if events.ActionLabel(a) == "" {
			t.Fatalf("unregistered action: %s", a)
		}
		if e != nil {
			a += e.path
		}
		alerts = append(alerts, a)
	}}
	request := func(cmd byte, b []byte, status uint32) []byte {
		t.Helper()
		h := make([]byte, 64)
		copy(h, "\xfeSMB\x40")
		h[12] = cmd
		out := s.respond(append(h, b...))
		s.finishReads(true)
		if len(out) < 64 || le.Uint32(out[8:]) != status {
			t.Fatalf("SMB command %d: %x", cmd, out)
		}
		return out[64:]
	}
	withName := func(size, field int, name string) []byte {
		b := make([]byte, size+2*len(name))
		le.PutUint16(b[field:], uint16(size+64))
		le.PutUint16(b[field+2:], uint16(2*len(name)))
		for i := range name {
			b[size+i*2] = name[i]
		}
		return b
	}
	request(5, nil, smbDenied)
	neg := make([]byte, 38)
	neg[2], neg[36], neg[37] = 1, 16, 2
	request(0, neg, 0)
	if request(1, make([]byte, 24), 0)[2] != 1 {
		t.Fatal("expected guest")
	}
	request(3, withName(8, 4, `\\host\wrong`), 0xc00000cc)
	request(3, withName(8, 4, `\\host\Reports`), 0)
	open := func(name string, status uint32) []byte {
		b := withName(56, 44, name)
		b[36] = 1
		return request(5, b, status)
	}
	open(`..\etc\passwd`, 0xc0000034)
	dir := open("", 0)
	q := withName(32, 24, "*")
	q[2], q[30] = 37, 1
	copy(q[8:24], dir[64:80])
	list := request(14, q, 0)
	if le.Uint64(list[8+40:]) != 9 {
		t.Fatal("directory reports wrong file size")
	}
	request(14, q, 0x80000006)
	file := open("april.CSV", 0)
	info := make([]byte, 40)
	info[2], info[3] = 1, 49
	copy(info[24:], file[64:80])
	if name := strings.ReplaceAll(string(request(16, info, 0)[12:]), "\x00", ""); name != `\\nas-01\Reports\April.csv` {
		t.Fatal(name)
	}
	read := make([]byte, 48)
	read[4] = 32
	copy(read[16:32], file[64:80])
	if string(request(8, read, 0)[16:]) != "sales,10\n" {
		t.Fatal("wrong contents")
	}
	request(9, read, smbDenied)
	read[2], read[3] = 1, 10
	request(17, read, smbDenied)
	read[3] = 13
	request(17, read, smbDenied)
	read[8] = 255
	request(8, read, 0xc0000011)
	if strings.Join(alerts, ",") != "access_denied,server_info,guest_login,share_denied,share_connect/,path_missing,directory_open/,directory_list/,file_open/April.csv,metadata_query/April.csv,file_read/April.csv,file_download/April.csv,write_denied/April.csv,rename_denied/April.csv,delete_denied/April.csv" {
		t.Fatal(alerts)
	}
}

func TestSMBDownloadCoverage(t *testing.T) {
	var actions []string
	s := smbSession{notify: func(action string, _ *entry) { actions = append(actions, action) }}
	h := &smbHandle{file: &entry{content: "abcdef"}}
	send := func(start, end int, success bool) {
		s.pending = []smbRead{{h, start, end}}
		s.finishReads(success)
	}
	send(3, 6, true)
	send(3, 6, true)
	send(0, 2, true)
	send(2, 3, false)
	if strings.Join(actions, ",") != "file_read,transfer_failed" {
		t.Fatal(actions)
	}
	send(1, 4, true)
	send(0, 6, true)
	if strings.Join(actions, ",") != "file_read,transfer_failed,file_download" {
		t.Fatal(actions)
	}
}

func TestCustomServiceResponses(t *testing.T) {
	var alert events.Event
	h := httpListener{listenerBase: listenerBase{config: config.ServiceConfig{Hostname: "portal.example.test", Page: &config.Page{Title: "Maintenance {hostname}", Message: "<script>bad</script>", Status: 503}}, sink: func(e events.Event) { alert = e }}}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if alert.Metadata["status"] != "503" || alert.Metadata["method"] != "GET" || alert.Metadata["decoy_hostname"] != "portal.example.test" {
		t.Fatal(alert)
	}
	if w.Code != 503 || w.Header().Get("X-Served-By") != "portal.example.test" || strings.Contains(w.Body.String(), "<script>") || !strings.Contains(w.Body.String(), "Maintenance portal.example.test") {
		t.Fatal(w.Body.String())
	}
	cert, err := certificate("", "", "portal.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cert.Certificate[0], []byte("portal.example.test")) {
		t.Fatal("missing host")
	}
	mysql, _ := handshake("mysql", "8.4.2")
	_, sql := handshake("mssql", "16.0.1000")
	_, rdp := handshake("rdp", "nla")
	if !bytes.Contains(mysql, []byte("8.4.2\x00")) || !bytes.Equal(sql[14:18], []byte{16, 0, 3, 232}) || rdp[15] != 5 {
		t.Fatal("incorrect greeting")
	}
}

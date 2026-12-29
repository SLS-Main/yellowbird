package service

// Minimal SMB2 guest disk share. Session setup always selects guest; no
// authentication challenge, credential processing, signing or writable handles.
import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"
)

var le = binary.LittleEndian

const (
	smbDenied      = 0xc0000022
	smbInvalid     = 0xc000000d
	smbUnsupported = 0xc00000bb
	smbClosed      = 0xc0000128
)

type smbHandle struct {
	file    *entry
	listed  bool
	sent    []bool // bounded by the 4096-byte virtual file limit
	covered int
}

type smbRead struct {
	handle     *smbHandle
	start, end int
}

type smbSession struct {
	root                         *entry
	share                        string
	hostname                     string
	notify                       fileEvent
	negotiated, guest, connected bool
	handles                      map[uint64]*smbHandle
	next                         uint64
	pending                      []smbRead
}

func (t *tcpListener) serveSMB(conn net.Conn, notify fileEvent) {
	s := smbSession{root: t.root, share: t.config.Share, hostname: t.config.Hostname, notify: notify, handles: make(map[uint64]*smbHandle)}
	if s.hostname == "" {
		s.hostname = "FILESERVER"
	}
	if s.share == "" {
		s.share = "Public"
	}
	var prefix [4]byte
	for i := 0; i < 256; i++ {
		_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(prefix[:])
		if size < 32 || size > 65536 {
			return
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(conn, packet); err != nil {
			return
		}
		out := s.respond(packet)
		if len(out) == 0 {
			s.finishReads(false)
			return
		}
		binary.BigEndian.PutUint32(prefix[:], uint32(len(out)))
		n, err := conn.Write(append(prefix[:], out...))
		ok := err == nil && n == 4+len(out)
		s.finishReads(ok)
		if !ok {
			return
		}
	}
}

// Count only successful response writes. Overlapping, repeated or out-of-order
// reads must cover every byte on the same handle to establish a download.
func (s *smbSession) finishReads(ok bool) {
	for _, r := range s.pending {
		h := r.handle
		if !ok {
			s.notify("transfer_failed", h.file)
			continue
		}
		if h.covered == len(h.file.content) {
			continue
		}
		if h.sent == nil {
			h.sent = make([]bool, len(h.file.content))
			s.notify("file_read", h.file)
		}
		for i := r.start; i < r.end; i++ {
			if !h.sent[i] {
				h.sent[i] = true
				h.covered++
			}
		}
		if h.covered == len(h.sent) {
			s.notify("file_download", h.file)
		}
	}
	s.pending = nil
}

func (s *smbSession) respond(packet []byte) []byte {
	// A multi-protocol probe can precede the real SMB2 negotiation.
	if len(packet) >= 32 && string(packet[:5]) == "\xffSMB\x72" && strings.Contains(string(packet), "SMB 2.???") {
		return smbResponse(make([]byte, 64), s.negotiate(0x02ff), 0)
	}
	var out []byte
	var previous uint64
	for i := 0; i < 8; i++ {
		if len(packet) < 64 || string(packet[:4]) != "\xfeSMB" || le.Uint16(packet[4:]) != 64 {
			return nil
		}
		next := le.Uint32(packet[20:])
		part := packet
		if next != 0 {
			if next < 64 || next%8 != 0 || next > uint32(len(packet)) {
				return nil
			}
			part = packet[:next]
		}
		if le.Uint32(part[16:])&4 == 0 {
			previous = 0
		}
		body, status := s.command(part, &previous)
		response := smbResponse(part, body, status)
		if next == 0 {
			return append(out, response...)
		}
		for len(response)%8 != 0 {
			response = append(response, 0)
		}
		le.PutUint32(response[20:], uint32(len(response)))
		out = append(out, response...)
		packet = packet[next:]
	}
	return nil
}

func smbResponse(req, body []byte, status uint32) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	le.PutUint16(h[4:], 64)
	le.PutUint32(h[8:], status)
	cmd := le.Uint16(req[12:])
	le.PutUint16(h[12:], cmd)
	le.PutUint16(h[14:], max(1, min(16, le.Uint16(req[14:]))))
	le.PutUint32(h[16:], 1|le.Uint32(req[16:])&4)
	copy(h[24:36], req[24:36])
	if cmd >= 3 {
		le.PutUint32(h[36:], 1)
	}
	if cmd >= 1 {
		le.PutUint64(h[40:], 1)
	}
	if status != 0 {
		body = []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}
	}
	return append(h, body...)
}

func fileTime(t time.Time) uint64 { return uint64(t.Unix()+11644473600) * 10000000 }

func (s *smbSession) negotiate(dialect uint16) []byte {
	b := make([]byte, 64)
	le.PutUint16(b, 65)
	le.PutUint16(b[2:], 1)
	le.PutUint16(b[4:], dialect)
	guid := sha256.Sum256([]byte(strings.ToLower(s.hostname)))
	copy(b[8:24], guid[:16])
	for _, p := range []int{28, 32, 36} {
		le.PutUint32(b[p:], 65536)
	}
	le.PutUint64(b[40:], fileTime(time.Now()))
	le.PutUint16(b[56:], 128)
	return b
}

// All configured names are ASCII. Reject any other input instead of folding
// untrusted UTF-16 or decoding separators outside the virtual namespace.
func smbName(p []byte, field int) (string, bool) {
	at, n := int(le.Uint16(p[field:])), int(le.Uint16(p[field+2:]))
	if n == 0 {
		return "", true
	}
	if at < 64 || n > 1024 || n%2 != 0 || at+n > len(p) {
		return "", false
	}
	name := make([]byte, n/2)
	for i := range name {
		c := le.Uint16(p[at+i*2:])
		if c < 32 || c > 126 {
			return "", false
		}
		name[i] = byte(c)
	}
	return strings.ReplaceAll(string(name), `\`, "/"), true
}

func (s *smbSession) command(p []byte, previous *uint64) ([]byte, uint32) {
	cmd, b := le.Uint16(p[12:]), p[64:]
	if (cmd > 0 && !s.negotiated) || (cmd > 1 && !s.guest) || (cmd > 3 && !s.connected && cmd != 13) {
		s.notify("access_denied", nil)
		return nil, smbDenied
	}
	ok := []byte{4, 0, 0, 0}
	switch cmd {
	case 0: // NEGOTIATE
		if len(b) < 36 || s.negotiated {
			return nil, smbInvalid
		}
		count := int(le.Uint16(b[2:]))
		if len(b) < 36+count*2 {
			return nil, smbInvalid
		}
		s.notify("server_info", nil)
		var dialect uint16
		for i := 0; i < count; i++ {
			d := le.Uint16(b[36+i*2:])
			if d == 0x0202 || d == 0x0210 {
				dialect = max(dialect, d)
			}
		}
		if dialect == 0 {
			return nil, smbUnsupported
		}
		s.negotiated = true
		return s.negotiate(dialect), 0
	case 1: // SESSION_SETUP: guest, ignoring the security buffer entirely
		if len(b) < 24 {
			return nil, smbInvalid
		}
		s.guest = true
		s.notify("guest_login", nil)
		return []byte{9, 0, 1, 0, 72, 0, 0, 0}, 0
	case 2, 4: // LOGOFF, TREE_DISCONNECT
		clear(s.handles)
		s.connected = false
		if cmd == 2 {
			s.guest = false
		}
		return ok, 0
	case 3: // TREE_CONNECT
		if len(b) < 8 {
			return nil, smbInvalid
		}
		name, valid := smbName(p, 68)
		if !valid || !strings.HasSuffix(strings.ToLower(name), "/"+strings.ToLower(s.share)) {
			s.notify("share_denied", nil)
			return nil, 0xc00000cc
		}
		s.connected = true
		s.notify("share_connect", s.root)
		resp := make([]byte, 16)
		resp[0], resp[2] = 16, 1
		le.PutUint32(resp[12:], 0x1200a9)
		return resp, 0
	case 5: // CREATE: FILE_OPEN only
		if len(b) < 56 {
			return nil, smbInvalid
		}
		name, valid := smbName(p, 108)
		var f *entry
		if valid {
			f = s.root.lookup(name)
		}
		access, disposition, options := le.Uint32(b[24:]), le.Uint32(b[36:]), le.Uint32(b[40:])
		if disposition != 1 || access&0x500d0116 != 0 || options&0x1000 != 0 || len(s.handles) >= 64 {
			switch {
			case options&0x1000 != 0 || access&0x10000 != 0:
				s.notify("delete_denied", f)
			case disposition != 1 && options&1 != 0:
				s.notify("mkdir_denied", f)
			case disposition != 1 || access&0x50000006 != 0:
				s.notify("write_denied", f)
			case access&0xc0110 != 0:
				s.notify("attributes_denied", f)
			default:
				s.notify("access_denied", f)
			}
			return nil, smbDenied
		}
		if f == nil {
			s.notify("path_missing", nil)
			return nil, 0xc0000034
		}
		if f.dir() {
			s.notify("directory_open", f)
		} else {
			s.notify("file_open", f)
		}
		s.next++
		*previous = s.next
		s.handles[s.next] = &smbHandle{file: f}
		resp := make([]byte, 88)
		resp[0], resp[4] = 89, 1
		smbAttributes(resp[8:], f)
		le.PutUint64(resp[64:], s.next)
		le.PutUint64(resp[72:], s.next)
		return resp, 0
	case 13:
		return ok, 0 // ECHO
	}
	var offset int
	switch cmd {
	case 6:
		offset = 8
	case 8:
		offset = 16
	case 14:
		offset = 8
	case 16:
		offset = 24
	case 9, 17: // WRITE, SET_INFO
		var target *entry
		if len(b) >= 32 {
			id := le.Uint64(b[16:])
			if id == ^uint64(0) {
				id = *previous
			}
			if h := s.handles[id]; h != nil {
				target = h.file
			}
		}
		action := "write_denied"
		if cmd == 17 {
			action = "attributes_denied"
			if len(b) >= 4 && b[2] == 1 {
				switch b[3] {
				case 10, 65:
					action = "rename_denied"
				case 13, 64:
					action = "delete_denied"
				case 19, 20:
					action = "write_denied"
				}
			}
		}
		s.notify(action, target)
		return nil, smbDenied
	default:
		s.notify("access_denied", nil)
		return nil, smbUnsupported
	}
	if len(b) < offset+16 {
		return nil, smbInvalid
	}
	id := le.Uint64(b[offset:])
	if id == ^uint64(0) {
		id = *previous
	}
	handle := s.handles[id]
	if handle == nil {
		s.notify("access_denied", nil)
		return nil, smbClosed
	}
	f := handle.file
	switch cmd {
	case 6: // CLOSE
		delete(s.handles, id)
		resp := make([]byte, 60)
		resp[0], resp[2] = 60, 1
		smbAttributes(resp[8:], f)
		return resp, 0
	case 8: // READ
		if f.dir() {
			s.notify("access_denied", f)
			return nil, smbDenied
		}
		start := le.Uint64(b[8:])
		if start >= uint64(len(f.content)) {
			return nil, 0xc0000011
		}
		end := min(start+uint64(le.Uint32(b[4:])), uint64(len(f.content)))
		resp := make([]byte, 16)
		resp[0], resp[2] = 17, 80
		le.PutUint32(resp[4:], uint32(end-start))
		if end > start {
			s.pending = append(s.pending, smbRead{handle, int(start), int(end)})
		}
		return append(resp, f.content[start:end]...), 0
	case 14: // QUERY_DIRECTORY
		if len(b) < 32 || !f.dir() {
			s.notify("access_denied", f)
			return nil, smbInvalid
		}
		if handle.listed && b[3]&0x11 == 0 {
			return nil, 0x80000006
		}
		pattern, valid := smbName(p, 88)
		if !valid {
			return nil, smbInvalid
		}
		list := smbListing(f, b[2], pattern)
		if len(list) == 0 {
			s.notify("directory_list", f)
			return nil, 0x80000006
		}
		if uint32(len(list)) > le.Uint32(b[28:]) {
			s.notify("transfer_failed", f)
			return nil, 0xc0000023
		}
		handle.listed = true
		s.notify("directory_list", f)
		return smbBuffer(list), 0
	case 16: // QUERY_INFO
		info, status := s.info(f, b[2], b[3])
		if status != 0 {
			s.notify("access_denied", f)
		} else if b[2] == 2 {
			s.notify("server_info", nil)
		} else {
			s.notify("metadata_query", f)
		}
		return info, status
	}
	return nil, smbUnsupported
}

func smbAttributes(b []byte, f *entry) {
	for i := 0; i < 32; i += 8 {
		le.PutUint64(b[i:], fileTime(f.modified))
	}
	n := uint64(len(f.content))
	le.PutUint64(b[32:], (n+4095)&^4095)
	le.PutUint64(b[40:], n)
	b[48] = 0x21 // archive, read-only
	if f.dir() {
		b[48] = 0x10
	}
}

func smbBuffer(data []byte) []byte {
	h := []byte{9, 0, 72, 0, 0, 0, 0, 0}
	le.PutUint32(h[4:], uint32(len(data)))
	return append(h, data...)
}

func smbListing(dir *entry, class byte, pattern string) []byte {
	// FILE_DIRECTORY, FULL, BOTH, ID_BOTH, ID_FULL directory information.
	start := map[byte]int{1: 64, 2: 68, 3: 94, 37: 104, 38: 80}[class]
	if start == 0 {
		return nil
	}
	var out []byte
	var last []byte
	for i, f := range dir.children {
		if pattern != "" && pattern != "*" && pattern != "*.*" && !strings.EqualFold(pattern, f.name) {
			continue
		}
		if last != nil {
			le.PutUint32(last, uint32(len(last)))
		}
		n := len(f.name) * 2
		row := make([]byte, (start+n+7)&^7)
		smbAttributes(row[8:], f)
		// Directory records put EndOfFile before AllocationSize, unlike CREATE.
		size, allocation := le.Uint64(row[48:]), le.Uint64(row[40:])
		le.PutUint64(row[40:], size)
		le.PutUint64(row[48:], allocation)
		le.PutUint32(row[60:], uint32(n))
		if class == 37 || class == 38 {
			le.PutUint64(row[start-8:], uint64(i+1))
		}
		for j := range f.name {
			row[start+2*j] = f.name[j]
		}
		out = append(out, row...)
		last = out[len(out)-len(row):]
	}
	return out
}

func (s *smbSession) info(f *entry, kind, class byte) ([]byte, uint32) {
	if kind == 2 && class == 1 { // FILE_FS_VOLUME_INFORMATION
		label := strings.ToUpper(strings.Split(s.hostname, ".")[0])
		label = label[:min(32, len(label))]
		data := make([]byte, 18+2*len(label))
		le.PutUint64(data, fileTime(s.root.modified.AddDate(-1, 0, 0)))
		serial := sha256.Sum256([]byte(label))
		copy(data[8:12], serial[:4])
		le.PutUint32(data[12:], uint32(len(label)*2))
		for i := range label {
			data[18+i*2] = label[i]
		}
		return smbBuffer(data), 0
	}
	if kind == 2 && (class == 3 || class == 7) { // FILE_FS_SIZE or FILE_FS_FULL_SIZE
		data := make([]byte, 32)
		le.PutUint64(data, 33554432)
		le.PutUint64(data[8:], 12582912)
		le.PutUint64(data[16:], 12582912)
		if class == 3 {
			data = data[:24]
		}
		le.PutUint32(data[len(data)-8:], 8)
		le.PutUint32(data[len(data)-4:], 512)
		return smbBuffer(data), 0
	}
	if kind != 1 {
		return nil, smbUnsupported
	}
	data := make([]byte, 100+2*len(f.path))
	smbAttributes(data, f)
	copy(data[40:56], data[32:48])
	clear(data[32:40])
	data[56] = 1
	if f.dir() {
		data[32], data[61] = 0x10, 1
	} else {
		data[32] = 0x21
	}
	switch class {
	case 49: // FILE_NETWORK_PHYSICAL_NAME_INFORMATION
		name := `\\` + s.hostname + `\` + s.share + strings.ReplaceAll(f.path, "/", `\`)
		data := make([]byte, 4+len(name)*2)
		le.PutUint32(data, uint32(len(name)*2))
		for i := range name {
			data[4+i*2] = name[i]
		}
		return smbBuffer(data), 0
	case 4:
		return smbBuffer(data[:40]), 0
	case 5:
		return smbBuffer(data[40:64]), 0
	case 18:
		le.PutUint32(data[96:], uint32(len(f.path)*2))
		for i, c := range strings.ReplaceAll(f.path, "/", `\`) {
			data[100+i*2] = byte(c)
		}
		return smbBuffer(data), 0
	default:
		return nil, smbUnsupported
	}
}

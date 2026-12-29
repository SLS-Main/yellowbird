package scan

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Linux raw IP sockets receive locally delivered traffic only. Keep the
// initial SYN flags (allow ECN), excluding ACK, FIN and RST. Truncate in the
// kernel at the flags byte so even TCP Fast Open data stays out of user space.
func synFilter(v6 bool) []syscall.SockFilter {
	offset := syscall.SockFilter{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH}
	if v6 {
		// The Linux IPv6 raw socket starts at the transport header.
		offset = syscall.SockFilter{Code: syscall.BPF_LDX | syscall.BPF_IMM}
	}
	return []syscall.SockFilter{
		offset,
		{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_IND, K: 13},
		{Code: syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K, K: 0x17},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 2, Jf: 3},
		{Code: syscall.BPF_MISC | syscall.BPF_TXA},
		{Code: syscall.BPF_ALU | syscall.BPF_ADD | syscall.BPF_K, K: 14},
		{Code: syscall.BPF_RET | syscall.BPF_A},
		{Code: syscall.BPF_RET | syscall.BPF_K},
	}
}

func listen(ctx context.Context, v6 bool) (*net.IPConn, error) {
	network, addr := "ip4:tcp", "0.0.0.0"
	if v6 {
		network, addr = "ip6:tcp", "::"
	}
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var setup error
		err := raw.Control(func(fd uintptr) {
			setup = syscall.AttachLsf(int(fd), synFilter(v6))
			if setup == nil && v6 {
				setup = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
			}
		})
		if err != nil {
			return err
		}
		return setup
	}}
	conn, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return conn.(*net.IPConn), nil
}

func destination6(oob []byte) netip.Addr {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err == nil {
		for _, m := range msgs {
			if m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO && len(m.Data) >= 16 {
				return netip.AddrFrom16([16]byte(m.Data[:16]))
			}
		}
	}
	return netip.Addr{}
}

func (d *Detector) packet(data, oob []byte, src netip.Addr, v6 bool) {
	var dst netip.Addr
	if v6 {
		dst = destination6(oob)
	} else {
		if len(data) < 20 || data[0]>>4 != 4 || data[9] != syscall.IPPROTO_TCP {
			return
		}
		size := int(data[0]&15) * 4
		if size < 20 || size > len(data) {
			return
		}
		dst = netip.AddrFrom4([4]byte(data[16:20]))
		data = data[size:]
	}
	if !dst.IsValid() || len(data) < 14 || data[12]>>4 < 5 || data[13]&0x17 != 2 {
		return
	}
	d.observe(netip.AddrPortFrom(src, binary.BigEndian.Uint16(data)), netip.AddrPortFrom(dst, binary.BigEndian.Uint16(data[2:])), false, time.Now())
}

func (d *Detector) capture(ctx context.Context, logger *slog.Logger, wg *sync.WaitGroup) {
	for _, v6 := range []bool{false, true} {
		conn, err := listen(ctx, v6)
		if err != nil {
			logger.Warn("SYN monitoring unavailable; using accepted connections", "ipv6", v6, "error", err)
			continue
		}
		enabled := &d.ip4
		if v6 {
			enabled = &d.ip6
		}
		d.mu.Lock()
		*enabled = true
		d.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			var data [74]byte
			var control [128]byte
			for {
				n, m, _, from, err := conn.ReadMsgIP(data[:], control[:])
				if err != nil {
					d.mu.Lock()
					*enabled = false
					d.mu.Unlock()
					if ctx.Err() == nil {
						logger.Warn("SYN monitor stopped; using accepted connections", "ipv6", v6, "error", err)
					}
					return
				}
				if from != nil {
					if src, ok := netip.AddrFromSlice(from.IP); ok {
						d.packet(data[:n], control[:m], src.Unmap(), v6)
					}
				}
			}
		}()
	}
}

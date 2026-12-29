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

// Pass only request headers. Linux IPv4 raw sockets include the variable
// length IP header; IPv6 starts directly at the ICMPv6 header.
func icmpFilter(v6 bool) []syscall.SockFilter {
	if v6 {
		return []syscall.SockFilter{
			{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS},
			{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 128 << 8, Jf: 1},
			{Code: syscall.BPF_RET | syscall.BPF_K, K: 8},
			{Code: syscall.BPF_RET | syscall.BPF_K},
		}
	}
	return []syscall.SockFilter{
		{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH},
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 8 << 8, Jt: 2},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 13 << 8, Jt: 1},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 17 << 8, Jf: 3},
		{Code: syscall.BPF_MISC | syscall.BPF_TXA},
		{Code: syscall.BPF_ALU | syscall.BPF_ADD | syscall.BPF_K, K: 8},
		{Code: syscall.BPF_RET | syscall.BPF_A},
		{Code: syscall.BPF_RET | syscall.BPF_K},
	}
}

func listen(ctx context.Context, v6 bool, icmp bool) (*net.IPConn, error) {
	network, addr := "ip4:", "0.0.0.0"
	if v6 {
		network, addr = "ip6:", "::"
	}
	filter := synFilter(v6)
	if icmp {
		filter = icmpFilter(v6)
		if v6 {
			network += "58"
		} else {
			network += "1"
		}
	} else {
		network += "tcp"
	}
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var setup error
		err := raw.Control(func(fd uintptr) {
			setup = syscall.AttachLsf(int(fd), filter)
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

func transport(data, oob []byte, v6 bool, proto byte) ([]byte, netip.Addr) {
	var dst netip.Addr
	if v6 {
		dst = destination6(oob)
	} else {
		if len(data) < 20 || data[0]>>4 != 4 || data[9] != proto {
			return nil, dst
		}
		size := int(data[0]&15) * 4
		if size < 20 || size > len(data) {
			return nil, dst
		}
		dst = netip.AddrFrom4([4]byte(data[16:20]))
		data = data[size:]
	}
	return data, dst
}

func (d *Detector) icmpPacket(data, oob []byte, src netip.Addr, v6 bool) {
	data, dst := transport(data, oob, v6, syscall.IPPROTO_ICMP)
	if !dst.IsValid() || len(data) < 8 || data[1] != 0 || src.Is6() != v6 || dst.Is4In6() {
		return
	}
	if (v6 && data[0] == 128) || (!v6 && (data[0] == 8 || data[0] == 13 || data[0] == 17)) {
		d.request(src, dst, data[0], time.Now())
	}
}

func (d *Detector) packet(data, oob []byte, src netip.Addr, v6 bool) {
	data, dst := transport(data, oob, v6, syscall.IPPROTO_TCP)
	if !dst.IsValid() || len(data) < 14 || data[12]>>4 < 5 || data[13]&0x17 != 2 {
		return
	}
	d.observe(netip.AddrPortFrom(src, binary.BigEndian.Uint16(data)), netip.AddrPortFrom(dst, binary.BigEndian.Uint16(data[2:])), false, time.Now())
}

func (d *Detector) capture(ctx context.Context, logger *slog.Logger, wg *sync.WaitGroup) {
	d.monitor(ctx, logger, wg, false)
}
func (d *Detector) captureICMP(ctx context.Context, logger *slog.Logger, wg *sync.WaitGroup) {
	d.monitor(ctx, logger, wg, true)
}
func (d *Detector) monitor(ctx context.Context, logger *slog.Logger, wg *sync.WaitGroup, icmp bool) {
	for _, v6 := range []bool{false, true} {
		name, handle, enabled := "SYN", d.packet, &d.ip4
		if v6 {
			enabled = &d.ip6
		}
		if icmp {
			name, handle, enabled = "ICMP", d.icmpPacket, &d.icmp4
			if v6 {
				enabled = &d.icmp6
			}
		}
		conn, err := listen(ctx, v6, icmp)
		if err != nil {
			logger.Warn(name+" monitoring unavailable", "ipv6", v6, "error", err)
			continue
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
						logger.Warn(name+" monitor stopped", "ipv6", v6, "error", err)
					}
					return
				}
				if from != nil {
					if src, ok := netip.AddrFromSlice(from.IP); ok {
						handle(data[:n], control[:m], src.Unmap(), v6)
					}
				}
			}
		}()
	}
}

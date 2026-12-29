package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Exercise the real Linux socket filter with synthetic headers on a private
// socket pair. No packets leave the process and no raw capability is needed.
func TestKernelFilter(t *testing.T) {
	for _, header := range []int{0, 20, 24, 60} {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fds[0])
		defer syscall.Close(fds[1])
		if err := syscall.AttachLsf(fds[1], synFilter(header == 0)); err != nil {
			t.Fatal(err)
		}
		for _, flags := range []byte{0, 1, 4, 16, 18, 20, 3, 6, 2, 0xc2} {
			input := make([]byte, header+40)
			if header > 0 {
				input[0] = 0x40 | byte(header/4)
			}
			input[header+13] = flags
			if _, err := syscall.Write(fds[0], input); err != nil {
				t.Fatal(err)
			}
			n, _, err := syscall.Recvfrom(fds[1], make([]byte, 120), syscall.MSG_DONTWAIT)
			if flags == 2 || flags == 0xc2 {
				if err != nil || n != header+14 {
					t.Fatalf("header %d: got %d bytes: %v", header, n, err)
				}
			} else if !errors.Is(err, syscall.EAGAIN) {
				t.Fatalf("unexpected flags %x", flags)
			}
		}
	}
}

func TestParseIPv4(t *testing.T) {
	d := fixture()
	data := make([]byte, 24+14)
	data[0], data[9] = 0x46, 6
	copy(data[16:20], web.Addr().AsSlice())
	binary.BigEndian.PutUint16(data[24:], src.Port())
	binary.BigEndian.PutUint16(data[26:], web.Port())
	data[36], data[37] = 0x50, 2
	for i := 0; i < len(data); i++ {
		d.packet(data[:i], nil, src.Addr(), false)
	}
	if len(d.sources) != 0 {
		t.Fatal("accepted truncated input")
	}
	d.packet(data, nil, src.Addr(), false)
	got := d.collect(time.Now().Add(grace), false)
	if len(got) != 1 || got[0].LocalAddr != web.String() || got[0].RemoteAddr != src.String() {
		t.Fatal(got)
	}
}

func TestIPv6PacketInfo(t *testing.T) {
	dst := netip.MustParseAddrPort("[2001:db8::1]:8080")
	d := New("v6")
	d.Configure([]Target{{Address: dst, Protocol: "http", ID: "web"}})
	tcp := make([]byte, 14)
	binary.BigEndian.PutUint16(tcp, 5555)
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	tcp[12], tcp[13] = 0x50, 2
	ip := netip.MustParseAddr("2001:db8::2")
	d.packet(tcp, nil, ip, true)
	if len(d.sources) != 0 {
		t.Fatal("missing destination should be ignored")
	}
	var control bytes.Buffer
	h := syscall.Cmsghdr{Level: syscall.IPPROTO_IPV6, Type: syscall.IPV6_PKTINFO}
	h.SetLen(syscall.CmsgLen(syscall.SizeofInet6Pktinfo))
	if err := binary.Write(&control, binary.NativeEndian, h); err != nil {
		t.Fatal(err)
	}
	control.Write(dst.Addr().AsSlice())
	control.Write(make([]byte, 4))
	d.packet(tcp, control.Bytes(), ip, true)
	got := d.collect(time.Now().Add(grace), false)
	if len(got) != 1 || got[0].LocalAddr != dst.String() || got[0].RemoteAddr != "[2001:db8::2]:5555" {
		t.Fatal(got)
	}
	d = icmpFixture()
	for _, kind := range []byte{129, 135, 136, 128} {
		d.icmpPacket([]byte{kind, 0, 0, 0, 0, 0, 0, 0}, control.Bytes(), ip, true)
	}
	got = d.collect(time.Now(), true)
	if len(got) != 1 || got[0].LocalAddr != "2001:db8::1" || got[0].RemoteAddr != "2001:db8::2" || got[0].Metadata["icmp_type"] != "128" {
		t.Fatal(got)
	}
}

func TestICMPKernelFilter(t *testing.T) {
	for _, header := range []int{0, 20, 24, 60} {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fds[0])
		defer syscall.Close(fds[1])
		if err := syscall.AttachLsf(fds[1], icmpFilter(header == 0)); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []byte{0, 3, 8, 13, 14, 17, 18, 128, 129, 135, 136} {
			for _, code := range []byte{0, 1} {
				data := make([]byte, header+40)
				if header > 0 {
					data[0], data[9] = 0x40|byte(header/4), 1
					copy(data[16:20], web.Addr().AsSlice())
				}
				data[header], data[header+1] = kind, code
				if _, err := syscall.Write(fds[0], data); err != nil {
					t.Fatal(err)
				}
				n, _, err := syscall.Recvfrom(fds[1], data, syscall.MSG_DONTWAIT)
				if code == 0 && ((header == 0 && kind == 128) || (header > 0 && (kind == 8 || kind == 13 || kind == 17))) {
					if err != nil || n != header+8 {
						t.Fatalf("type %d: length %d: %v", kind, n, err)
					}
					if header > 0 {
						d := icmpFixture()
						d.icmpPacket(data[:n-1], nil, src.Addr(), false)
						d.icmpPacket(data[:n], nil, src.Addr(), false)
						got := d.collect(time.Now(), true)
						if len(got) != 1 || got[0].Metadata["icmp_count"] != "1" || got[0].LocalAddr != web.Addr().String() {
							t.Fatal(got)
						}
					}
				} else if !errors.Is(err, syscall.EAGAIN) {
					t.Fatalf("unexpected type %d code %d", kind, code)
				}
			}
		}
	}
}

func TestLocalICMP(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			v6 := host == "::1"
			c, err := listen(context.Background(), v6, true)
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EAFNOSUPPORT) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := exec.LookPath("ping"); err != nil {
				t.Skip(err)
			}
			if err := exec.Command("ping", "-c", "1", "-W", "1", host).Run(); err != nil {
				t.Fatal(err)
			}
			d := icmpFixture()
			c.SetReadDeadline(time.Now().Add(time.Second))
			var data, oob [128]byte
			for {
				n, m, _, from, err := c.ReadMsgIP(data[:], oob[:])
				if err != nil {
					t.Fatal(err)
				}
				if from.String() != host {
					continue
				}
				d.icmpPacket(data[:n], oob[:m], netip.MustParseAddr(host), v6)
				got := d.collect(time.Now(), true)
				if len(got) != 1 || got[0].Action != "ping" || got[0].LocalAddr != host {
					t.Fatal(got)
				}
				return
			}
		})
	}
}

// When run with NET_RAW, confirm the local kernel's IP header conventions
// against a normal connection to an ephemeral listener owned by this test.
func TestLocalSYN(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Skip(err)
			}
			defer ln.Close()
			dst := ln.Addr().(*net.TCPAddr).AddrPort()
			v6 := dst.Addr().Is6()
			c, err := listen(context.Background(), v6, false)
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			peer, err := net.DialTimeout("tcp", dst.String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			d := New("test")
			d.Configure([]Target{{Address: dst, ID: "test", Protocol: "ssh"}})
			c.SetReadDeadline(time.Now().Add(time.Second))
			var data, control [128]byte
			for len(d.sources) == 0 {
				n, m, _, from, err := c.ReadMsgIP(data[:], control[:])
				if err != nil {
					t.Fatal(err)
				}
				ip, _ := netip.AddrFromSlice(from.IP)
				d.packet(data[:n], control[:m], ip.Unmap(), v6)
			}
			d.Accepted(peer.LocalAddr().(*net.TCPAddr).AddrPort(), dst)
			if got := d.collect(time.Now().Add(grace), false); len(got) != 0 {
				t.Fatal(got)
			}
		})
	}
}

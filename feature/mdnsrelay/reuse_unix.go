// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package mdnsrelay

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// setReuse lets us bind the mDNS port while the host's own mDNS responder
// already has it.
//
// Every platform needs SO_REUSEADDR for several sockets to share a multicast
// port. The BSDs and macOS additionally require SO_REUSEPORT, which is what
// mDNSResponder uses. We deliberately do not set it on Linux: there it also
// changes how unicast datagrams are load-balanced between sockets, and Avahi
// (which only sets SO_REUSEADDR) neither needs it nor expects it.
func setReuse(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) { sockErr = setReuseFD(int(fd)) }); err != nil {
		return err
	}
	return sockErr
}

func setReuseFD(fd int) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}
	return nil
}

// listenGroup opens a UDP socket bound to the mDNS port on the multicast group
// address itself, so that the kernel delivers to it only datagrams addressed to
// the group, never unicast ones.
//
// It has to be done by hand: net.ListenConfig.ListenPacket silently replaces a
// multicast bind address with the wildcard.
func listenGroup(ifi *net.Interface, v6 bool, port int) (*net.UDPConn, error) {
	family := unix.AF_INET
	var sa unix.Sockaddr = &unix.SockaddrInet4{Port: port, Addr: [4]byte{224, 0, 0, 251}}
	if v6 {
		family = unix.AF_INET6
		sa6 := &unix.SockaddrInet6{Port: port, ZoneId: uint32(ifi.Index)}
		copy(sa6.Addr[:], groupV6.To16())
		sa = sa6
	}

	syscall.ForkLock.RLock()
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "mdns")
	defer f.Close() // net.FilePacketConn duplicates the descriptor

	raw, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = setReuseFD(int(fd))
		if serr == nil && v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
		}
		if serr == nil {
			serr = unix.SetNonblock(int(fd), true)
		}
		if serr == nil {
			serr = unix.Bind(int(fd), sa)
		}
	}); err != nil {
		return nil, err
	}
	if serr != nil {
		return nil, fmt.Errorf("bind %v: %w", sa, serr)
	}
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// listenSender opens the socket used to send to the group on ifi from the mDNS
// port (RFC 6762 section 11 wants responses to come from it).
//
// It can't be the socket from listenGroup: on BSD-derived systems a socket bound
// to the group address would send with the group as its source address. So it is
// a separate socket on the same port, bound to the wildcard address, but then
// connected to the group. The kernel delivers an incoming datagram to a
// connected socket only if it comes from the peer it is connected to, so
// this socket never takes unicast datagrams meant for another socket on the
// port (e.g. the host's own responder), nor does it hear the group.
//
// The one blemish is that between its bind and its connect, a moment during
// which the kernel is not asked for anything else, it is an ordinary wildcard
// socket that could be handed a unicast datagram; and nothing sends the host's
// responder one at the instant the relay starts listening on an interface.
func listenSender(ifi *net.Interface, v6 bool, port int) (*net.UDPConn, error) {
	uc, err := listenWildcard(v6, port)
	if err != nil {
		return nil, err
	}
	// The multicast options have to be in place before connect, which picks the
	// source address from the outgoing interface.
	var sa unix.Sockaddr
	if v6 {
		p := ipv6.NewPacketConn(uc)
		err = errors.Join(p.SetMulticastInterface(ifi), p.SetMulticastHopLimit(255), p.SetMulticastLoopback(true))
		sa6 := &unix.SockaddrInet6{Port: port, ZoneId: uint32(ifi.Index)}
		copy(sa6.Addr[:], groupV6.To16())
		sa = sa6
	} else {
		p := ipv4.NewPacketConn(uc)
		err = errors.Join(p.SetMulticastInterface(ifi), p.SetMulticastTTL(255), p.SetMulticastLoopback(true))
		sa = &unix.SockaddrInet4{Port: port, Addr: [4]byte{224, 0, 0, 251}}
	}
	if err == nil {
		var raw syscall.RawConn
		if raw, err = uc.SyscallConn(); err == nil {
			var cerr error
			if err = raw.Control(func(fd uintptr) { cerr = unix.Connect(int(fd), sa) }); err == nil {
				err = cerr
			}
		}
	}
	if err != nil {
		uc.Close()
		return nil, fmt.Errorf("sender on %s: %w", ifi.Name, err)
	}
	return uc, nil
}

// sendUnicastFrom sends pkt to dst from the mDNS port, on a socket that can't
// be handed other sockets' datagrams: it is connected to dst right after it
// is bound, and a connected socket is only handed what comes from its peer.
// See multicastConn.replyUnicast.
func sendUnicastFrom(ifi *net.Interface, v6 bool, port int, dst netip.AddrPort, pkt []byte) error {
	uc, err := listenWildcard(v6, port)
	if err != nil {
		return err
	}
	defer uc.Close()
	var sa unix.Sockaddr
	if v6 {
		sa6 := &unix.SockaddrInet6{Port: int(dst.Port())}
		if dst.Addr().IsLinkLocalUnicast() {
			sa6.ZoneId = uint32(ifi.Index)
		}
		sa6.Addr = dst.Addr().As16()
		sa = sa6
	} else {
		sa = &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cerr error
	if err := raw.Control(func(fd uintptr) { cerr = unix.Connect(int(fd), sa) }); err != nil {
		return err
	}
	if cerr != nil {
		return fmt.Errorf("connect to %v: %w", dst, cerr)
	}
	_, err = uc.Write(pkt)
	return err
}

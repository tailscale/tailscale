// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && darwin

package magicsock

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
	"tailscale.com/net/batching"
	"tailscale.com/net/netns"
	"tailscale.com/net/packet"
	"tailscale.com/net/sockopts"
)

const (
	connectedPeerSocketsSupported = true
	connectedPeerSocketsDemuxRX   = true
)

// iosPeerSocketBufferSize caps per-peer kernel socket buffers on iOS so
// active peer sockets remain within the ~50 MiB NetworkExtension memory limit.
const iosPeerSocketBufferSize = 512 << 10

type darwinConnectedPeerSocket struct {
	uc     *net.UDPConn
	bc     batching.Conn // nil if batching upgrade did not apply
	remote netip.AddrPort
	local  netip.AddrPort
}

func (s *darwinConnectedPeerSocket) WriteBatch(buffs [][]byte, offset int) error {
	if s.bc != nil {
		// Zero AddrPort selects the connected-socket fast path (msg_name = nil),
		// avoiding per-packet route lookups while keeping sendmsg_x batching.
		return s.bc.WriteBatchTo(buffs, netip.AddrPort{}, packet.GeneveHeader{}, offset)
	}
	for _, b := range buffs {
		if _, err := s.uc.Write(b[offset:]); err != nil {
			return err
		}
	}
	return nil
}

func (s *darwinConnectedPeerSocket) ReadBatch(slab []byte, packets []batching.ReceivedPacket) (int, error) {
	if s.bc != nil {
		return s.bc.ReadBatch(slab, packets)
	}
	n, err := s.uc.Read(slab)
	if err != nil {
		return 0, err
	}
	packets[0] = batching.ReceivedPacket{
		Offset: 0,
		Size:   n,
		Source: s.remote,
	}
	return 1, nil
}

func (s *darwinConnectedPeerSocket) RemoteAddr() netip.AddrPort { return s.remote }
func (s *darwinConnectedPeerSocket) LocalAddr() netip.AddrPort  { return s.local }

func (s *darwinConnectedPeerSocket) Close() error {
	if s.bc != nil {
		return s.bc.Close()
	}
	return s.uc.Close()
}

func setDarwinPeerSocketReuse(fd uintptr) error {
	if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return err
	}
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
}

func openConnectedPeerSocket(
	ctx context.Context,
	c *Conn,
	ruc *RebindingUDPConn,
	network string,
	localPort uint16,
	remote netip.AddrPort,
) (connectedPeerSocket, error) {
	if err := ruc.ensureShareable(setDarwinPeerSocketReuse); err != nil {
		return nil, err
	}

	var localIP net.IP
	if la := ruc.LocalAddr(); la != nil && len(la.IP) > 0 {
		localIP = la.IP
	} else if network == "udp6" {
		localIP = net.IPv6zero
	} else {
		localIP = net.IPv4zero
	}

	var baseControl func(network, address string, rc syscall.RawConn) error
	if c.netMon != nil {
		baseControl = netns.Listener(c.logf, c.netMon).Control
	}

	d := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: localIP, Port: int(localPort)},
		Control: func(network, address string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) {
				if serr = setDarwinPeerSocketReuse(fd); serr != nil {
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_NOSIGPIPE, 1)
			}); err != nil {
				return err
			}
			if serr != nil {
				return serr
			}
			if baseControl != nil {
				return baseControl(network, address, rc)
			}
			return nil
		},
	}

	nc, err := d.DialContext(ctx, network, remote.String())
	if err != nil {
		return nil, err
	}
	uc, ok := nc.(*net.UDPConn)
	if !ok {
		nc.Close()
		return nil, fmt.Errorf("magicsock: connected peer socket %T is not *net.UDPConn", nc)
	}

	bufSize := socketBufferSize
	if runtime.GOOS == "ios" {
		bufSize = iosPeerSocketBufferSize
	}
	_, _ = sockopts.SetBufferSize(uc, sockopts.ReadDirection, bufSize)
	_, _ = sockopts.SetBufferSize(uc, sockopts.WriteDirection, bufSize)

	var localAP netip.AddrPort
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la != nil {
		ap := la.AddrPort()
		localAP = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}

	upgraded := batching.TryUpgradeToConn(uc, network, "", c.controlKnobs)
	bc, _ := upgraded.(batching.Conn)

	return &darwinConnectedPeerSocket{
		uc:     uc,
		bc:     bc,
		remote: remote,
		local:  localAP,
	}, nil
}

// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && windows

package magicsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/netns"
	"tailscale.com/net/packet"
	"tailscale.com/net/sockopts"
)

const (
	connectedPeerSocketsSupported = true

	// Winsock tcpip.sys demuxes inbound UDP strictly by 2-tuple (localIP, localPort)
	// rather than 4-tuple with wildcard fallback. When a per-peer connected socket
	// binds the exact same (localIP, localPort) as the seed socket via SO_REUSEADDR,
	// Winsock delivers all inbound packets (from connected peers and unsolicited
	// remotes alike) to the seed socket, while each connected peer socket provides
	// uncontended concurrent TX with cached kernel routes and USO batching.
	connectedPeerSocketsDemuxRX = false
)

type windowsConnectedPeerSocket struct {
	uc     *net.UDPConn
	bc     batching.Conn // nil if batching upgrade did not apply
	remote netip.AddrPort
	local  netip.AddrPort
}

func (s *windowsConnectedPeerSocket) WriteBatch(buffs [][]byte, offset int) error {
	if s.bc != nil {
		// Zero AddrPort selects the connected-socket fast path (WSASendMsg with
		// msg.Name = nil), avoiding per-packet route lookups while keeping USO.
		err := s.bc.WriteBatchTo(buffs, netip.AddrPort{}, packet.GeneveHeader{}, offset)
		if errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err); ok {
			return errGSO.RetryErr
		}
		return err
	}
	for _, b := range buffs {
		if _, err := s.uc.Write(b[offset:]); err != nil {
			return err
		}
	}
	return nil
}

func (s *windowsConnectedPeerSocket) ReadBatch(slab []byte, packets []batching.ReceivedPacket) (int, error) {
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

func (s *windowsConnectedPeerSocket) RemoteAddr() netip.AddrPort { return s.remote }
func (s *windowsConnectedPeerSocket) LocalAddr() netip.AddrPort  { return s.local }

func (s *windowsConnectedPeerSocket) Close() error {
	if s.bc != nil {
		return s.bc.Close()
	}
	return s.uc.Close()
}

func setWindowsPeerSocketReuse(fd uintptr) error {
	return windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
}

func openConnectedPeerSocket(
	ctx context.Context,
	c *Conn,
	ruc *RebindingUDPConn,
	network string,
	localPort uint16,
	remote netip.AddrPort,
) (connectedPeerSocket, error) {
	if err := ruc.ensureShareable(setWindowsPeerSocketReuse); err != nil {
		return nil, err
	}

	// Bind to the exact same local IP as the seed socket (e.g., 0.0.0.0 / :: or
	// specific IP). Binding a more-specific IP when the seed is wildcard would
	// hijack that 2-tuple in Winsock and drop unsolicited packets from other peers.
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
				serr = setWindowsPeerSocketReuse(fd)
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

	_ = sockopts.SetICMPErrImmunity(uc)
	_, _ = sockopts.SetBufferSize(uc, sockopts.ReadDirection, socketBufferSize)
	_, _ = sockopts.SetBufferSize(uc, sockopts.WriteDirection, socketBufferSize)

	var localAP netip.AddrPort
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la != nil {
		ap := la.AddrPort()
		localAP = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}

	upgraded := batching.TryUpgradeToConn(uc, network, "", c.controlKnobs)
	bc, _ := upgraded.(batching.Conn)

	return &windowsConnectedPeerSocket{
		uc:     uc,
		bc:     bc,
		remote: remote,
		local:  localAP,
	}, nil
}

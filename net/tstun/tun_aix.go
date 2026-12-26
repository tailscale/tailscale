// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/types/logger"
)

const (
	ethernetHeaderLen = 14
	etherTypeIPv4     = 0x0800
	etherTypeARP      = 0x0806
	etherTypeIPv6     = 0x86dd
	arpFrameLen       = ethernetHeaderLen + 28
	ipv4MinHeaderLen  = 20
	ipv6HeaderLen     = 40
	icmpv6Proto       = 58
	icmpv6NS          = 135
	icmpv6NA          = 136
	ndpNAFrameLen     = ethernetHeaderLen + ipv6HeaderLen + 32
	aixMaxTapIndex    = 32767
)

// aixPeerMAC is the synthetic locally administered unicast MAC address used as
// the remote Layer 2 peer for all ARP and NDP responses on AIX TAP devices.
var aixPeerMAC = [6]byte{0x02, 0x00, 0x54, 0x53, 0x00, 0x01}

// aixWriteBufPool holds scratch buffers for [aixTAPDevice.Write] when a caller
// provides an offset smaller than [ethernetHeaderLen].
var aixWriteBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, MaxPacketSize+ethernetHeaderLen)
		return &b
	},
}

// New creates or opens an AIX TAP device and wraps it as an IP-layer
// [tun.Device] by synthesizing Layer 2 Ethernet framing, ARP, and IPv6 NDP
// responses.
//
// The tunName argument must be "", "tap" (to allocate the next free tapN
// device), or "tapN" where N is in [0, 32767].
func New(logf logger.Logf, tunName string) (tun.Device, string, error) {
	auto, ok := parseAIXTAPName(tunName)
	if !ok {
		return nil, "", fmt.Errorf("invalid AIX tap interface name %q: must be \"tap\" or \"tap0\"..\"tap%d\"", tunName, aixMaxTapIndex)
	}

	var name string
	var created bool
	if auto {
		out, err := exec.Command("/usr/sbin/ifconfig", "tap", "create").CombinedOutput()
		if err != nil {
			return nil, "", fmt.Errorf("ifconfig tap create failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		name = strings.TrimSpace(string(out))
		if _, valid := parseAIXTAPName(name); !valid || name == "" || name == "tap" {
			return nil, "", fmt.Errorf("ifconfig tap create returned unexpected interface name %q", name)
		}
		created = true
	} else {
		name = tunName
		if _, err := net.InterfaceByName(name); err != nil {
			out, cerr := exec.Command("/usr/sbin/ifconfig", name, "create").CombinedOutput()
			if cerr != nil {
				return nil, "", fmt.Errorf("ifconfig %s create failed: %w: %s", name, cerr, strings.TrimSpace(string(out)))
			}
			created = true
		}
	}

	cleanupOnErr := func() {
		if created {
			destroyAIXTAP(logf, name)
		}
	}

	mtu := int(DefaultTUNMTU())
	if out, err := exec.Command("/usr/sbin/ifconfig", name, "mtu", strconv.Itoa(mtu)).CombinedOutput(); err != nil {
		cleanupOnErr()
		return nil, "", fmt.Errorf("ifconfig %s mtu %d failed: %w: %s", name, mtu, err, strings.TrimSpace(string(out)))
	}

	iface, err := net.InterfaceByName(name)
	if err != nil {
		cleanupOnErr()
		return nil, "", fmt.Errorf("net.InterfaceByName(%q): %w", name, err)
	}
	if len(iface.HardwareAddr) != 6 {
		cleanupOnErr()
		return nil, "", fmt.Errorf("unexpected MAC address %q on %s", iface.HardwareAddr, name)
	}

	devPath := "/dev/" + name
	fd, err := syscall.Open(devPath, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		cleanupOnErr()
		return nil, "", fmt.Errorf("open %s: %w", devPath, err)
	}

	dev := &aixTAPDevice{
		logf:    logf,
		name:    name,
		file:    os.NewFile(uintptr(fd), devPath),
		events:  make(chan tun.Event, 4),
		created: created,
	}
	copy(dev.localMAC[:], iface.HardwareAddr)
	dev.events <- tun.EventUp

	return dev, name, nil
}

// Diagnose logs hints for troubleshooting AIX TAP device creation failures.
func Diagnose(logf logger.Logf, tunName string, err error) {
	logf("AIX TUN mode requires the AIX TAP Ethernet driver (tapentdd from bos.net.tcp.client_core) and root privileges")
	logf("failed to create/open %q: %v", tunName, err)
	if out, derr := exec.Command("lsdev", "-C", "-c", "if", "-s", "EN", "-t", "tap").CombinedOutput(); derr == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			logf("existing AIX tap interfaces:\n%s", s)
		}
	}
}

// parseAIXTAPName validates an AIX TAP interface name. It returns auto=true for
// "" or "tap", auto=false for "tapN" with 0 <= N <= 32767, and ok=false
// otherwise.
func parseAIXTAPName(name string) (auto, ok bool) {
	if name == "" || name == "tap" {
		return true, true
	}
	rest, found := strings.CutPrefix(name, "tap")
	if !found || rest == "" {
		return false, false
	}
	if len(rest) > 1 && rest[0] == '0' {
		return false, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || n > aixMaxTapIndex {
		return false, false
	}
	return false, true
}

func destroyAIXTAP(logf logger.Logf, name string) {
	for _, args := range [][]string{
		{name, "down"},
		{name, "detach"},
		{name, "destroy"},
	} {
		if out, err := exec.Command("/usr/sbin/ifconfig", args...).CombinedOutput(); err != nil && logf != nil {
			logf("tstun: ifconfig %s failed: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
}

// aixTAPDevice adapts an AIX /dev/tapN Layer 2 Ethernet device to the Layer 3
// [tun.Device] interface expected by wireguard-go and [Wrapper].
type aixTAPDevice struct {
	logf     logger.Logf
	name     string
	file     *os.File
	localMAC [6]byte
	events   chan tun.Event
	created  bool

	closeOnce sync.Once
}

func (d *aixTAPDevice) File() *os.File {
	return d.file
}

func (d *aixTAPDevice) Name() (string, error) {
	return d.name, nil
}

func (d *aixTAPDevice) Events() <-chan tun.Event {
	return d.events
}

func (d *aixTAPDevice) BatchSize() int {
	return 1
}

func (d *aixTAPDevice) MTU() (int, error) {
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return 0, err
	}
	return iface.MTU, nil
}

func (d *aixTAPDevice) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.events)
		err = d.file.Close()
		if d.created {
			destroyAIXTAP(d.logf, d.name)
		}
	})
	return err
}

// Read reads from the TAP device until an IPv4 or IPv6 packet arrives.
// ARP requests and IPv6 NDP neighbor solicitations are answered in place, and
// non-unicast or unsupported frames are discarded.
func (d *aixTAPDevice) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	const start = tun.ReadPacketSpacing - ethernetHeaderLen
	end := len(slab) - tun.ReadPacketSpacing
	if end <= start {
		return 0, errors.New("tstun: read slab too small")
	}

	for {
		n, err := d.file.Read(slab[start:end])
		if err != nil {
			return 0, err
		}
		ipLen, reply := d.processInboundFrame(slab[start : start+n])
		if reply != nil {
			if _, werr := d.file.Write(reply); werr != nil && TAPDebug {
				d.logf("tstun: aix tap L2 reply write error: %v", werr)
			}
			continue
		}
		if ipLen > 0 {
			packets[0] = tun.ReadPacket{
				Offset: tun.ReadPacketSpacing,
				Size:   ipLen,
			}
			return 1, nil
		}
	}
}

// Write prepends an Ethernet header to each IP packet and writes it to the TAP
// device.
func (d *aixTAPDevice) Write(bufs [][]byte, offset int) (int, error) {
	wrote := 0
	for _, buf := range bufs {
		if offset < 0 || offset >= len(buf) {
			continue
		}
		var ethType uint16
		switch buf[offset] >> 4 {
		case 4:
			ethType = etherTypeIPv4
		case 6:
			ethType = etherTypeIPv6
		default:
			continue
		}

		var err error
		if offset >= ethernetHeaderLen {
			frame := buf[offset-ethernetHeaderLen:]
			encodeEthernetHeader(frame, d.localMAC, aixPeerMAC, ethType)
			_, err = d.file.Write(frame)
		} else {
			payload := buf[offset:]
			bp := aixWriteBufPool.Get().(*[]byte)
			frame := (*bp)[:0]
			frame = append(frame, make([]byte, ethernetHeaderLen)...)
			encodeEthernetHeader(frame, d.localMAC, aixPeerMAC, ethType)
			frame = append(frame, payload...)
			_, err = d.file.Write(frame)
			*bp = frame[:0]
			aixWriteBufPool.Put(bp)
		}
		if err != nil {
			return wrote, err
		}
		wrote++
	}
	return wrote, nil
}

// processInboundFrame inspects a raw Ethernet frame read from the AIX TAP
// device. If the frame is an ARP request or IPv6 Neighbor Solicitation that
// requires a synthetic reply, it returns (0, reply). If it is a unicast IPv4
// or IPv6 packet to forward to WireGuard, it returns (ipLen, nil) with ipLen
// trimmed to the IP header length to strip any Ethernet minimum-frame padding.
// Otherwise it returns (0, nil) to discard the frame.
func (d *aixTAPDevice) processInboundFrame(frame []byte) (ipLen int, reply []byte) {
	if len(frame) < ethernetHeaderLen {
		return 0, nil
	}
	ethType := binary.BigEndian.Uint16(frame[12:14])
	switch ethType {
	case etherTypeARP:
		return 0, buildARPReply(frame)
	case etherTypeIPv4:
		// Discard Ethernet broadcast/multicast (for example IGMP reports).
		if frame[0]&1 != 0 {
			return 0, nil
		}
		ip := frame[ethernetHeaderLen:]
		if len(ip) < ipv4MinHeaderLen || ip[0]>>4 != 4 {
			return 0, nil
		}
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if totalLen < ipv4MinHeaderLen || totalLen > len(ip) {
			return 0, nil
		}
		return totalLen, nil
	case etherTypeIPv6:
		ip := frame[ethernetHeaderLen:]
		if len(ip) < ipv6HeaderLen || ip[0]>>4 != 6 {
			return 0, nil
		}
		payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
		totalLen := ipv6HeaderLen + payloadLen
		if totalLen > len(ip) {
			return 0, nil
		}
		ip = ip[:totalLen]
		if ip[6] == icmpv6Proto && len(ip) >= ipv6HeaderLen+8 {
			icmp := ip[ipv6HeaderLen:]
			switch icmp[0] {
			case icmpv6NS:
				return 0, buildNDPNAReply(frame[:ethernetHeaderLen+totalLen])
			case 130, 131, 132, 133, 134, 136, 137, 143:
				// Consume link-local MLD and NDP control messages.
				return 0, nil
			}
		}
		// Discard Ethernet multicast (for example MLDv2 with hop-by-hop headers).
		if frame[0]&1 != 0 {
			return 0, nil
		}
		return totalLen, nil
	default:
		return 0, nil
	}
}

func encodeEthernetHeader(dst []byte, dstMAC, srcMAC [6]byte, ethType uint16) {
	copy(dst[0:6], dstMAC[:])
	copy(dst[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(dst[12:14], ethType)
}

// buildARPReply returns a 42-byte Ethernet ARP reply mapping the requested
// IPv4 address to [aixPeerMAC], or nil if frame is not an actionable ARP
// request.
func buildARPReply(frame []byte) []byte {
	if len(frame) < arpFrameLen {
		return nil
	}
	htype := binary.BigEndian.Uint16(frame[14:16])
	ptype := binary.BigEndian.Uint16(frame[16:18])
	hlen := frame[18]
	plen := frame[19]
	op := binary.BigEndian.Uint16(frame[20:22])
	if htype != 1 || ptype != etherTypeIPv4 || hlen != 6 || plen != 4 || op != 1 {
		return nil
	}

	senderMAC := frame[22:28]
	senderIP := frame[28:32]
	targetIP := frame[38:42]

	// Ignore ARP probes (sender IP 0.0.0.0) and gratuitous/self ARP so
	// address conflict detection never treats our own address as a duplicate.
	if isAllZeros(senderIP) || bytes.Equal(senderIP, targetIP) {
		return nil
	}

	reply := make([]byte, arpFrameLen)
	copy(reply[0:6], frame[6:12])
	copy(reply[6:12], aixPeerMAC[:])
	binary.BigEndian.PutUint16(reply[12:14], etherTypeARP)
	binary.BigEndian.PutUint16(reply[14:16], 1)             // Ethernet
	binary.BigEndian.PutUint16(reply[16:18], etherTypeIPv4) // IPv4
	reply[18] = 6
	reply[19] = 4
	binary.BigEndian.PutUint16(reply[20:22], 2) // ARP Reply
	copy(reply[22:28], aixPeerMAC[:])
	copy(reply[28:32], targetIP)
	copy(reply[32:38], senderMAC)
	copy(reply[38:42], senderIP)
	return reply
}

// buildNDPNAReply returns an 86-byte Ethernet ICMPv6 Neighbor Advertisement
// mapping the solicited IPv6 target address to [aixPeerMAC], or nil if frame is
// not an actionable Neighbor Solicitation (for example DAD with source ::).
func buildNDPNAReply(frame []byte) []byte {
	const minNSLen = ethernetHeaderLen + ipv6HeaderLen + 24
	if len(frame) < minNSLen {
		return nil
	}
	ip := frame[ethernetHeaderLen:]
	icmp := ip[ipv6HeaderLen:]
	if icmp[0] != icmpv6NS || icmp[1] != 0 {
		return nil
	}
	src := ip[8:24]
	target := icmp[8:24]

	// Ignore Duplicate Address Detection (source ::), self-solicitations, and
	// multicast targets.
	if isAllZeros(src) || bytes.Equal(src, target) || target[0] == 0xff {
		return nil
	}

	reply := make([]byte, ndpNAFrameLen)
	copy(reply[0:6], frame[6:12])
	copy(reply[6:12], aixPeerMAC[:])
	binary.BigEndian.PutUint16(reply[12:14], etherTypeIPv6)

	rip := reply[ethernetHeaderLen:]
	rip[0] = 0x60 // IPv6 version
	binary.BigEndian.PutUint16(rip[4:6], 32)
	rip[6] = icmpv6Proto
	rip[7] = 255 // RFC 4861 requires Hop Limit 255 for NDP messages.
	copy(rip[8:24], target)
	copy(rip[24:40], src)

	na := rip[ipv6HeaderLen:]
	na[0] = icmpv6NA
	na[1] = 0
	na[4] = 0x60 // Solicited (0x40) | Override (0x20)
	copy(na[8:24], target)
	na[24] = 2 // Target Link-Layer Address option
	na[25] = 1 // Option length in 8-octet units
	copy(na[26:32], aixPeerMAC[:])

	binary.BigEndian.PutUint16(na[2:4], icmpv6Checksum(rip[8:24], rip[24:40], na))
	return reply
}

func isAllZeros(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func icmpv6Checksum(src, dst, icmp []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src)
	add(dst)
	var ph [8]byte
	binary.BigEndian.PutUint32(ph[0:4], uint32(len(icmp)))
	ph[7] = icmpv6Proto
	add(ph[:])
	add(icmp)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

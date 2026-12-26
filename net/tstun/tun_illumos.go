// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/types/logger"
)

const (
	illumosTunDev     = "/dev/tun"
	illumosTunNewPPA  = ('T' << 16) | 0x0001 // TUNNEWPPA from <net/if_tun.h>
	illumosISRDOPT    = 0x5306               // I_SRDOPT from <sys/stropts.h>
	illumosRMSGD      = 0x0001               // RMSGD (message-discard mode) from <sys/stropts.h>
	illumosMaxTunUnit = 32767
)

// New opens /dev/tun from the illumos driver/tuntap STREAMS driver, allocates
// a PPA unit, and plumbs IPv4 and IPv6 onto the resulting tunN interface.
//
// The tunName argument must be "", "tun" (to allocate the next free tunN
// device), or "tunN" where N is a non-negative integer.
func New(logf logger.Logf, tunName string) (tun.Device, string, error) {
	reqPPA, ok := parseIllumosTunName(tunName)
	if !ok {
		return nil, "", fmt.Errorf("invalid illumos tun interface name %q: must be \"tun\" or \"tunN\"", tunName)
	}

	tunFD, err := unix.Open(illumosTunDev, unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open %s: %w", illumosTunDev, err)
	}

	// Switch the STREAMS read queue from byte-stream mode (RNORM) to
	// message-discard mode (RMSGD) so each read returns a single IP packet
	// rather than concatenating queued packets.
	if err := unix.IoctlSetInt(tunFD, illumosISRDOPT, illumosRMSGD); err != nil {
		unix.Close(tunFD)
		return nil, "", fmt.Errorf("I_SRDOPT(RMSGD) on %s: %w", illumosTunDev, err)
	}

	ppaArg := reqPPA
	strio := unix.Strioctl{
		Cmd:    illumosTunNewPPA,
		Timout: 0,
		Len:    int32(unsafe.Sizeof(ppaArg)),
		Dp:     (*int8)(unsafe.Pointer(&ppaArg)),
	}
	ppa, err := unix.IoctlSetStrioctlRetInt(tunFD, unix.I_STR, &strio)
	if err != nil {
		unix.Close(tunFD)
		return nil, "", fmt.Errorf("TUNNEWPPA(%d) on %s: %w", reqPPA, illumosTunDev, err)
	}

	name := fmt.Sprintf("tun%d", ppa)

	ip4FD, mux4, err := plumbIllumosTun(name, int32(ppa), "/dev/udp", unix.IFF_IPV4)
	if err != nil {
		unix.Close(tunFD)
		return nil, "", fmt.Errorf("plumbing IPv4 on %s: %w", name, err)
	}

	mtu := uint(DefaultTUNMTU())
	if err := setIllumosMTU(ip4FD, name, mtu); err != nil {
		unplumbIllumosTun(ip4FD, mux4)
		unix.Close(tunFD)
		return nil, "", fmt.Errorf("setting IPv4 MTU %d on %s: %w", mtu, name, err)
	}

	ip6FD, mux6, err := plumbIllumosTun(name, int32(ppa), "/dev/udp6", unix.IFF_IPV6)
	if err != nil {
		if logf != nil {
			logf("tstun: plumbing IPv6 on %s failed (continuing with IPv4 only): %v", name, err)
		}
		ip6FD = -1
		mux6 = -1
	} else if err := setIllumosMTU(ip6FD, name, mtu); err != nil && logf != nil {
		logf("tstun: setting IPv6 MTU %d on %s failed: %v", mtu, name, err)
	}

	dev := &illumosTunDevice{
		logf:   logf,
		name:   name,
		file:   os.NewFile(uintptr(tunFD), illumosTunDev),
		ip4FD:  ip4FD,
		mux4:   mux4,
		ip6FD:  ip6FD,
		mux6:   mux6,
		events: make(chan tun.Event, 4),
	}
	dev.events <- tun.EventUp

	return dev, name, nil
}

// Diagnose logs hints for troubleshooting illumos TUN device creation failures.
func Diagnose(logf logger.Logf, tunName string, err error) {
	logf("illumos TUN mode requires the driver/tuntap package (/dev/tun) and sufficient privileges")
	logf("failed to open/plumb %q: %v", tunName, err)
	if _, statErr := os.Stat(illumosTunDev); statErr != nil {
		logf("%s is not available (%v); install driver/tuntap or use --tun=userspace-networking", illumosTunDev, statErr)
	}
}

// parseIllumosTunName validates an illumos TUN interface name. It returns
// ppa=-1 for "" or "tun", ppa=N for "tunN" with 0 <= N <= 32767, and ok=false
// otherwise.
func parseIllumosTunName(name string) (ppa int32, ok bool) {
	if name == "" || name == "tun" {
		return -1, true
	}
	rest, found := strings.CutPrefix(name, "tun")
	if !found || rest == "" {
		return 0, false
	}
	if len(rest) > 1 && rest[0] == '0' {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || n > illumosMaxTunUnit {
		return 0, false
	}
	return int32(n), true
}

func plumbIllumosTun(name string, ppa int32, ipDev string, flags uint64) (ipFD, muxID int, err error) {
	ipFD, err = unix.Open(ipDev, unix.O_RDWR, 0)
	if err != nil {
		return -1, -1, fmt.Errorf("open %s: %w", ipDev, err)
	}
	ifFD, err := unix.Open(illumosTunDev, unix.O_RDWR, 0)
	if err != nil {
		unix.Close(ipFD)
		return -1, -1, fmt.Errorf("open %s: %w", illumosTunDev, err)
	}
	defer unix.Close(ifFD)

	if err := unix.IoctlSetString(ifFD, unix.I_PUSH, "ip"); err != nil {
		unix.Close(ipFD)
		return -1, -1, fmt.Errorf("I_PUSH ip: %w", err)
	}

	var lifr unix.Lifreq
	if err := lifr.SetName(name); err != nil {
		unix.Close(ipFD)
		return -1, -1, err
	}
	// Lifru1 holds lifr_ppa (uint32); Lifru[0:8] holds lifr_flags (uint64).
	binary.LittleEndian.PutUint32(lifr.Lifru1[:], uint32(ppa))
	binary.LittleEndian.PutUint64(lifr.Lifru[:8], flags)
	if err := unix.IoctlLifreq(ifFD, unix.SIOCSLIFNAME, &lifr); err != nil {
		unix.Close(ipFD)
		return -1, -1, fmt.Errorf("SIOCSLIFNAME(%s): %w", name, err)
	}

	muxID, err = unix.IoctlSetIntRetInt(ipFD, unix.I_PLINK, ifFD)
	if err != nil {
		unix.Close(ipFD)
		return -1, -1, fmt.Errorf("I_PLINK(%s): %w", ipDev, err)
	}

	// Record the mux ID on the interface so external tools such as ifconfig
	// unplumb can tear it down cleanly if tailscaled exits unexpectedly.
	var muxReq unix.Lifreq
	if err := muxReq.SetName(name); err == nil {
		if err := unix.IoctlLifreq(ipFD, unix.SIOCGLIFMUXID, &muxReq); err == nil {
			// struct lif_ifinfo_req starts with int ip_muxid at offset 0 of Lifru.
			binary.LittleEndian.PutUint32(muxReq.Lifru[:4], uint32(muxID))
			_ = unix.IoctlLifreq(ipFD, unix.SIOCSLIFMUXID, &muxReq)
		}
	}

	return ipFD, muxID, nil
}

func unplumbIllumosTun(ipFD, muxID int) {
	if ipFD < 0 {
		return
	}
	if muxID >= 0 {
		_ = unix.IoctlSetInt(ipFD, unix.I_PUNLINK, muxID)
	}
	unix.Close(ipFD)
}

func setIllumosMTU(ipFD int, name string, mtu uint) error {
	var lifr unix.Lifreq
	if err := lifr.SetName(name); err != nil {
		return err
	}
	lifr.SetLifruUint(mtu)
	return unix.IoctlLifreq(ipFD, unix.SIOCSLIFMTU, &lifr)
}

type illumosTunDevice struct {
	logf   logger.Logf
	name   string
	file   *os.File
	ip4FD  int
	mux4   int
	ip6FD  int
	mux6   int
	events chan tun.Event

	closeOnce sync.Once
}

func (d *illumosTunDevice) File() *os.File {
	return d.file
}

func (d *illumosTunDevice) Name() (string, error) {
	return d.name, nil
}

func (d *illumosTunDevice) Events() <-chan tun.Event {
	return d.events
}

func (d *illumosTunDevice) BatchSize() int {
	return 1
}

func (d *illumosTunDevice) MTU() (int, error) {
	if d.ip4FD >= 0 {
		var lifr unix.Lifreq
		if err := lifr.SetName(d.name); err != nil {
			return 0, err
		}
		if err := unix.IoctlLifreq(d.ip4FD, unix.SIOCGLIFMTU, &lifr); err == nil {
			return int(lifr.GetLifruUint()), nil
		}
	}
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return 0, err
	}
	return iface.MTU, nil
}

func (d *illumosTunDevice) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	buf := slab[tun.ReadPacketSpacing : len(slab)-tun.ReadPacketSpacing]
	if len(buf) == 0 {
		return 0, errors.New("tstun: read slab too small")
	}
	for {
		n, err := d.file.Read(buf)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		ver := buf[0] >> 4
		if ver != 4 && ver != 6 {
			continue
		}
		packets[0] = tun.ReadPacket{
			Offset: tun.ReadPacketSpacing,
			Size:   n,
		}
		return 1, nil
	}
}

func (d *illumosTunDevice) Write(bufs [][]byte, offset int) (int, error) {
	wrote := 0
	for _, buf := range bufs {
		if offset < 0 || offset >= len(buf) {
			continue
		}
		if _, err := d.file.Write(buf[offset:]); err != nil {
			return wrote, err
		}
		wrote++
	}
	return wrote, nil
}

func (d *illumosTunDevice) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.events)
		err = d.file.Close()
		unplumbIllumosTun(d.ip4FD, d.mux4)
		d.ip4FD = -1
		d.mux4 = -1
		unplumbIllumosTun(d.ip6FD, d.mux6)
		d.ip6FD = -1
		d.mux6 = -1
	})
	return err
}

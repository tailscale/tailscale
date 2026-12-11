// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// Package tsvnic enables the experimental Windows driver.
package tsvnic

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/tailscale/tsvnic-experiment"
	"github.com/tailscale/tsvnic-experiment/wgtun"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
	"tailscale.com/util/winutil/authenticode"
)

const featureName = "tsvnic"

// driverCertSubject is the subject of the certificate
// that the driver in a Tailscale-built client is signed with.
const driverCertSubject = "Tailscale Inc."

// instanceID identifies the device, so that Windows reuses
// its network interface and settings across restarts.
var instanceID = windows.GUID{
	Data1: 0xFC4CAFB3,
	Data2: 0x26BA,
	Data3: 0x4375,
	Data4: [8]byte{0x84, 0x50, 0x97, 0xFB, 0x42, 0xC2, 0x75, 0x31},
}

// tapInstanceID identifies the device in TAP mode.
var tapInstanceID = windows.GUID{
	Data1: 0x6B0F1D2E,
	Data2: 0x3A57,
	Data3: 0x4C19,
	Data4: [8]byte{0x9E, 0x42, 0x5D, 0x70, 0xA8, 0x1B, 0xC6, 0x3F},
}

// logMetrics makes tailscaled log the metrics of the device every second
// while it carries traffic.
var logMetrics = envknob.RegisterBool("TS_DEBUG_TSVNIC_METRICS")

// useTAP makes tailscaled create a TAP (L2) device instead of a TUN (L3) one.
var useTAP = envknob.RegisterBool("TS_DEBUG_TSVNIC_TAP")

// useGSO makes Windows leave the segmentation of TCP and UDP to the device.
// It only does so in TAP mode.
var useGSO = envknob.RegisterBool("TS_DEBUG_TSVNIC_GSO")

// testSigningWarnable is unhealthy when tailscaled uses Wintun
// because the tsvnic driver can't be loaded without test signing.
var testSigningWarnable = health.Register(&health.Warnable{
	Code:     "tsvnic-test-signing-disabled",
	Title:    "Experimental network driver not loaded",
	Severity: health.SeverityLow,
	Text: health.StaticMessage("Tailscale could not load its experimental network driver (tsvnic), " +
		"because Windows test signing is disabled, and is using Wintun instead. " +
		"Enabling test signing requires disabling Secure Boot, " +
		"and should typically be avoided on company-owned devices."),
	PrimaryAction: &health.UnhealthyStateAction{
		URL:   "https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option",
		Label: "Learn more",
	},
})

// testSigningDisabled is whether [createTUN] failed
// because Windows is not in test-signing mode.
var testSigningDisabled atomic.Bool

func init() {
	tstun.CreateTSVNIC.Set(createTUN)
	ipnext.RegisterExtension(featureName, newExtension)
}

// extension reports why tsvnic is not in use, if it isn't, as a health warning.
// The device is created before the health tracker is available to [createTUN].
type extension struct {
	health *health.Tracker
}

func newExtension(_ logger.Logf, sb ipnext.SafeBackend) (ipnext.Extension, error) {
	return &extension{health: sb.Sys().HealthTracker.Get()}, nil
}

func (e *extension) Name() string { return featureName }

func (e *extension) Init(ipnext.Host) error {
	if testSigningDisabled.Load() {
		e.health.SetUnhealthy(testSigningWarnable, nil)
	} else {
		e.health.SetHealthy(testSigningWarnable)
	}
	return nil
}

func (e *extension) Shutdown() error { return nil }

// trustDriverPublisher lets Windows install the driver package next to
// the executable without asking the user, if Tailscale signed the driver.
// A driver built and test-signed by a developer is left for them to trust.
func trustDriverPublisher(logf logger.Logf) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	driver := filepath.Join(filepath.Dir(exe), "tsvnic.sys")
	if _, err := os.Stat(driver); err != nil {
		return
	}
	if err := authenticode.TrustPublisher(driver, driverCertSubject); err != nil {
		logf("tsvnic: not trusting the publisher of %s: %v", driver, err)
	}
}

func createTUN(logf logger.Logf, tunName string, mtu int) (tun.Device, error) {
	if tsvnic.CheckSupport() == nil {
		trustDriverPublisher(logf)
	}
	err := wgtun.MaybeInstallDriver()
	testSigningDisabled.Store(errors.Is(err, tsvnic.ErrTestSigningDisabled))
	if err != nil {
		return nil, err
	}
	if useTAP() {
		dev, err := wgtun.NewTAP(logger.WithPrefix(logf, "tsvnic: "), "Tailscale TAP (Experimental)", &tapInstanceID, mtu)
		if err != nil {
			return nil, err
		}
		setInterfaceProps(logf, dev.LUID())
		if logMetrics() {
			go runMetricsLogger(logf, dev.Metrics)
		}
		return dev, nil
	}
	dev, err := wgtun.NewTUN(logger.WithPrefix(logf, "tsvnic: "), "Tailscale Tunnel (Experimental)", &instanceID, mtu)
	if err != nil {
		return nil, err
	}
	setInterfaceProps(logf, dev.LUID())
	if logMetrics() {
		go runMetricsLogger(logf, dev.Metrics)
	}
	return dev, nil
}

// setInterfaceProps tells [netmon] which interface is ours.
// Unlike the Wintun one, it has neither a well-known GUID nor
// the name "Tailscale", so it would otherwise be taken for
// an interface of the system, and possibly for the default one.
func setInterfaceProps(logf logger.Logf, luid uint64) {
	// The interface shows up shortly after the adapter starts.
	for range 50 {
		iface, err := winipcfg.LUID(luid).Interface()
		if err == nil {
			netmon.SetTailscaleInterfaceProps(iface.Alias(), int(iface.InterfaceIndex))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	logf("tsvnic: interface not found; it may be mistaken for the default one")
}

// runMetricsLogger logs what the device did in each of the seconds
// in which it carried packets. It is a debugging aid and never returns.
func runMetricsLogger(logf logger.Logf, metrics func() wgtun.Metrics) {
	last := metrics()
	for range time.Tick(time.Second) {
		cur := metrics()
		tx, rx := cur.Tx.DeltaFrom(last.Tx), cur.Rx.DeltaFrom(last.Rx)
		reads, readPackets := cur.Reads-last.Reads, cur.ReadPackets-last.ReadPackets
		writes, writePackets := cur.Writes-last.Writes, cur.WritePackets-last.WritePackets
		last = cur
		for _, q := range []struct {
			name           string
			m              tsvnic.QueueMetrics
			calls, packets uint64
		}{
			{"from Windows (tx)", tx, reads, readPackets},
			{"to Windows (rx)", rx, writes, writePackets},
		} {
			m := q.m
			if m.Packets < 1000 {
				continue
			}
			polls := max(m.Polls, 1)
			logf("tsvnic: %s: %.2f Mpps %.2f Gbit/s; driver: %d polls, %d pkts/poll, %v/poll (max %v), %d unused NET_PACKETs/poll of %d (fragments %d), stops: %d no space, %d no packets, %d resyncs, notif on %d, wakes: %d event, %d more work; tailscaled: %d calls, %.1f pkts/call",
				q.name, float64(m.Packets)/1e6, float64(m.Bytes)*8/1e9,
				m.Polls, m.Packets/polls, (m.Duration / time.Duration(polls)).Round(100*time.Nanosecond), m.MaxDuration,
				m.UnusedNetPackets/polls, m.NetPacketRingCapacity, m.NetFragmentRingCapacity,
				m.NoSpace, m.NoPackets, m.ReSyncs, m.NotificationsEnabled, m.WakesByEvent, m.WakesByMoreWork,
				q.calls, float64(q.packets)/float64(max(q.calls, 1)))
		}
	}
}

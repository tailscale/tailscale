// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// The riotun command connects a tsvnic TUN device to a rioconn UDP socket,
// with nothing in between: no WireGuard, no filtering, no encryption.
// Two hosts running it against each other form a plaintext tunnel
// that shows what tsvnic and rioconn can do together.
//
// It is a benchmark, not a VPN. It must be run elevated,
// and needs the tsvnic driver to be installed.
//
// On host A (underlay 192.168.1.10):
//
//	riotun -ip 10.254.0.1/24 -remote 192.168.1.20:51232
//
// On host B (underlay 192.168.1.20):
//
//	riotun -ip 10.254.0.2/24 -remote 192.168.1.10:51232
//
// Then run iperf3 between 10.254.0.1 and 10.254.0.2.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/tsvnic-experiment"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/net/batching"
	"tailscale.com/net/packet"
	"tailscale.com/net/rioconn"
)

var (
	prefixFlag = flag.String("ip", "10.254.0.1/24", "address and prefix of the tunnel interface")
	remoteFlag = flag.String("remote", "", "underlay ip:port of the other end")
	portFlag   = flag.Int("port", 51232, "underlay UDP port to listen on")
	usoFlag    = flag.Bool("uso", true, "use UDP segmentation offload")
	uroFlag    = flag.Bool("uro", true, "use UDP receive offload")
	batchFlag  = flag.Int("batch", 64, "packets per batch")
	rxCapFlag  = flag.Int("rxcap", 8<<20, "capacity of the tsvnic Rx ring in bytes")
	txCapFlag  = flag.Int("txcap", 8<<20, "capacity of the tsvnic Tx ring in bytes")
	verbose    = flag.Bool("v", false, "print the queue metrics every second")
)

// Counters for -v.
var (
	udpRead, udpWritten, tunInactive atomic.Uint64
)

var instanceID = windows.GUID{
	Data1: 0x2C8E1F57,
	Data2: 0x91B3,
	Data3: 0x4D6A,
	Data4: [8]byte{0xA3, 0x1E, 0x7B, 0x04, 0xC5, 0x9D, 0x62, 0xF8},
}

func main() {
	flag.Parse()
	prefix, err := netip.ParsePrefix(*prefixFlag)
	if err != nil {
		log.Fatalf("invalid -ip: %v", err)
	}
	remote, err := netip.ParseAddrPort(*remoteFlag)
	if err != nil {
		log.Fatalf("invalid -remote: %v", err)
	}
	if err := tsvnic.CheckSupport(); err != nil {
		log.Fatalf("tsvnic is not supported: %v", err)
	}

	logf := func(format string, args ...any) {}
	if *verbose {
		logf = log.Printf
	}
	device, err := tsvnic.NewDevice(logf, "Tailscale RIO Tunnel (Experimental)", &instanceID, tsvnic.TUN)
	if err != nil {
		log.Fatalf("failed to create device: %v", err)
	}
	defer device.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	adapter, err := device.OpenAdapter(ctx)
	cancel()
	if err != nil {
		log.Fatalf("failed to open adapter: %v", err)
	}
	defer adapter.Close()

	link, err := adapter.Up(tsvnic.RxBufferCapacity(uint32(*rxCapFlag)), tsvnic.TxBufferCapacity(uint32(*txCapFlag)))
	if err != nil {
		log.Fatalf("failed to bring the adapter up: %v", err)
	}
	defer link.Down()

	luid, err := adapter.LUID()
	if err != nil {
		log.Fatalf("failed to get the adapter LUID: %v", err)
	}
	// The interface shows up in the IP stack shortly after the adapter starts.
	for try := 0; ; try++ {
		err = winipcfg.LUID(luid).SetIPAddresses([]netip.Prefix{prefix})
		if err == nil {
			break
		}
		if try == 50 {
			log.Fatalf("failed to set the IP address: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	conn, err := rioconn.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: *portFlag},
		rioconn.RxMemoryLimit(8<<20), rioconn.TxMemoryLimit(8<<20),
		rioconn.USO(*usoFlag), rioconn.URO(*uroFlag),
	)
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}
	defer conn.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("tunnel %v <-> %v is up; press Ctrl+C to stop", prefix, remote)

	var wg sync.WaitGroup
	wg.Go(func() {
		defer stop()
		tunToUDP(ctx, link.TxQueue(), conn, remote)
	})
	wg.Go(func() {
		defer stop()
		udpToTUN(ctx, conn, link.RxQueue())
	})
	if *verbose {
		wg.Go(func() { printMetrics(ctx, link.TxQueue(), link.RxQueue()) })
	}
	<-ctx.Done()
	conn.Close() // unblock ReadBatch
	wg.Wait()
}

// tunToUDP sends the packets that Windows transmits on the adapter to remote.
func tunToUDP(ctx context.Context, tx *tsvnic.TxQueue, conn *rioconn.UDPConn, remote netip.AddrPort) {
	bufs := make([][]byte, *batchFlag)
	for i := range bufs {
		bufs[i] = make([]byte, 1<<16)
	}
	batch := make([][]byte, 0, len(bufs))
	for {
		if err := tx.WaitHasPackets(ctx); err != nil {
			if errors.Is(err, tsvnic.ErrDataPathInactive) && tx.WaitResumed(ctx) == nil {
				continue
			}
			if ctx.Err() == nil {
				log.Printf("WaitHasPackets: %v", err)
			}
			return
		}
		batch = batch[:0]
		for _, buf := range bufs {
			n, err := tx.TryReceivePacket(buf)
			if err != nil {
				if !errors.Is(err, tsvnic.ErrWouldBlock) {
					log.Printf("TryReceivePacket: %v", err)
				}
				break
			}
			batch = append(batch, buf[:n])
		}
		if len(batch) == 0 {
			continue
		}
		if err := conn.WriteBatchTo(batch, remote, packet.GeneveHeader{}, 0); err != nil && ctx.Err() == nil {
			log.Printf("WriteBatchTo: %v", err)
		}
		udpWritten.Add(uint64(len(batch)))
	}
}

// udpToTUN indicates the packets received from the other end on the adapter.
func udpToTUN(ctx context.Context, conn *rioconn.UDPConn, rx *tsvnic.RxQueue) {
	slab := make([]byte, 4*batching.ReadSlabMultiple)
	packets := make([]batching.ReceivedPacket, *batchFlag)
	batch := make([][]byte, 0, len(packets))
	for {
		n, err := conn.ReadBatch(slab, packets)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("ReadBatch: %v", err)
			}
			return
		}
		udpRead.Add(uint64(n))
		batch = batch[:0]
		for _, p := range packets[:n] {
			if p.Size != 0 {
				batch = append(batch, slab[p.Offset:p.Offset+p.Size])
			}
		}
		if len(batch) == 0 {
			continue
		}
		if err := rx.SendPackets(ctx, batch, 0); err != nil {
			if errors.Is(err, tsvnic.ErrDataPathInactive) {
				tunInactive.Add(uint64(len(batch)))
				continue // the adapter is paused; drop
			}
			if ctx.Err() == nil {
				log.Printf("SendPackets: %v", err)
			}
			return
		}
	}
}

func printMetrics(ctx context.Context, tx *tsvnic.TxQueue, rx *tsvnic.RxQueue) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastTx, lastRx := tx.Metrics(), rx.Metrics()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		curTx, curRx := tx.Metrics(), rx.Metrics()
		log.Printf("udp: read=%d written=%d dropped(adapter paused)=%d", udpRead.Load(), udpWritten.Load(), tunInactive.Load())
		for _, d := range []struct {
			dir string
			m   tsvnic.QueueMetrics
		}{{"tx", curTx.DeltaFrom(lastTx)}, {"rx", curRx.DeltaFrom(lastRx)}} {
			if d.m.Packets == 0 {
				continue
			}
			log.Printf("%s: %.2f Mpps %.2f Gbit/s polls=%d pkts/poll=%d errs=%d nospace=%d nopackets=%d wakes=%d",
				d.dir, float64(d.m.Packets)/1e6, float64(d.m.Bytes)*8/1e9, d.m.Polls, d.m.Packets/max(d.m.Polls, 1),
				d.m.Errors, d.m.NoSpace, d.m.NoPackets, d.m.WakesByEvent)
		}
		lastTx, lastRx = curTx, curRx
	}
}

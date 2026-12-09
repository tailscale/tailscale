// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// Command rioperf is a simple traffic generator and performance test tool for rioconn.UDPConn.
//
// Run with "server" to start the server, or "client [flags] <dest>" to send traffic to it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peterbourgon/ff/v3/ffcli"
	"golang.org/x/sys/windows"
	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/net/rioconn"
)

func main() {
	root := &ffcli.Command{
		Exec: func(ctx context.Context, args []string) error {
			return flag.ErrHelp
		},
		ShortUsage: "rioperf <client|server> [flags]",
		ShortHelp:  "rioconn performance test tool",
		FlagSet:    flag.NewFlagSet("rioperf", flag.ExitOnError),
		Subcommands: []*ffcli.Command{
			{
				Name:       "server",
				ShortUsage: "server [flags]",
				ShortHelp:  "Start a server",
				FlagSet:    buildServerFlags(),
				Exec: func(ctx context.Context, args []string) error {
					if serverFlags.batch < 1 {
						return fmt.Errorf("invalid batch size %d", serverFlags.batch)
					}
					if serverFlags.maxMsgLen < 0 || serverFlags.maxMsgLen > rioconn.MaxUDPPayload {
						return fmt.Errorf("invalid maximum message length %d", serverFlags.maxMsgLen)
					}
					if serverFlags.port < 0 || serverFlags.port > math.MaxUint16 {
						return fmt.Errorf("invalid port %d", serverFlags.port)
					}
					if serverFlags.uroSize < 0 || serverFlags.uroSize > math.MaxUint16 {
						return fmt.Errorf("invalid URO coalesce size %d", serverFlags.uroSize)
					}
					runServer()
					return nil
				},
			},
			{
				Name:       "client",
				ShortUsage: "client [flags] <dest>",
				ShortHelp:  "Start a client",
				FlagSet:    buildClientFlags(),
				Exec: func(ctx context.Context, args []string) error {
					if len(args) != 1 {
						// Flags following <dest> are not parsed.
						return flag.ErrHelp
					}
					if clientFlags.port < 1 || clientFlags.port > math.MaxUint16 {
						return fmt.Errorf("invalid port %d", clientFlags.port)
					}
					if clientFlags.usoSize < 0 || clientFlags.usoSize > math.MaxUint16 {
						return fmt.Errorf("invalid USO offload size %d", clientFlags.usoSize)
					}
					destAddrPort, err := parseDest(args[0], clientFlags.port)
					if err != nil {
						return fmt.Errorf("invalid destination address: %w", err)
					}
					if clientFlags.batchSize < 1 {
						return fmt.Errorf("invalid batch size %d", clientFlags.batchSize)
					}
					if clientFlags.msgLen < 0 || clientFlags.msgLen > rioconn.MaxUDPPayload {
						return fmt.Errorf("invalid message length %d", clientFlags.msgLen)
					}
					runClient(destAddrPort)
					return nil
				},
			},
		},
	}

	if err := root.ParseAndRun(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

var serverFlags struct {
	port      int
	batch     int
	maxMsgLen int
	uro       bool
	uroSize   int
	memLimit  uintptr
}

func buildServerFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	fs.IntVar(&serverFlags.port, "port", 9999, "UDP port to listen on")
	fs.IntVar(&serverFlags.batch, "batch", 64, "maximum number of packets to read per batch")
	fs.IntVar(&serverFlags.maxMsgLen, "maxlen", 0, "maximum length of each UDP message to receive, or 0 for default")
	fs.BoolVar(&serverFlags.uro, "uro", false, "enable UDP RSC Offload (URO)")
	fs.IntVar(&serverFlags.uroSize, "urosize", 0, "maximum URO coalesce size, or 0 for default; receive buffers are sized for the larger of this and -maxlen")
	fs.Func("mem", "memory limit for RIO buffers (e.g. 512k, 1m, 16m)", func(s string) error {
		var err error
		serverFlags.memLimit, err = parseSize(s)
		return err
	})
	return fs
}

var clientFlags struct {
	port      int
	batchSize int
	msgLen    int
	uso       bool
	usoSize   int
	memLimit  uintptr
}

func buildClientFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	fs.IntVar(&clientFlags.port, "port", 9999, "UDP port to send to")
	fs.IntVar(&clientFlags.batchSize, "batch", 64, "number of packets to send per batch")
	fs.IntVar(&clientFlags.msgLen, "len", 1312, "length of each UDP message to send")
	fs.BoolVar(&clientFlags.uso, "uso", true, "enable UDP Segmentation Offload (USO)")
	fs.IntVar(&clientFlags.usoSize, "usosize", 0, "maximum USO offload size, or 0 for default")
	fs.Func("mem", "memory limit for RIO buffers (e.g. 512k, 1m, 16m)", func(s string) error {
		var err error
		clientFlags.memLimit, err = parseSize(s)
		return err
	})
	return fs
}

func runServer() {
	opts := []rioconn.UDPOption{
		rioconn.URO(serverFlags.uro),
		rioconn.UROMaxCoalesceSize(uintptr(serverFlags.uroSize)),
		rioconn.RxMemoryLimit(serverFlags.memLimit),
		rioconn.TxMemoryLimit(serverFlags.memLimit),
		rioconn.RxMaxPayloadLen(uintptr(serverFlags.maxMsgLen)),
	}

	conn, err := rioconn.ListenUDP("udp", &net.UDPAddr{Port: serverFlags.port}, opts...)
	if err != nil {
		fmt.Printf("Failed to create connection: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	fmt.Printf("Server listening on %v\n", conn.LocalAddrPort())

	slab := make([]byte, batching.ReadSlabMultiple)
	packets := make([]batching.ReceivedPacket, serverFlags.batch)

	var mu sync.Mutex
	var sessionID uint64
	var sessionPackets, sessionBytes uint64
	var sessionStart time.Time
	var lastReceived time.Time

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			mu.Lock()
			if !lastReceived.IsZero() && time.Since(lastReceived) >= 1*time.Second && sessionPackets > 0 {
				dt := lastReceived.Sub(sessionStart)
				if dt > 0 {
					pps := float64(sessionPackets) / dt.Seconds()
					bitrate, units := formatBitrate(float64(sessionBytes) * 8 / dt.Seconds())
					fmt.Printf("[avg] %.2f Mpps %.2f %s over %.1fs\n", pps/1e6, bitrate, units, dt.Seconds())
				}
				sessionPackets = 0
				sessionBytes = 0
				lastReceived = time.Time{}
			}
			mu.Unlock()
		}
	}()

	var totalPackets, totalBytes uint64
	var lastPackets, lastBytes uint64
	lastReport := time.Now()

	for {
		n, err := conn.ReadBatch(slab, packets)
		if err != nil {
			fmt.Printf("ReadBatch error: %v\n", err)
			os.Exit(1)
		}

		now := time.Now()
		mu.Lock()
		if lastReceived.IsZero() {
			sessionStart = now
			sessionID++
			fmt.Printf("\nSession %d started by %v\n", sessionID, packets[0].Source)
			// Do not average the first report over the time we were idle.
			lastReport = now
			lastPackets, lastBytes = totalPackets, totalBytes
		}
		for _, pkt := range packets[:n] {
			totalBytes += uint64(pkt.Size)
			sessionBytes += uint64(pkt.Size)
		}
		totalPackets += uint64(n)
		sessionPackets += uint64(n)
		lastReceived = now
		mu.Unlock()

		if pktsDelta := totalPackets - lastPackets; pktsDelta > 1024 {
			if now.Sub(lastReport) >= time.Second {
				dt := now.Sub(lastReport)
				bytesDelta := totalBytes - lastBytes
				pps := float64(pktsDelta) / dt.Seconds()
				bitrate, units := formatBitrate(float64(bytesDelta) * 8 / dt.Seconds())
				fmt.Printf("%.2f Mpps %.2f %s\n", pps/1e6, bitrate, units)
				lastPackets = totalPackets
				lastBytes = totalBytes
				lastReport = now
			}
		}
	}
}

func runClient(destAddrPort netip.AddrPort) {
	var (
		sendErrors    uint64 // packets the system failed to send
		lastSendError error
	)
	opts := []rioconn.UDPOption{
		rioconn.USO(clientFlags.uso),
		rioconn.USOMaxOffloadSize(uintptr(clientFlags.usoSize)),
		rioconn.RxMemoryLimit(clientFlags.memLimit),
		rioconn.TxMemoryLimit(clientFlags.memLimit),
		rioconn.TxMaxPayloadLen(uintptr(clientFlags.msgLen)),
		// The handler is only called from WriteBatchTo below, so it needs no locking.
		rioconn.TxErrorHandler(func(_ netip.AddrPort, err error) {
			sendErrors++
			lastSendError = err
		}),
	}

	network := "udp4"
	if destAddrPort.Addr().Is6() {
		network = "udp6"
	}
	conn, err := rioconn.ListenUDP(network, &net.UDPAddr{}, opts...)
	if err != nil {
		fmt.Printf("Failed to create connection: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	fmt.Printf("Client sending to %v from %v\n", destAddrPort, conn.LocalAddrPort())

	buffs := make([][]byte, clientFlags.batchSize)
	for i := range buffs {
		buffs[i] = make([]byte, clientFlags.msgLen)
		for j := range buffs[i] {
			buffs[i][j] = byte(i + j)
		}
	}

	var totalPackets, totalBytes uint64
	var droppedBatches uint64
	var lastPackets, lastBytes uint64
	start := time.Now()
	lastReport := start
	endTime := start.Add(30 * time.Second)

	for {
		err := conn.WriteBatchTo(buffs, destAddrPort, packet.GeneveHeader{}, 0)
		if errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err); ok {
			// The connection stopped using USO, and sent the packets one by one.
			fmt.Fprintln(os.Stderr, errGSO)
			err = errGSO.RetryErr
		}
		if errors.Is(err, windows.WSAENOBUFS) {
			// The connection dropped some or all of the packets,
			// as the system has stopped completing sends.
			droppedBatches++
			if time.Now().After(endTime) {
				break
			}
			continue
		} else if err != nil {
			fmt.Fprintf(os.Stderr, "WriteBatchTo error: %v\n", err)
			break
		}

		totalPackets += uint64(len(buffs))
		totalBytes += uint64(len(buffs) * clientFlags.msgLen)

		if pktsDelta := totalPackets - lastPackets; pktsDelta > 1024 {
			now := time.Now()
			if now.After(endTime) {
				break
			}
			if dt := now.Sub(lastReport); dt >= time.Second {
				bytesDelta := totalBytes - lastBytes
				pps := float64(pktsDelta) / dt.Seconds()
				bitrate, units := formatBitrate(float64(bytesDelta) * 8 / dt.Seconds())
				fmt.Printf("%.2f Mpps %.2f %s\n", pps/1e6, bitrate, units)
				lastPackets = totalPackets
				lastBytes = totalBytes
				lastReport = now
			}
		}
	}

	elapsed := time.Since(start).Seconds()
	pps := float64(totalPackets) / elapsed
	bitrate, units := formatBitrate(float64(totalBytes) * 8 / elapsed)
	fmt.Printf("\n[avg] %.2f Mpps %.2f %s over %.1fs\n", pps/1e6, bitrate, units, elapsed)
	if droppedBatches != 0 {
		fmt.Printf("%d batches dropped in part or in full while sends were stalled\n", droppedBatches)
	}
	if sendErrors != 0 {
		fmt.Printf("%d sends failed, most recently with: %v\n", sendErrors, lastSendError)
	}
}

// parseDest parses a destination that is a host name or an IP address,
// optionally followed by a port. It uses defaultPort if s has no port, or port 0.
func parseDest(s string, defaultPort int) (netip.AddrPort, error) {
	if _, _, err := net.SplitHostPort(s); err != nil {
		// No port; possibly an IPv6 address, with or without brackets.
		s = net.JoinHostPort(strings.Trim(s, "[]"), "0")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if udpAddr.Port == 0 {
		udpAddr.Port = defaultPort
	}
	ap := udpAddr.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

func parseSize(s string) (uintptr, error) {
	if s = strings.TrimSpace(s); s == "" {
		return 0, fmt.Errorf("empty size")
	}
	multiplier := uintptr(1)

	last := s[len(s)-1]
	switch last {
	case 'k', 'K':
		multiplier = 1 << 10
		s = s[:len(s)-1]
	case 'm', 'M':
		multiplier = 1 << 20
		s = s[:len(s)-1]
	case 'g', 'G':
		multiplier = 1 << 30
		s = s[:len(s)-1]
	}

	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q: %w", s, err)
	}

	if n > math.MaxUint/uint64(multiplier) {
		return 0, fmt.Errorf("invalid size %q: too large", s)
	}
	return uintptr(n) * multiplier, nil
}

func formatBitrate[T float64 | int64](bps T) (n float64, unit string) {
	const (
		Kbps = 1000
		Mbps = 1000 * Kbps
		Gbps = 1000 * Mbps
	)

	switch {
	case float64(bps) >= 0.9*Gbps:
		return float64(bps) / float64(Gbps), "Gbps"
	case float64(bps) >= 0.9*Mbps:
		return float64(bps) / float64(Mbps), "Mbps"
	case float64(bps) >= 0.9*Kbps:
		return float64(bps) / float64(Kbps), "Kbps"
	default:
		return float64(bps), "bps"
	}
}

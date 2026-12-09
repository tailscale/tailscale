// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn_test

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"tailscale.com/net/batching"
	"tailscale.com/net/packet"
	"tailscale.com/net/rioconn"
	"tailscale.com/types/nettype"
)

// [UDPConn] implements the following interfaces.
var (
	_ batching.Conn      = (*rioconn.UDPConn)(nil)
	_ net.PacketConn     = (*rioconn.UDPConn)(nil)
	_ nettype.PacketConn = (*rioconn.UDPConn)(nil)
	_ syscall.Conn       = (*rioconn.UDPConn)(nil)
)

func TestListenUDP(t *testing.T) {
	tests := []struct {
		network           string
		address           string
		wantLocalAddrPort netip.AddrPort
		wantDualStack     bool
		specificPort      bool // listen on a specific port instead of the one in address
	}{
		{
			network: "udp", address: "127.0.0.1:0", wantLocalAddrPort: netip.MustParseAddrPort("127.0.0.1:0"),
		},
		{
			network: "udp4", address: "127.0.0.1:0", wantLocalAddrPort: netip.MustParseAddrPort("127.0.0.1:0"),
		},
		{
			network: "udp", address: "[::1]:0", wantLocalAddrPort: netip.MustParseAddrPort("[::1]:0"),
		},
		{
			network: "udp6", address: "[::1]:0", wantLocalAddrPort: netip.MustParseAddrPort("[::1]:0"),
		},
		{
			network: "udp", address: "0.0.0.0:0", wantLocalAddrPort: netip.MustParseAddrPort("[::]:0"), wantDualStack: true,
		},
		{
			network: "udp4", address: "0.0.0.0:0", wantLocalAddrPort: netip.MustParseAddrPort("0.0.0.0:0"),
		},
		{
			network: "udp", address: "[::]:0", wantLocalAddrPort: netip.MustParseAddrPort("[::]:0"), wantDualStack: true,
		},
		{
			network: "udp6", address: "[::]:0", wantLocalAddrPort: netip.MustParseAddrPort("[::]:0"),
		},
		{
			network: "udp", address: ":0", wantLocalAddrPort: netip.MustParseAddrPort("[::]:0"), wantDualStack: true,
		},
		{
			network: "udp4", address: ":0", wantLocalAddrPort: netip.MustParseAddrPort("0.0.0.0:0"),
		},
		{
			network: "udp6", address: ":0", wantLocalAddrPort: netip.MustParseAddrPort("[::]:0"),
		},
		{
			network: "udp", address: ":0", wantLocalAddrPort: netip.MustParseAddrPort("[::]:0"), wantDualStack: true, specificPort: true,
		},
		{
			network: "udp4", address: ":0", wantLocalAddrPort: netip.MustParseAddrPort("0.0.0.0:0"), specificPort: true,
		},
		{
			network: "udp6", address: ":0", wantLocalAddrPort: netip.MustParseAddrPort("[::]:0"), specificPort: true,
		},
	}
	for _, tt := range tests {
		name := tt.network + "/" + map[string]string{
			"127.0.0.1:0": "loopback4",
			"[::1]:0":     "loopback6",
			"0.0.0.0:0":   "unspecified4",
			"[::]:0":      "unspecified6",
			":0":          "no-host",
		}[tt.address]
		if tt.specificPort {
			name += "/specific-port"
		}
		t.Run(name, func(t *testing.T) {
			if tt.specificPort {
				// Ask for a port that was free a moment ago.
				port := freeUDPPort(t, tt.network)
				tt.address = fmt.Sprintf(":%d", port)
				tt.wantLocalAddrPort = netip.AddrPortFrom(tt.wantLocalAddrPort.Addr(), port)
			}
			addr, err := net.ResolveUDPAddr(tt.network, tt.address)
			if err != nil {
				t.Fatalf("ResolveUDPAddr(%q, %q) error: %v", tt.network, tt.address, err)
			}

			conn, err := rioconn.ListenUDP(tt.network, addr)
			if err != nil {
				t.Fatalf("ListenUDP(%q, %q) error: %v", tt.network, tt.address, err)
			}
			t.Cleanup(func() {
				err := conn.Close()
				if err != nil {
					t.Errorf("Close() error: %v", err)
				}
			})

			gotAddressPort := conn.LocalAddrPort()
			if wantAddress := tt.wantLocalAddrPort.Addr(); gotAddressPort.Addr().Compare(wantAddress) != 0 {
				t.Errorf("LocalAddrPort() Addr = %v; want %v", gotAddressPort.Addr(), tt.wantLocalAddrPort.Addr())
			}
			if wantPort := tt.wantLocalAddrPort.Port(); wantPort != 0 && gotAddressPort.Port() != wantPort {
				t.Errorf("LocalAddrPort() Port = %v; want %v", gotAddressPort.Port(), wantPort)
			}
			if gotDualStack := conn.IsDualStack(); gotDualStack != tt.wantDualStack {
				t.Errorf("IsDualStack() = %v; want %v", gotDualStack, tt.wantDualStack)
			}
		})
	}
}

func TestListenUDPFamilyMismatch(t *testing.T) {
	tests := []struct {
		name    string
		network string
		ip      net.IP
		want    netip.Addr // the zero value means an error is expected
	}{
		{name: "udp4/IPv6", network: "udp4", ip: net.IPv6loopback},
		{name: "udp4/IPv6-unspecified", network: "udp4", ip: net.IPv6unspecified},
		{name: "udp6/IPv4", network: "udp6", ip: net.IPv4(127, 0, 0, 1)},
		{name: "udp6/IPv4-unspecified", network: "udp6", ip: net.IPv4zero, want: netip.IPv6Unspecified()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := rioconn.ListenUDP(tt.network, &net.UDPAddr{IP: tt.ip})
			if err == nil {
				defer conn.Close()
			}
			if !tt.want.IsValid() {
				if err == nil {
					t.Fatalf("ListenUDP(%q, %v): got %v; want an error", tt.network, tt.ip, conn.LocalAddrPort())
				}
				return
			}
			if err != nil {
				t.Fatalf("ListenUDP(%q, %v): %v", tt.network, tt.ip, err)
			}
			if got := conn.LocalAddrPort().Addr(); got != tt.want {
				t.Errorf("LocalAddrPort() Addr = %v; want %v", got, tt.want)
			}
			if conn.IsDualStack() {
				t.Error("IsDualStack() = true; want false")
			}
		})
	}
}

func TestUDPSendReceiveBatch(t *testing.T) {
	const defaultBatchSize = 64

	t.Parallel()

	tests := []struct {
		name             string
		network          string
		pattern          []int
		iterations       int
		sendBatchSize    int
		receiveBatchSize int
		uso              bool
		usoMaxSegments   int
	}{
		{
			name:    "udp4/single",
			network: "udp4",
			pattern: []int{1312},
		},
		{
			name:       "udp4/batch",
			network:    "udp4",
			pattern:    []int{1312},
			iterations: 1024,
		},
		{
			name:    "udp4/single/max",
			network: "udp4",
			pattern: []int{rioconn.MaxUDPPayloadIPv4},
		},
		{
			name:       "udp4/batch/max",
			network:    "udp4",
			pattern:    []int{rioconn.MaxUDPPayloadIPv4},
			iterations: 1024,
		},
		{
			name:    "udp6/single",
			network: "udp6",
			pattern: []int{1312},
		},
		{
			name:       "udp6/batch",
			network:    "udp6",
			pattern:    []int{1312},
			iterations: 1024,
		},
		{
			name:    "udp6/single/max",
			network: "udp6",
			pattern: []int{rioconn.MaxUDPPayloadIPv6},
		},
		{
			name:       "udp6/batch/max",
			network:    "udp6",
			pattern:    []int{rioconn.MaxUDPPayloadIPv6},
			iterations: 10,
		},
		{
			name:       "udp4/batch/uso/small",
			network:    "udp4",
			pattern:    []int{20},
			iterations: 1024,
			uso:        true,
		},
		{
			name:           "udp4/batch/uso/max-segments",
			network:        "udp4",
			pattern:        []int{20},
			iterations:     1024,
			uso:            true,
			usoMaxSegments: 4,
		},
		{
			name:       "udp6/batch/uso",
			network:    "udp6",
			pattern:    []int{1312},
			iterations: 10,
			uso:        true,
		},
		{
			name:       "udp6/batch/max/uso",
			network:    "udp6",
			pattern:    []int{rioconn.MaxUDPPayloadIPv6},
			iterations: 10,
			uso:        true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			skipUnlessOffloads(t, tt.uso, false)
			udpSendReceiveBatch(t,
				tt.pattern, max(1, tt.iterations),
				cmp.Or(tt.sendBatchSize, defaultBatchSize),
				cmp.Or(tt.receiveBatchSize, defaultBatchSize),
				tt.network, tt.network,
				[]rioconn.UDPOption{
					rioconn.USO(tt.uso),
					rioconn.USOMaxSegments(tt.usoMaxSegments),
				}, nil,
			)
		})
	}
}

func TestUSOMaxSegments(t *testing.T) {
	tests := []struct {
		name string
		opts []rioconn.UDPOption
		want int
	}{
		{name: "no-uso", want: 1},
		{name: "no-uso/max-segments", opts: []rioconn.UDPOption{rioconn.USOMaxSegments(4)}, want: 1},
		{name: "uso", opts: []rioconn.UDPOption{rioconn.USO(true)}, want: 0}, // no limit
		{name: "uso/max-segments", opts: []rioconn.UDPOption{rioconn.USO(true), rioconn.USOMaxSegments(4)}, want: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0), tt.opts...)
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer conn.Close()
			if got := conn.Config().USO().MaxSegments(); got != tt.want {
				t.Errorf("MaxSegments() = %d; want %d", got, tt.want)
			}
		})
	}
}

func FuzzUDPSendReceiveBatch(f *testing.F) {
	batchSizes := []uint16{1, 64}
	packetSizes := []uint16{0, 1, 64, 1312, 9000, rioconn.MaxUDPPayloadIPv4}
	numIterations := []uint16{1024}
	uso := []bool{false, true}
	uro := []bool{false, true}

	for _, packetLen := range packetSizes {
		for _, numIter := range numIterations {
			for _, batchSize := range batchSizes {
				for _, usoEnabled := range uso {
					for _, uroEnabled := range uro {
						f.Add(packetLen, numIter, batchSize, batchSize, usoEnabled, uroEnabled)
					}
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, packetLen, numIterations, sendBatchSize, receiveBatchSize uint16, usoEnabled, uroEnabled bool) {
		network := "udp4"
		maxPacketLen := uint16(rioconn.MaxUDPPayloadIPv4)

		if packetLen > maxPacketLen {
			t.Skipf("packetLen is too large: %d", packetLen)
		}
		if numIterations > 10_000 {
			t.Skipf("numIterations is too large: %d", numIterations)
		}
		if sendBatchSize == 0 || sendBatchSize > 1024 {
			t.Skipf("sendBatchSize is out of range: %d", sendBatchSize)
		}
		if receiveBatchSize == 0 || receiveBatchSize > 1024 {
			t.Skipf("receiveBatchSize is out of range: %d", receiveBatchSize)
		}

		skipUnlessOffloads(t, usoEnabled, uroEnabled)

		packetLengthPattern := []int{int(packetLen)}
		udpSendReceiveBatch(t, packetLengthPattern, int(numIterations),
			int(sendBatchSize), int(receiveBatchSize), network, network,
			[]rioconn.UDPOption{
				rioconn.RxMemoryLimit(128 << 10),
				rioconn.TxMemoryLimit(512 << 10),
				rioconn.USO(usoEnabled),
			},
			[]rioconn.UDPOption{
				rioconn.RxMemoryLimit(512 << 10),
				rioconn.TxMemoryLimit(128 << 10),
				rioconn.URO(uroEnabled),
			},
		)
	})
}

// udpSendReceiveBatch sends and receives batches of UDP packets between two
// [rioconn.UDPConn] instances over the loopback interface.
//
// It uses the provided packet length pattern, iteration count,
// batch sizes, networks, and connection options.
func udpSendReceiveBatch(
	tb testing.TB,
	packetLengthPattern []int,
	numIterations int,
	sendBatchSize, receiveBatchSize int,
	senderNetwork, receiverNetwork string,
	senderOpts, receiverOpts []rioconn.UDPOption,
) {
	stopMsg := []byte("STOP")

	// Do not allocate buffers larger than needed for the test.
	maxPacketLen := max(len(stopMsg), slices.Max(packetLengthPattern))

	// Let both ends handle the largest packet we are going to send.
	senderOpts = append([]rioconn.UDPOption{
		rioconn.TxMaxPayloadLen(uintptr(maxPacketLen)),
	}, senderOpts...)
	receiverOpts = append([]rioconn.UDPOption{
		rioconn.RxMaxPayloadLen(uintptr(maxPacketLen)),
	}, receiverOpts...)

	sender, err := rioconn.ListenUDP(senderNetwork, loopbackUDPAddr(senderNetwork, 0), senderOpts...)
	if err != nil {
		tb.Fatalf("ListenUDP(%s, nil) error: %v", senderNetwork, err)
	}
	defer sender.Close()

	receiver, err := rioconn.ListenUDP(receiverNetwork, loopbackUDPAddr(receiverNetwork, 0), receiverOpts...)
	if err != nil {
		tb.Fatalf("ListenUDP(%s, nil) error: %v", receiverNetwork, err)
	}
	defer receiver.Close()

	outBuffs := make([][]byte, sendBatchSize)
	for i := range outBuffs {
		outBuffs[i] = make([]byte, maxPacketLen)
	}

	inSlab := make([]byte, batching.ReadSlabMultiple)
	inPackets := make([]batching.ReceivedPacket, receiveBatchSize)

	packetsReceived := 0 // owned by the reader until readerResult is closed
	readerResult := make(chan error, 1)
	readerDone := make(chan struct{})
	writerResult := make(chan error, 1)

	go func() {
		defer close(writerResult)

		dstAddr := receiver.LocalAddrPort()

		bytes := 0
		packets := 0
		iteration := 0
		for iteration < numIterations {
			outBuffs := outBuffs[:cap(outBuffs)]
			for k := range outBuffs {
				packetLen := packetLengthPattern[packets%len(packetLengthPattern)]
				out := outBuffs[k][:packetLen]
				outBuffs[k] = out
				for j := 0; j < packetLen; j++ {
					out[j] = byte('A' + bytes%26)
					bytes++
				}
				packets++
				if packets%len(packetLengthPattern) == 0 {
					iteration++
				}
				if iteration >= numIterations {
					outBuffs = outBuffs[:k+1]
					break
				}
			}
			if err := sender.WriteBatchTo(outBuffs, dstAddr, packet.GeneveHeader{}, 0); err != nil {
				writerResult <- fmt.Errorf("failed to send batch #%d: %w", iteration, err)
				return
			}
		}

		tb.Logf("Writer done sending %d packets and %d bytes in %d iterations", packets, bytes, iteration)
		tb.Logf("Sending STOP messages to signal the reader to stop")
		for {
			select {
			case <-readerDone:
				tb.Logf("Reader has stopped, no need to send more STOP messages")
				return
			default:
			}

			if _, err := sender.WriteTo(stopMsg, net.UDPAddrFromAddrPort(dstAddr)); err != nil {
				writerResult <- fmt.Errorf("failed to send a STOP message: %w", err)
				return
			}
		}
	}()

	go func() {
		defer close(readerResult)
		defer close(readerDone)

		for {
			n, err := receiver.ReadBatch(inSlab, inPackets)
			if err != nil {
				readerResult <- fmt.Errorf("ReadBatch() error: %w", err)
				return
			}
			for _, pkt := range inPackets[:n] {
				data := inSlab[pkt.Offset : pkt.Offset+pkt.Size]
				if bytes.Equal(data, stopMsg) {
					tb.Logf("Received a STOP message, reader is stopping")
					return
				}
				// The receiver drops packets that arrive while it has no outstanding
				// receive requests, so we cannot expect to receive all of them.
				// But those we do receive must be intact.
				if !slices.Contains(packetLengthPattern, len(data)) {
					readerResult <- fmt.Errorf("unexpected packet length: got %d, want one of %v",
						len(data), packetLengthPattern)
					return
				}
				for j := 1; j < len(data); j++ {
					if expectedByte := byte('A' + (data[j-1]-'A'+1)%26); data[j] != expectedByte {
						readerResult <- fmt.Errorf("unexpected byte at position %d of packet #%d: got %v, want %v",
							j, packetsReceived, data[j], expectedByte)
						return
					}
				}
				packetsReceived++
			}
		}
	}()

	if err := <-writerResult; err != nil {
		tb.Fatalf("writer error: %v", err)
	}
	if err := <-readerResult; err != nil {
		tb.Fatalf("reader error: %v", err)
	}
	tb.Logf("Reader received %d packets", packetsReceived)
	if packetsReceived == 0 && numIterations != 0 {
		// The first packet always has a receive request waiting for it.
		tb.Fatalf("reader received no packets")
	}
}

func TestUDPReadWrite(t *testing.T) {
	sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	receiver, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer receiver.Close()

	message := []byte("Hello, world!")

	n, err := sender.WriteTo(message, net.UDPAddrFromAddrPort(receiver.LocalAddrPort()))
	if err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if n != len(message) {
		t.Fatalf("WriteTo: wrote %d bytes, want %d", n, len(message))
	}

	buf := make([]byte, 1024)
	n, addr, err := receiver.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], message) {
		t.Fatalf("ReadFrom: got %q, want %q", buf[:n], message)
	}
	if addr.String() != net.UDPAddrFromAddrPort(sender.LocalAddrPort()).String() {
		t.Fatalf("ReadFrom: got addr %v, want %v", addr, sender.LocalAddrPort())
	}
}

func TestUDPReadFromUDPAddrPort(t *testing.T) {
	sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	receiver, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer receiver.Close()

	message := []byte("Hello, world!")

	n, err := sender.WriteToUDPAddrPort(message, receiver.LocalAddrPort())
	if err != nil {
		t.Fatalf("WriteToUDPAddrPort: %v", err)
	}
	if n != len(message) {
		t.Fatalf("WriteToUDPAddrPort: wrote %d bytes, want %d", n, len(message))
	}

	buf := make([]byte, 1024)
	n, addr, err := receiver.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("ReadFromUDPAddrPort: %v", err)
	}
	if !bytes.Equal(buf[:n], message) {
		t.Fatalf("ReadFromUDPAddrPort: got %q, want %q", buf[:n], message)
	}
	if addr != sender.LocalAddrPort() {
		t.Fatalf("ReadFromUDPAddrPort: got addr %v, want %v", addr, sender.LocalAddrPort())
	}
}

func TestUDPWriteToIPv4In6(t *testing.T) {
	sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	receiver, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer receiver.Close()

	// A [net.UDPAddr] usually holds an IPv4 address in its 16-byte form.
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(receiver.LocalAddrPort().Port())}
	message := []byte("Hello, world!")
	if _, err := sender.WriteTo(message, dst); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}

	buf := make([]byte, 1024)
	n, _, err := receiver.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], message) {
		t.Fatalf("ReadFrom: got %q, want %q", buf[:n], message)
	}
}

func TestUDPDualStack(t *testing.T) {
	// Like [net.ListenUDP], listening on an unspecified address of either
	// family with the "udp" network accepts both IPv4 and IPv6 packets.
	for name, ip := range map[string]net.IP{
		"no-ip":        nil,
		"unspecified4": net.IPv4zero,
		"unspecified6": net.IPv6unspecified,
	} {
		t.Run(name, func(t *testing.T) {
			receiver, err := rioconn.ListenUDP("udp", &net.UDPAddr{IP: ip})
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer receiver.Close()
			port := receiver.LocalAddrPort().Port()

			for _, network := range []string{"udp4", "udp6"} {
				sender, err := rioconn.ListenUDP(network, loopbackUDPAddr(network, 0))
				if err != nil {
					t.Fatalf("ListenUDP(%s): %v", network, err)
				}
				defer sender.Close()

				dst := netip.AddrPortFrom(sender.LocalAddrPort().Addr(), port)
				message := []byte("Hello from " + network)
				if _, err := sender.WriteToUDPAddrPort(message, dst); err != nil {
					t.Fatalf("WriteToUDPAddrPort(%s): %v", network, err)
				}
				buf := make([]byte, 1024)
				n, addr, err := receiver.ReadFromUDPAddrPort(buf)
				if err != nil {
					t.Fatalf("ReadFromUDPAddrPort: %v", err)
				}
				if !bytes.Equal(buf[:n], message) {
					t.Errorf("ReadFromUDPAddrPort: got %q, want %q", buf[:n], message)
				}
				// IPv4 senders show up as IPv4-mapped IPv6 addresses.
				if got, want := addr.Addr().Unmap(), sender.LocalAddrPort().Addr(); got != want || addr.Port() != sender.LocalAddrPort().Port() {
					t.Errorf("ReadFromUDPAddrPort: got addr %v, want %v", addr, sender.LocalAddrPort())
				}
				// And we can reply to them.
				if _, err := receiver.WriteToUDPAddrPort(message, addr); err != nil {
					t.Fatalf("WriteToUDPAddrPort(reply to %s): %v", network, err)
				}
				if n, _, err = sender.ReadFromUDPAddrPort(buf); err != nil || !bytes.Equal(buf[:n], message) {
					t.Errorf("ReadFromUDPAddrPort(reply to %s): got (%q, %v), want %q", network, buf[:n], err, message)
				}
			}
		})
	}
}

func TestUDPTxErrorHandler(t *testing.T) {
	type txError struct {
		dst netip.AddrPort
		err error
	}
	txErrors := make(chan txError, 1)
	sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0),
		rioconn.TxErrorHandler(func(dst netip.AddrPort, err error) {
			select {
			case txErrors <- txError{dst, err}:
			default:
			}
		}))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	// An IPv4 socket cannot send to an IPv6 address,
	// but a batch write only queues the packets and succeeds.
	badDst := netip.MustParseAddrPort("[::1]:9")
	if err := sender.WriteBatchTo([][]byte{[]byte("x")}, badDst, packet.GeneveHeader{}, 0); err != nil {
		t.Fatalf("WriteBatchTo: %v", err)
	}
	// The error is reported by a subsequent write.
	timeout := time.After(10 * time.Second)
	for {
		if _, err := sender.WriteToUDPAddrPort([]byte("x"), sender.LocalAddrPort()); err != nil {
			t.Fatalf("WriteToUDPAddrPort: %v", err)
		}
		select {
		case got := <-txErrors:
			if got.dst != badDst || got.err == nil {
				t.Fatalf("TxErrorHandler: got (%v, %v); want (%v, non-nil error)", got.dst, got.err, badDst)
			}
			t.Logf("TxErrorHandler: %v: %v", got.dst, got.err)
			return
		case <-timeout:
			t.Fatal("TxErrorHandler was not called")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestUDPTxErrorHandlerDualStack(t *testing.T) {
	txErrors := make(chan netip.AddrPort, 1)
	sender, err := rioconn.ListenUDP("udp", nil,
		rioconn.TxErrorHandler(func(dst netip.AddrPort, err error) {
			select {
			case txErrors <- dst:
			default:
			}
		}))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	// There is no route to this address. A dual-stack socket sends to it
	// as to an IPv4-mapped IPv6 address, but the handler must get
	// the address as we wrote it.
	badDst := netip.MustParseAddrPort("240.0.0.1:9")
	timeout := time.After(10 * time.Second)
	for {
		if err := sender.WriteBatchTo([][]byte{[]byte("x")}, badDst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo: %v", err)
		}
		select {
		case got := <-txErrors:
			if got != badDst {
				t.Fatalf("TxErrorHandler: got %v; want %v", got, badDst)
			}
			return
		case <-timeout:
			t.Fatal("TxErrorHandler was not called")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestUDPWriteImmediateError(t *testing.T) {
	handlerCalled := make(chan netip.AddrPort, 1)
	sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0),
		rioconn.TxErrorHandler(func(dst netip.AddrPort, err error) {
			select {
			case handlerCalled <- dst:
			default:
			}
		}))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	// An IPv4 socket cannot send to an IPv6 address. Unlike a batch write,
	// a single-packet write reports that itself, as a regular socket does.
	badDst := netip.MustParseAddrPort("[::1]:9")
	if _, err := sender.WriteToUDPAddrPort([]byte("x"), badDst); err == nil {
		t.Errorf("WriteToUDPAddrPort(%v): got nil error", badDst)
	} else {
		t.Logf("WriteToUDPAddrPort(%v): %v", badDst, err)
	}
	if _, err := sender.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(badDst)); err == nil {
		t.Errorf("WriteTo(%v): got nil error", badDst)
	}

	// Writes that can be sent still succeed, and the errors
	// returned above are not reported to the handler as well.
	for range 3 {
		if _, err := sender.WriteToUDPAddrPort([]byte("x"), sender.LocalAddrPort()); err != nil {
			t.Fatalf("WriteToUDPAddrPort: %v", err)
		}
	}
	select {
	case dst := <-handlerCalled:
		t.Errorf("TxErrorHandler was called for %v", dst)
	default:
	}
}

func TestUDPReadSkipsOversizedPackets(t *testing.T) {
	sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	// Use a small Rx memory limit, so that the oversized packets
	// below outnumber the receive requests.
	receiver, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0),
		rioconn.RxMaxPayloadLen(100), rioconn.RxMemoryLimit(4096))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer receiver.Close()

	message := []byte("Hello, world!")
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 1024)
		n, _, err := receiver.ReadFrom(buf)
		if err == nil && !bytes.Equal(buf[:n], message) {
			err = fmt.Errorf("got %q, want %q", buf[:n], message)
		}
		readErr <- err
	}()

	send := func(p []byte) {
		t.Helper()
		if _, err := sender.WriteToUDPAddrPort(p, receiver.LocalAddrPort()); err != nil {
			t.Fatalf("WriteToUDPAddrPort: %v", err)
		}
		time.Sleep(time.Millisecond) // let the reader keep up
	}
	oversized := make([]byte, 200)
	for range 64 {
		send(oversized)
	}
	timeout := time.After(10 * time.Second)
	for {
		send(message)
		select {
		case err := <-readErr:
			if err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}
			return
		case <-timeout:
			t.Fatal("ReadFrom did not return")
		default:
		}
	}
}

func TestUDPCloseDuringOversizedFlood(t *testing.T) {
	sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sender.Close()

	receiver, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0), rioconn.RxMaxPayloadLen(100))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer receiver.Close()

	// Keep the reader busy skipping oversized packets...
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		oversized := make([]byte, 200)
		for {
			select {
			case <-stop:
				return
			default:
				sender.WriteToUDPAddrPort(oversized, receiver.LocalAddrPort())
			}
		}
	}()
	readErr := make(chan error, 1)
	go func() {
		_, _, err := receiver.ReadFrom(make([]byte, 1024))
		readErr <- err
	}()
	time.Sleep(100 * time.Millisecond)

	// ...and check that it still notices that the connection is closed.
	closed := make(chan error, 1)
	go func() { closed <- receiver.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
	if err := <-readErr; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom: got %v; want %v", err, net.ErrClosed)
	}
}

func TestUDPCloseUnblocksRead(t *testing.T) {
	conn, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer conn.Close()

	readErr := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 1024))
		readErr <- err
	}()

	time.Sleep(10 * time.Millisecond) // let the reader block
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-readErr; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom: got %v; want %v", err, net.ErrClosed)
	}
	if _, _, err := conn.ReadFrom(make([]byte, 1024)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom after Close: got %v; want %v", err, net.ErrClosed)
	}
	if _, err := conn.WriteToUDPAddrPort([]byte("hi"), conn.LocalAddrPort()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteToUDPAddrPort after Close: got %v; want %v", err, net.ErrClosed)
	}
}

func TestUDPReadFromCoalesced(t *testing.T) {
	tests := []struct {
		name         string
		senderOpts   []rioconn.UDPOption
		receiverOpts []rioconn.UDPOption
	}{
		{
			name: "default-sizes",
			// Have enough receive requests for all packets, in case they are not coalesced.
			receiverOpts: []rioconn.UDPOption{rioconn.RxMemoryLimit(8 << 20)},
		},
		{
			name:       "limited-sizes",
			senderOpts: []rioconn.UDPOption{rioconn.USOMaxOffloadSize(1024)},
			// The receive requests cannot hold more than the maximum coalesce size,
			// so packets would be lost if the limit were not applied.
			receiverOpts: []rioconn.UDPOption{rioconn.UROMaxCoalesceSize(1024), rioconn.RxMaxPayloadLen(1024)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			skipUnlessOffloads(t, true, true)
			sender, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0),
				append([]rioconn.UDPOption{rioconn.USO(true)}, tt.senderOpts...)...)
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer sender.Close()

			receiver, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0),
				append([]rioconn.UDPOption{rioconn.URO(true)}, tt.receiverOpts...)...)
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer receiver.Close()
			t.Logf("USO max offload size: %d, URO max coalesce size: %d",
				sender.Config().USO().MaxOffloadSize(), receiver.Config().URO().MaxCoalesceSize())

			// Send a batch of equally sized packets, which the sender coalesces
			// into as few sends as possible and the receiver may receive coalesced...
			buffs := make([][]byte, 64)
			for i := range buffs {
				buffs[i] = bytes.Repeat([]byte{byte(i)}, 100)
			}
			if err := sender.WriteBatchTo(buffs, receiver.LocalAddrPort(), packet.GeneveHeader{}, 0); err != nil {
				t.Fatalf("WriteBatchTo: %v", err)
			}

			// ...and read them back one at a time.
			buf := make([]byte, 1024)
			for i := range buffs {
				n, addr, err := receiver.ReadFromUDPAddrPort(buf)
				if err != nil {
					t.Fatalf("ReadFromUDPAddrPort: %v", err)
				}
				if !bytes.Equal(buf[:n], buffs[i]) {
					t.Fatalf("packet %d: got %v, want %v", i, buf[:n], buffs[i])
				}
				if addr != sender.LocalAddrPort() {
					t.Fatalf("packet %d: got addr %v, want %v", i, addr, sender.LocalAddrPort())
				}
			}
		})
	}
}

// freeUDPPort returns a UDP port that is not in use on the given network.
// skipUnlessOffloads skips the test if it needs USO or URO,
// and the system does not support it.
func skipUnlessOffloads(tb testing.TB, uso, uro bool) {
	tb.Helper()
	if !uso && !uro {
		return
	}
	conn, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0), rioconn.USO(uso), rioconn.URO(uro))
	if err != nil {
		tb.Fatalf("ListenUDP: %v", err)
	}
	defer conn.Close()
	if uso && !conn.Config().USO().Enabled() {
		tb.Skip("USO is not supported")
	}
	if uro && !conn.Config().URO().Enabled() {
		tb.Skip("URO is not supported")
	}
}

func freeUDPPort(t *testing.T, network string) uint16 {
	t.Helper()
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		t.Fatalf("net.ListenUDP(%q): %v", network, err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

func loopbackUDPAddr(network string, port int) *net.UDPAddr {
	switch network {
	case "udp4":
		return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	case "udp6":
		return &net.UDPAddr{IP: net.IPv6loopback, Port: port}
	default:
		panic(fmt.Sprintf("unsupported network: %s", network))
	}
}

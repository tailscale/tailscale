// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// readSNI returns the SNI server name from the TLS ClientHello at the front of
// br, without consuming any bytes from br: the ClientHello (and everything
// after it) remains buffered for forwarding.
//
// It works by replaying the buffered bytes through a one-shot [tls.Server]
// handshake whose GetConfigForClient captures the ServerName and then aborts.
// Because the bytes are peeked from the bufio.Reader, the underlying stream is
// left untouched for the real TLS terminator downstream.
func readSNI(br *bufio.Reader) (string, error) {
	// Read exactly the first TLS record (the ClientHello) and no more: peeking a
	// fixed larger window would block waiting for bytes the client hasn't sent
	// (a ClientHello is often well under 1 KiB), stalling the whole relay. The
	// TLS record header is 5 bytes: content type (1) + version (2) + length (2).
	hdr, err := br.Peek(5)
	if err != nil {
		return "", fmt.Errorf("read TLS record header: %w", err)
	}
	if hdr[0] != 0x16 { // handshake record
		return "", errors.New("not a TLS handshake record")
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen == 0 || recLen > (1<<14) { // max TLS record is 16 KiB
		return "", fmt.Errorf("implausible TLS record length %d", recLen)
	}
	// Peek the full record (header + body). Peek blocks only until these bytes
	// arrive, which the client has already sent as its first flight.
	hello, err := br.Peek(5 + recLen)
	if err != nil {
		return "", fmt.Errorf("read ClientHello record: %w", err)
	}
	if sni, ok := sniFromClientHello(hello); ok {
		return sni, nil
	}
	return "", errors.New("no SNI found in ClientHello")
}

// sniFromClientHello attempts to extract the SNI from a (possibly partial)
// ClientHello record. It returns ok=false if more bytes are needed or no SNI is
// present.
func sniFromClientHello(raw []byte) (sni string, ok bool) {
	if len(raw) == 0 {
		return "", false
	}
	var serverName string
	err := tls.Server(&replayConn{r: raw}, &tls.Config{
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName = hi.ServerName
			return nil, errStopHandshake
		},
	}).HandshakeContext(context.Background())
	if serverName != "" {
		return serverName, true
	}
	// errStopHandshake means we saw the ClientHello but it carried no SNI.
	if errors.Is(err, errStopHandshake) {
		return "", false
	}
	// Any other error (e.g. incomplete record) means we need more bytes.
	return "", false
}

var errStopHandshake = errors.New("stop handshake after ClientHello")

// replayConn is a read-only net.Conn that serves raw to the TLS parser and
// fails all writes, so the handshake stops right after the ClientHello is
// parsed.
type replayConn struct {
	r   []byte
	off int
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.off >= len(c.r) {
		return 0, io.EOF
	}
	n := copy(p, c.r[c.off:])
	c.off += n
	return n, nil
}
func (c *replayConn) Write(p []byte) (int, error)        { return 0, errStopHandshake }
func (c *replayConn) Close() error                       { return nil }
func (c *replayConn) LocalAddr() net.Addr                { return dummyAddr{} }
func (c *replayConn) RemoteAddr() net.Addr               { return dummyAddr{} }
func (c *replayConn) SetDeadline(time.Time) error        { return nil }
func (c *replayConn) SetReadDeadline(time.Time) error    { return nil }
func (c *replayConn) SetWriteDeadline(time.Time) error   { return nil }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "replay" }
func (dummyAddr) String() string  { return "replay" }

// bufferedConn is a net.Conn whose reads are served from a bufio.Reader that may
// hold bytes already read from the underlying conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

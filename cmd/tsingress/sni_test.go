// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// clientHelloBytes returns the raw bytes a real TLS client sends as its first
// flight for the given SNI. It drives a tls.Client whose underlying transport
// captures the first Write (the ClientHello record) and then fails, which
// unblocks the handshake goroutine.
func clientHelloBytes(t *testing.T, serverName string) []byte {
	t.Helper()
	rec := &recordWriteConn{got: make(chan []byte, 1)}
	cl := tls.Client(rec, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	go cl.Handshake()
	select {
	case b := <-rec.got:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ClientHello")
		return nil
	}
}

// recordWriteConn is a net.Conn that captures the first Write (the TLS
// ClientHello is written as a single record) and then stops the handshake.
type recordWriteConn struct {
	got  chan []byte
	once sync.Once
}

func (c *recordWriteConn) Read(p []byte) (int, error)  { return 0, io.EOF }
func (c *recordWriteConn) Write(p []byte) (int, error) {
	c.once.Do(func() { c.got <- append([]byte(nil), p...) })
	return 0, io.ErrClosedPipe
}
func (c *recordWriteConn) Close() error                      { return nil }
func (c *recordWriteConn) LocalAddr() net.Addr               { return dummyAddr{} }
func (c *recordWriteConn) RemoteAddr() net.Addr              { return dummyAddr{} }
func (c *recordWriteConn) SetDeadline(t time.Time) error     { return nil }
func (c *recordWriteConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *recordWriteConn) SetWriteDeadline(t time.Time) error { return nil }

func TestReadSNI(t *testing.T) {
	const want = "myapp.example.ts.net"
	hello := clientHelloBytes(t, want)
	if len(hello) == 0 {
		t.Fatal("captured empty ClientHello")
	}

	// Feed the ClientHello followed by trailing bytes that must remain
	// available after the peek.
	const trailer = "TRAILING-APPLICATION-DATA"
	stream := append(append([]byte{}, hello...), []byte(trailer)...)
	br := bufio.NewReader(bytes.NewReader(stream))

	got, err := readSNI(br)
	if err != nil {
		t.Fatalf("readSNI: %v", err)
	}
	if got != want {
		t.Fatalf("SNI = %q, want %q", got, want)
	}

	// The whole stream, including the ClientHello, must still be readable: the
	// peek must not have consumed anything.
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if !bytes.Equal(rest, stream) {
		t.Fatalf("stream after peek lost bytes: got %d bytes, want %d", len(rest), len(stream))
	}
}

func TestReadSNINonTLS(t *testing.T) {
	br := bufio.NewReader(bytes.NewReader([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")))
	if _, err := readSNI(br); err == nil {
		t.Fatal("expected error for non-TLS input")
	}
}

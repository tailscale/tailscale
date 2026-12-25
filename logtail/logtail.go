// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_logtail

// Package logtail sends logs to log.tailscale.com.
package logtail

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"expvar"
	"fmt"
	"io"
	"iter"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creachadair/msync/trigger"
	"tailscale.com/envknob"
	"tailscale.com/metrics"
	"tailscale.com/net/netmon"
	"tailscale.com/net/sockstats"
	"tailscale.com/tstime"
	tslogger "tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/mak"
	"tailscale.com/util/set"
	"tailscale.com/util/truncate"
	"tailscale.com/util/zstdframe"
)

// maxSize is the maximum size that a single log entry can be.
// It is also the maximum body size that may be uploaded at a time.
const maxSize = 256 << 10

// maxTextSize is the maximum size for a text log message.
// Note that JSON log messages can be as large as maxSize.
const maxTextSize = 16 << 10

// bufferSize is the typical buffer size to retain.
// It is large enough to handle most log messages,
// but not too large to be a notable waste of memory if retained forever.
const bufferSize = 4 << 10

// newLogger constructs a *Logger from cfg, applying defaults, but does not start
// the background uploading goroutine. It is shared by [NewLogger] and the
// stateless [UploadLogs].
func newLogger(cfg Config) *Logger {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://" + DefaultHost
	}
	if cfg.HTTPC == nil {
		cfg.HTTPC = http.DefaultClient
	}
	if cfg.Clock == nil {
		cfg.Clock = tstime.StdClock{}
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.Buffer == nil {
		cfg.Buffer = NewMemoryBuffer(256)
	}
	var procID uint32
	if cfg.IncludeProcID {
		keyBytes := make([]byte, 4)
		rand.Read(keyBytes)
		procID = binary.LittleEndian.Uint32(keyBytes)
		if procID == 0 {
			// 0 is the empty/off value, assign a different (non-zero) value to
			// make sure we still include an ID (actual value does not matter).
			procID = 7
		}
	}
	if s := envknob.String("TS_DEBUG_LOGTAIL_FLUSHDELAY"); s != "" {
		if delay, err := time.ParseDuration(s); err == nil {
			cfg.FlushDelayFn = func() time.Duration { return delay }
		} else {
			log.Fatalf("invalid TS_DEBUG_LOGTAIL_FLUSHDELAY: %v", err)
		}
	} else if cfg.FlushDelayFn == nil && envknob.Bool("IN_TS_TEST") {
		cfg.FlushDelayFn = func() time.Duration { return 0 }
	}

	var urlSuffix string
	if !cfg.CopyPrivateID.IsZero() {
		urlSuffix = "?copyId=" + cfg.CopyPrivateID.String()
	}
	logger := &Logger{
		privateID:      cfg.PrivateID,
		stderr:         cfg.Stderr,
		stderrLevel:    int64(cfg.StderrLevel),
		httpc:          cfg.HTTPC,
		url:            cfg.BaseURL + "/c/" + cfg.Collection + "/" + cfg.PrivateID.String() + urlSuffix,
		buffer:         cfg.Buffer,
		maxUploadSize:  cfg.MaxUploadSize,
		skipClientTime: cfg.SkipClientTime,
		drainWake:      make(chan struct{}, 1),
		flushChanged:   make(chan struct{}),
		flushDelayFn:   cfg.FlushDelayFn,
		clock:          cfg.Clock,
		metricsDelta:   cfg.MetricsDelta,

		procID:              procID,
		includeProcSequence: cfg.IncludeProcSequence,

		shutdownStart: make(chan struct{}),
		shutdownDone:  make(chan struct{}),
	}

	if cfg.Bus != nil {
		logger.eventClient = cfg.Bus.Client("logtail.Logger")
		// Subscribe to change deltas from NetMon to detect when the network comes up.
		eventbus.SubscribeFunc(logger.eventClient, logger.onChangeDelta)
	}
	logger.SetSockstatsLabel(sockstats.LabelLogtailLogger)
	logger.compressLogs = cfg.CompressLogs
	logger.disabled.Store(cfg.Disabled)

	return logger
}

// NewLogger returns a new Logger that splits logs as configured between local
// logging facilities and uploading to a log server in the background.
func NewLogger(cfg Config, logf tslogger.Logf) *Logger {
	logger := newLogger(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	logger.uploadCancel = cancel

	go logger.uploading(ctx)
	if envknob.Bool("TS_DEBUG_LOGTAIL") {
		logger.Write([]byte("logtail started"))
	}
	return logger
}

// Logtail is the reserved "logtail" metadata member of a [LogEntry].
//
// Zero-valued fields are omitted when an entry is uploaded. [UploadLogs] fills
// in any fields the caller leaves zero from its [Config] (e.g. ClientTime and
// ProcID), so most callers can leave this empty.
//
// AuthID is used only while an entry is buffered.
// [Logger] writes it into each entry from [Logger.SetAuthID] and
// strips it before the HTTP POST so it never appears
// in the payload the log server receives.
type Logtail struct {
	// ClientTime is the time the entry was generated. If zero, [UploadLogs]
	// fills it with the current time unless Config.SkipClientTime is set.
	ClientTime time.Time `json:"client_time,omitzero"`
	// ProcID is an ephemeral process identifier; see Config.IncludeProcID.
	ProcID uint32 `json:"proc_id,omitzero"`
	// ProcSeq is an ephemeral per-process sequence number; see
	// Config.IncludeProcSequence.
	ProcSeq uint64 `json:"proc_seq,omitzero"`
	// AuthID is an opaque authentication ID (see [Logger.SetAuthID]).
	// It is stripped before upload and is not part of the log payload.
	AuthID string `json:"auth_id,omitzero"`
}

// LogEntry is a single log entry to be uploaded via [UploadLogs].
//
// It marshals to a JSON object whose reserved "logtail" member carries the
// metadata in Logtail and whose remaining members are taken from Value, which
// is inlined at the top level alongside "logtail".
//
// Value must marshal to a JSON object: T must be a Go struct (or pointer to
// one), a Go map with a string key, or a [jsontext.Value] holding an object
// (for example jsontext.Value(`{"text":"hello"}`)). This is enforced when the
// entry is uploaded, not at compile time. Use T = [jsontext.Value] to mix
// differently-shaped payloads in a single upload.
type LogEntry[T any] struct {
	Logtail Logtail `json:"logtail,omitzero"`
	// The `inline` tag option was renamed to `embed` in Go 1.27's
	// encoding/json/v2, but the pinned go-json-experiment module
	// (used on older Go versions) only knows `inline`. Each
	// implementation ignores the option it doesn't know, so specify
	// both until we require Go 1.27 and drop `inline`.
	Value T `json:",inline,embed"`
}

// UploadLogs uploads entries to the log server described by conf and returns
// once they have all been sent (or an upload fails). It returns the number of
// entries that were successfully uploaded.
//
// It is a stateless alternative to [NewLogger] for callers that just want to
// push a batch of log entries without the background uploader, ring buffer,
// stderr echoing, or network-up gating that a [Logger] provides. Each entry is
// marshaled to JSON, its [Logtail] metadata is filled in from conf where the
// caller left it zero (honoring conf.SkipClientTime, conf.IncludeProcID, and
// conf.IncludeProcSequence), and entries are batched up to the server's maximum
// upload size and POSTed synchronously (compressed when conf.CompressLogs is
// set).
//
// Unlike [Logger], UploadLogs does not retry: if a batch fails to upload it
// returns the count of entries sent in prior batches and the error immediately,
// and any remaining entries are not sent. The conf.Stderr and conf.Bus fields
// are ignored.
func UploadLogs[T any](ctx context.Context, conf Config, entries iter.Seq[LogEntry[T]]) (int, error) {
	conf.Stderr = io.Discard // pure uploader: never echo to stderr
	conf.Bus = nil           // no netmon/eventbus subscription for a one-shot
	lg := newLogger(conf)

	maxLen := cmp.Or(lg.maxUploadSize, maxSize)

	// body accumulates a JSON array of encoded entries: "[e1,e2,...]".
	// The framing mirrors Logger.drainPending.
	body := make([]byte, 0, bufferSize) // reused across batches
	body = append(body, '[')

	// sent counts entries confirmed uploaded; pending counts entries
	// accumulated in body but not yet uploaded. A successful sendBatch moves
	// pending into sent.
	var sent, pending int
	sendBatch := func() error {
		if len(body) <= len("[") {
			return nil
		}
		out := bytes.TrimRight(body, ",")
		out = append(out, ']')
		origlen := -1 // sentinel value: uncompressed
		// Don't attempt to compress tiny bodies; not worth the CPU cycles.
		if lg.compressLogs && len(out) > 256 {
			zbody := zstdframe.AppendEncode(nil, out,
				zstdframe.FastestCompression, zstdframe.LowMemory(true))
			// Only send it compressed if the bandwidth savings are sufficient.
			if len(out)-len(zbody) > 64 {
				origlen = len(out)
				out = zbody
			}
		}
		// upload is synchronous, so it is safe to reuse body's backing array
		// for the next batch once upload returns.
		// UploadLogs does not use auth IDs; callers that need authenticated
		// uploads should use [Logger] with [Logger.SetAuthID].
		if _, err := lg.upload(ctx, out, origlen, ""); err != nil {
			return err
		}
		body = body[:len("[")]
		sent += pending
		pending = 0
		return nil
	}

	var procSeq uint64
	for e := range entries {
		if err := ctx.Err(); err != nil {
			return sent, err
		}

		// Fill in metadata from conf, preserving any caller-set values.
		if e.Logtail.ClientTime.IsZero() && !lg.skipClientTime {
			e.Logtail.ClientTime = lg.clock.Now().UTC()
		}
		if e.Logtail.ProcID == 0 {
			e.Logtail.ProcID = lg.procID
		}
		procSeq++
		if lg.includeProcSequence {
			e.Logtail.ProcSeq = procSeq
		}

		enc, err := jsonv2.Marshal(e)
		if err != nil {
			return sent, fmt.Errorf("logtail: encoding entry %d: %w", procSeq, err)
		}

		// Flush the current batch before adding an entry that would overflow it.
		if len(body) > len("[") && len(body)+len(enc) > maxLen {
			if err := sendBatch(); err != nil {
				return sent, err
			}
		}
		body = append(body, enc...)
		body = append(body, ',')
		pending++
	}
	err := sendBatch()
	return sent, err
}

// Logger writes logs, splitting them as configured between local
// logging facilities and uploading to a log server.
type Logger struct {
	stderr         io.Writer
	stderrLevel    int64 // accessed atomically
	httpc          *http.Client
	url            string
	skipClientTime bool
	netMonitor     *netmon.Monitor
	buffer         Buffer
	maxUploadSize  int
	drainWake      chan struct{}        // signal to speed up drain
	drainBuf       []byte               // owned by drainPending for reuse
	flushDelayFn   func() time.Duration // negative or zero return value to upload aggressively, or >0 to batch at this delay
	flushPending   atomic.Bool
	clock          tstime.Clock
	compressLogs   bool
	uploadCancel   func()
	explainedRaw   bool
	metricsDelta   func() string // or nil
	privateID      logid.PrivateID
	httpDoCalls    atomic.Int32
	sockstatsLabel atomicSocktatsLabel
	eventClient    *eventbus.Client
	networkIsUp    trigger.Cond // set/reset by netmon.ChangeDelta events

	procID              uint32
	includeProcSequence bool

	// disabled, when true, causes this logger to drop incoming log entries
	// without buffering or uploading. It is independent of the process-wide
	// Disable kill switch, which takes precedence. Toggled by SetEnabled.
	disabled atomic.Bool

	// authID is the current authentication ID to stamp onto new log entries
	// (see [Logger.SetAuthID]). Empty string means unauthenticated.
	authID atomic.Value // string

	// authTokens maps authID to a function that returns the Authorization
	// token to use when uploading a batch for that authID.
	// Guarded by authTokensMu.
	authTokensMu sync.Mutex
	authTokens   map[string]func() string

	// linePending is a line from Buffer.TryReadLine that was pulled into a
	// drain but belongs to the next upload batch (different auth_id).
	//
	// It aliases the buffer's returned slice. Buffer documents that the
	// slice is only valid until the next TryReadLine; that is safe here
	// because nextDrainLine is the sole TryReadLine call site, and it
	// always returns a non-nil linePending (clearing the field) before
	// calling TryReadLine again. Owned by the uploading goroutine.
	linePending []byte           // owned by [Logger.uploading] goroutine for use by [Logger.drainPending]
	lineBuf     bytes.Buffer     // owned by [Logger.uploading] goroutine for use by [Logger.appendEntry]
	lineDec     jsontext.Decoder // owned by [Logger.uploading] goroutine for use by [Logger.appendEntry]

	writeLock    sync.Mutex // guards procSequence, flushTimer, buffer.Write calls
	procSequence uint64
	flushTimer   tstime.TimerController // used when flushDelay is >0
	writeBuf     [bufferSize]byte       // owned by Write for reuse
	bytesBuf     bytes.Buffer           // owned by appendTextOrJSONLocked for reuse
	jsonDec      jsontext.Decoder       // owned by appendTextOrJSONLocked for reuse

	shutdownStartMu sync.Mutex    // guards the closing of shutdownStart
	shutdownStart   chan struct{} // closed when shutdown begins
	shutdownDone    chan struct{} // closed when shutdown complete

	// flushMu guards drainedGen and flushChanged. drainedGen is
	// incremented every time drainPending finds the buffer empty
	// with no batch in flight (see noteBufferDrained);
	// flushChanged is closed and replaced on each increment to
	// wake FlushContext waiters.
	flushMu      sync.Mutex
	drainedGen   uint64
	flushChanged chan struct{}

	// Metrics (see [Logger.ExpVar] for details).
	uploadCalls               expvar.Int
	failedCalls               expvar.Int
	uploadedBytes             expvar.Int
	uploadedUncompressedBytes expvar.Int
	uploadingTime             expvar.Int
}

type atomicSocktatsLabel struct{ p atomic.Uint32 }

func (p *atomicSocktatsLabel) Load() sockstats.Label       { return sockstats.Label(p.p.Load()) }
func (p *atomicSocktatsLabel) Store(label sockstats.Label) { p.p.Store(uint32(label)) }

// SetVerbosityLevel controls the verbosity level that should be
// written to stderr. 0 is the default (not verbose). Levels 1 or higher
// are increasingly verbose.
func (lg *Logger) SetVerbosityLevel(level int) {
	atomic.StoreInt64(&lg.stderrLevel, int64(level))
}

// SetNetMon sets the network monitor.
//
// It should not be changed concurrently with log writes and should
// only be set once.
func (lg *Logger) SetNetMon(lm *netmon.Monitor) {
	lg.netMonitor = lm
}

// SetSockstatsLabel sets the label used in sockstat logs to identify network traffic from this logger.
func (lg *Logger) SetSockstatsLabel(label sockstats.Label) {
	lg.sockstatsLabel.Store(label)
}

// SetAuthID specifies an arbitrary authentication ID
// (e.g., "nodeid:456") to annotate every subsequent log entry.
// This is deliberately an opaque ID to allow the application-layer
// decide how to associate particular authentication tokens
// to authentication IDs (see [Logger.RegisterAuthToken]).
//
// This ID is not uploaded as part of the log entry payload,
// but used at the moment of uploading to determine
// the authentication token to use when uploading.
//
// It is safe to concurrently call this method with other Logger methods.
func (lg *Logger) SetAuthID(id string) {
	lg.authID.Store(id)
}

// getAuthID returns the auth ID set by [Logger.SetAuthID].
func (lg *Logger) getAuthID() string {
	v, _ := lg.authID.Load().(string)
	return v
}

// RegisterAuthToken registers a dynamically-derived authToken to be called
// for uploading logs for a particular authID (see [Logger.SetAuthID]),
// replacing any previously registered authToken for the given authID.
// If authToken is nil or returns an empty string, then no authorization
// token is specified when uploading logs. It is permitted to register
// an authToken for an empty authID.
//
// It is safe to concurrently call this method with other Logger methods.
func (lg *Logger) RegisterAuthToken(authID string, authToken func() string) {
	lg.authTokensMu.Lock()
	defer lg.authTokensMu.Unlock()
	if authToken != nil {
		mak.Set(&lg.authTokens, authID, authToken)
	} else {
		delete(lg.authTokens, authID)
	}
}

// lookupAuthToken returns the Authorization token for authID, or "" if none.
func (lg *Logger) lookupAuthToken(authID string) string {
	lg.authTokensMu.Lock()
	fn := lg.authTokens[authID]
	lg.authTokensMu.Unlock()
	if fn == nil {
		return ""
	}
	return fn()
}

// PrivateID returns the logger's private log ID.
//
// It exists for internal use only.
func (lg *Logger) PrivateID() logid.PrivateID { return lg.privateID }

// Shutdown gracefully shuts down the logger while completing any
// remaining uploads.
//
// It will block, continuing to try and upload unless the passed
// context object interrupts it by being done.
// If the shutdown is interrupted, an error is returned.
func (lg *Logger) Shutdown(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			lg.uploadCancel()
			<-lg.shutdownDone
		case <-lg.shutdownDone:
		}
		close(done)
		lg.httpc.CloseIdleConnections()
	}()

	if lg.eventClient != nil {
		lg.eventClient.Close()
	}
	lg.shutdownStartMu.Lock()
	select {
	case <-lg.shutdownStart:
		lg.shutdownStartMu.Unlock()
		return nil
	default:
	}
	// Write the closing line before signaling shutdown, so the
	// uploader's final drain (which starts once shutdownStart is
	// closed) is guaranteed to see it.
	io.WriteString(lg, "logger closing down\n")
	close(lg.shutdownStart)
	lg.shutdownStartMu.Unlock()

	<-done

	return nil
}

// Close shuts down this logger object, the background log uploader
// process, and any associated goroutines.
//
// Deprecated: use Shutdown
func (lg *Logger) Close() {
	lg.Shutdown(context.Background())
}

// noteBufferDrained records that drainPending found the buffer
// empty. Since uploading only calls drainPending again after the
// previous batch's upload resolved, everything drained before
// this point has been uploaded (or dropped because the logger is
// disabled). FlushContext waits for a drainedGen newer than the
// one it observed on entry.
func (lg *Logger) noteBufferDrained() {
	lg.flushMu.Lock()
	defer lg.flushMu.Unlock()
	if lg.flushChanged == nil {
		lg.flushChanged = make(chan struct{})
	}
	lg.drainedGen++
	close(lg.flushChanged)
	lg.flushChanged = make(chan struct{})
}

// drainBlock is called by drainPending when there are no logs to drain.
//
// In typical operation, every call to the Write method unblocks and triggers a
// buffer.TryReadline, so logs are written with very low latency.
//
// If the caller specified FlushInterface, drainWake is only sent to
// periodically.
func (lg *Logger) drainBlock() (shuttingDown bool) {
	select {
	case <-lg.shutdownStart:
		return true
	case <-lg.drainWake:
	}
	return false
}

// drainPending drains and encodes a batch of logs from the buffer for upload.
// If no logs are available, drainPending blocks until logs are available.
//
// Every entry in the returned batch shares the same authID (the value of
// /logtail/auth_id when the entry was written). Entries with a different
// auth_id are held for a subsequent batch. Auth IDs are stripped from the
// body so they are never uploaded.
//
// The returned buffer is only valid until the next call to drainPending.
func (lg *Logger) drainPending() (b []byte, authID string) {
	b = lg.drainBuf[:0]
	b = append(b, '[')
	defer func() {
		b = bytes.TrimRight(b, ",")
		b = append(b, ']')
		lg.drainBuf = b
		if len(b) <= len("[]") {
			b = nil
		}
	}()

	maxLen := cmp.Or(lg.maxUploadSize, maxSize)
	// finalDrain is set once shutdown begins while blocked: make
	// one last non-blocking pass over whatever is buffered
	// (including the "logger closing down" line, which Shutdown
	// writes before signaling shutdown), then return instead of
	// blocking again.
	var finalDrain bool
	var batchAuthID string
	var batchStarted bool
	for len(b) < maxLen {
		line, err := lg.nextDrainLine()
		switch {
		case err == io.EOF:
			if len(b) == len("[") {
				lg.noteBufferDrained()
			}
			return b, batchAuthID
		case err != nil:
			// Synthesized error entries inherit the batch authID if any so far,
			// otherwise an empty authID (unauthenticated).
			b = append(b, '{')
			b = lg.appendMetadata(b, false, true, 0, 0, "", "reading ringbuffer: "+err.Error(), nil, 0)
			b = bytes.TrimRight(b, ",")
			b = append(b, '}')
			return b, batchAuthID
		case line == nil:
			// If we read at least some log entries, return immediately.
			if len(b) > len("[") {
				return b, batchAuthID
			}
			lg.noteBufferDrained()
			if finalDrain {
				return b, batchAuthID
			}

			// We're about to block. If we're holding on to too much memory
			// in our buffer from a previous large write, let it go.
			if cap(b) > bufferSize {
				b = bytes.Clone(b)
				lg.drainBuf = b
			}

			if shuttingDown := lg.drainBlock(); shuttingDown {
				finalDrain = true
			}
			continue
		}

		if len(line) == 0 {
			continue
		}

		// This may exceed maxLen, but should be no larger than maxSize
		// so long as logic writing into the buffer enforces the limit.
		next, entryAuthID, valid := lg.appendEntry(b, line)
		if !valid {
			// Non-JSON (or otherwise unparseable) line.
			// Typically raw stderr captured by filch outside logtail.
			// There is no right auth ID to use, so use the current
			// SetAuthID as a chronologically likely guess.
			entryAuthID = lg.getAuthID()
		}
		if batchStarted && entryAuthID != batchAuthID {
			// Different auth ID: hold this line for the next batch.
			// Leave b unchanged (do not assign next).
			// See [Logger.linePending] for why it is safe not to copy the line.
			lg.linePending = line
			return b, batchAuthID
		}

		b = next
		if !valid {
			// Commit the RAW line only after the auth batch check so we
			// do not print/encode twice when the line is held for later.
			if !lg.explainedRaw {
				fmt.Fprintf(lg.stderr, "RAW-STDERR: ***\n")
				fmt.Fprintf(lg.stderr, "RAW-STDERR: *** Lines prefixed with RAW-STDERR below bypassed logtail and probably come from a previous run of the program\n")
				fmt.Fprintf(lg.stderr, "RAW-STDERR: ***\n")
				fmt.Fprintf(lg.stderr, "RAW-STDERR:\n")
				lg.explainedRaw = true
			}
			fmt.Fprintf(lg.stderr, "RAW-STDERR: %s", line)
			// Do not add a client time, as it could be really old.
			// Do not include instance key or ID either,
			// since this came from a different instance.
			// Do not stamp auth_id into the body since the batch's
			// Authorization header carries entryAuthID from getAuthID above.
			b = lg.appendText(b, line, true, 0, 0, "", 0)
		}
		if !batchStarted {
			batchAuthID = entryAuthID // may be empty
			batchStarted = true
		}
		b = append(b, ',')
	}
	return b, batchAuthID
}

// nextDrainLine returns the next line to drain: either a previously held
// pending line, or a fresh line from the buffer.
//
// See [Logger.linePending] for the lifetime invariant with TryReadLine.
func (lg *Logger) nextDrainLine() ([]byte, error) {
	if line := lg.linePending; line != nil {
		lg.linePending = nil
		return line, nil
	}
	return lg.buffer.TryReadLine()
}

// appendEntry appends a JSON log entry in src to dst if it is valid.
// If /logtail/auth_id is populated, it extracts it out of the log entry.
// If valid is false, then out is identical to dst.
func (lg *Logger) appendEntry(dst, src []byte) (out []byte, authID string, valid bool) {
	lg.lineBuf = *bytes.NewBuffer(src)
	defer func() { lg.lineBuf = bytes.Buffer{} }() // avoid pinning src
	dec := &lg.lineDec
	dec.Reset(&lg.lineBuf)

	// Scan through the JSON entry, identifying the offsets
	// for the /logtail/auth_id field, so that we can strip it out later.
	var startAuthIDOffset, endAuthIDOffset int64
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return dst, "", false
	}
	for dec.PeekKind() != '}' {
		switch tok, err := dec.ReadToken(); {
		case err != nil:
			return dst, "", false
		case tok.String() == "logtail":
			if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
				return dst, "", false
			}
			for dec.PeekKind() != '}' {
				startOffset := dec.InputOffset()
				switch tok, err := dec.ReadToken(); {
				case err != nil:
					return dst, "", false
				case tok.String() == "auth_id":
					tok, err := dec.ReadToken()
					if err != nil || tok.Kind() != '"' {
						return dst, "", false
					}
					authID = tok.String()
					startAuthIDOffset = startOffset
					endAuthIDOffset = dec.InputOffset()

					// If this is the first member and there is a following member,
					// then we need to strip the subsequent comma.
					// We check n == 2 since we already read one member.
					if _, n := dec.StackIndex(dec.StackDepth()); n == 2 && dec.PeekKind() != '}' {
						endAuthIDOffset += int64(len(dec.UnreadBuffer()) - len(bytes.TrimLeft(dec.UnreadBuffer(), " \n\r\t")) + len(","))
					}
				default:
					if err := dec.SkipValue(); err != nil {
						return dst, "", false
					}
				}
			}
			if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '}' {
				return dst, "", false
			}
		default:
			if err := dec.SkipValue(); err != nil {
				return dst, "", false
			}
		}
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '}' {
		return dst, "", false
	}
	if _, err := dec.ReadValue(); err != io.EOF {
		return dst, "", false // implies trailing data after JSON object
	}

	// Append the log entry, stripping out /logtail/auth_id field if present.
	return append(append(dst, src[:startAuthIDOffset]...), src[endAuthIDOffset:]...), authID, true
}

// This is the goroutine that repeatedly uploads logs in the background.
func (lg *Logger) uploading(ctx context.Context) {
	defer close(lg.shutdownDone)

	for {
		body, authID := lg.drainPending()
		origlen := -1 // sentinel value: uncompressed
		// Don't attempt to compress tiny bodies; not worth the CPU cycles.
		if lg.compressLogs && len(body) > 256 {
			zbody := zstdframe.AppendEncode(nil, body,
				zstdframe.FastestCompression, zstdframe.LowMemory(true))

			// Only send it compressed if the bandwidth savings are sufficient.
			// Just the extra headers associated with enabling compression
			// are 50 bytes by themselves.
			if len(body)-len(zbody) > 64 {
				origlen = len(body)
				body = zbody
			}
		}

		var lastError string
		var numFailures int
		var firstFailure time.Time
		for len(body) > 0 && ctx.Err() == nil {
			if logtailDisabled.Load() || lg.disabled.Load() {
				break
			}
			retryAfter, err := lg.upload(ctx, body, origlen, authID)
			if err != nil {
				// Retries call upload again, which re-reads the auth token.
				// The log service unsticks a rejected token; see [Logger.upload].
				numFailures++
				firstFailure = lg.clock.Now()

				if !lg.internetUp() {
					fmt.Fprintf(lg.stderr, "logtail: internet down; waiting\n")
					lg.awaitInternetUp(ctx)
					continue
				}

				// Only print the same message once.
				if currError := err.Error(); lastError != currError {
					fmt.Fprintf(lg.stderr, "logtail: upload: %v\n", err)
					lastError = currError
				}

				// Sleep for the specified retryAfter period,
				// otherwise default to some random value.
				if retryAfter <= 0 {
					retryAfter = mrand.N(30*time.Second) + 30*time.Second
				}
				tstime.Sleep(ctx, min(retryAfter, 5*time.Minute)) // ignore absurdly large retryAfter values
			} else {
				// Only print a success message after recovery.
				if numFailures > 0 {
					fmt.Fprintf(lg.stderr, "logtail: upload succeeded after %d failures and %s\n", numFailures, lg.clock.Since(firstFailure).Round(time.Second))
				}
				break
			}
		}

		if ctx.Err() != nil {
			// Shutdown's context expired. Stop here rather
			// than draining (and, for filch, rotating away)
			// more buffered logs that we would no longer
			// attempt to upload; leaving them in the buffer
			// lets the next process upload them.
			return
		}
		select {
		case <-lg.shutdownStart:
			// Shutting down: keep draining and uploading
			// until the buffer is empty (drainPending
			// returns an empty body), instead of abandoning
			// everything past the first batch. If the logger
			// is disabled, batches are being dropped, so
			// don't consume any more of the buffer.
			if len(body) == 0 || logtailDisabled.Load() || lg.disabled.Load() {
				return
			}
		default:
		}
	}
}

func (lg *Logger) internetUp() bool {
	select {
	case <-lg.networkIsUp.Ready():
		return true
	default:
		if lg.netMonitor == nil {
			return true // No way to tell, so assume it is.
		}
		return lg.netMonitor.InterfaceState().AnyInterfaceUp()
	}
}

// onChangeDelta is an eventbus subscriber function that handles
// [netmon.ChangeDelta] events to detect whether the Internet is expected to be
// reachable.
//
// The delta is passed by value, but it contains pointers to the old and
// new interface states, which are shared. The delta must not be mutated.
func (lg *Logger) onChangeDelta(delta netmon.ChangeDelta) {
	if delta.AnyInterfaceUp() {
		fmt.Fprintf(lg.stderr, "logtail: internet back up\n")
		lg.networkIsUp.Set()
	} else {
		fmt.Fprintf(lg.stderr, "logtail: network changed, but is not up\n")
		lg.networkIsUp.Reset()
	}
}

func (lg *Logger) awaitInternetUp(ctx context.Context) {
	if lg.eventClient != nil {
		select {
		case <-lg.networkIsUp.Ready():
		case <-ctx.Done():
		}
		return
	}
	upc := make(chan bool, 1)
	defer lg.netMonitor.RegisterChangeCallback(func(delta *netmon.ChangeDelta) {
		if delta.AnyInterfaceUp() {
			select {
			case upc <- true:
			default:
			}
		}
	})()
	if lg.internetUp() {
		return
	}
	select {
	case <-upc:
		fmt.Fprintf(lg.stderr, "logtail: internet back up\n")
	case <-ctx.Done():
	}
}

// upload uploads body to the log server.
// origlen indicates the pre-compression body length.
// origlen of -1 indicates that the body is not compressed.
// authID is the authentication ID shared by every entry in body
// (already stripped from the JSON); when a non-empty token is registered,
// the request includes an Authorization: Bearer header.
//
// The log service unsticks a client that presents a bad auth token. It may
// deliberately tell the client the token is bad (any non-200) and have the
// client retry. Each attempt reads the token again, so a later try succeeds
// after control pushes a new log token. Or the service may accept the upload
// (and drop the logs or record them as unauthenticated).
// The client does not fall back to uploading the batch without Authorization.
// Obtaining a replacement token is control's job, via the netmap.
func (lg *Logger) upload(ctx context.Context, body []byte, origlen int, authID string) (retryAfter time.Duration, err error) {
	lg.uploadCalls.Add(1)
	startUpload := time.Now()

	const maxUploadTime = 45 * time.Second
	ctx = sockstats.WithSockStats(ctx, lg.sockstatsLabel.Load(), lg.Logf)
	ctx, cancel := context.WithTimeout(ctx, maxUploadTime)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", lg.url, bytes.NewReader(body))
	if err != nil {
		// I know of no conditions under which this could fail.
		// Report it very loudly.
		// TODO record logs to disk
		panic("logtail: cannot build http request: " + err.Error())
	}
	if origlen != -1 {
		req.Header.Add("Content-Encoding", "zstd")
		req.Header.Add("Orig-Content-Length", strconv.Itoa(origlen))
	}
	if token := lg.lookupAuthToken(authID); token != "" {
		// TODO: If authID is non-empty, but the token is empty,
		// then it implies that we might have just logged in as a node,
		// but not yet received a full netmap with the token.
		// Perhaps wait a bit before checking again?
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if runtime.GOOS == "js" {
		// We once advertised we'd accept optional client certs (for internal use)
		// on log.tailscale.com but then Tailscale SSH js/wasm clients prompted
		// users (on some browsers?) to pick a client cert. We'll fix the server's
		// TLS ServerHello, but we can also fix it client side for good measure.
		//
		// Corp details: https://github.com/tailscale/corp/issues/18177#issuecomment-2026598715
		// and https://github.com/tailscale/corp/pull/18775#issuecomment-2027505036
		//
		// See https://github.com/golang/go/wiki/WebAssembly#configuring-fetch-options-while-using-nethttp
		// and https://developer.mozilla.org/en-US/docs/Web/API/fetch#credentials
		req.Header.Set("js.fetch:credentials", "omit")
	}
	req.Header["User-Agent"] = nil // not worth writing one; save some bytes

	compressedNote := "not-compressed"
	if origlen != -1 {
		compressedNote = "compressed"
	}

	lg.httpDoCalls.Add(1)
	resp, err := lg.httpc.Do(req)
	if err != nil {
		lg.failedCalls.Add(1)
		return 0, fmt.Errorf("log upload of %d bytes %s failed: %v", len(body), compressedNote, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		lg.failedCalls.Add(1)
		n, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		return time.Duration(n) * time.Second, fmt.Errorf("log upload of %d bytes %s failed %d: %s", len(body), compressedNote, resp.StatusCode, bytes.TrimSpace(b))
	}

	lg.uploadedBytes.Add(int64(len(body)))
	if origlen == -1 {
		lg.uploadedUncompressedBytes.Add(int64(len(body)))
	} else {
		lg.uploadedUncompressedBytes.Add(int64(origlen))
	}
	lg.uploadingTime.Add(int64(time.Since(startUpload)))
	return 0, nil
}

// Flush uploads all logs to the server. It blocks until complete or there is an
// unrecoverable error.
//
// Because a batch that keeps failing is retried indefinitely,
// Flush can block forever if the server never accepts an upload.
// Prefer FlushContext with a deadline.
func (lg *Logger) Flush() error {
	return lg.FlushContext(context.Background())
}

// FlushContext blocks until all logs written before the call have
// been uploaded, or ctx is done. Logs written concurrently with
// the call may or may not be included.
//
// Cancelling ctx only stops the wait; it does not cancel uploads
// or drop buffered logs, which keep retrying in the background
// (and, with a filch buffer, survive for the next process).
// FlushContext therefore requires the background uploader started
// by NewLogger.
//
// If the logger is disabled (see SetEnabled and Disable), buffered
// logs may be dropped rather than uploaded; FlushContext does not
// report that.
func (lg *Logger) FlushContext(ctx context.Context) error {
	lg.flushMu.Lock()
	if lg.flushChanged == nil {
		lg.flushChanged = make(chan struct{})
	}
	gen := lg.drainedGen
	lg.flushMu.Unlock()

	lg.tryDrainWake()
	for {
		lg.flushMu.Lock()
		if lg.drainedGen > gen {
			lg.flushMu.Unlock()
			return nil
		}
		changed := lg.flushChanged
		lg.flushMu.Unlock()

		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-lg.shutdownDone:
			lg.flushMu.Lock()
			drained := lg.drainedGen > gen
			lg.flushMu.Unlock()
			if drained {
				return nil
			}
			return errors.New("logtail: logger shut down before flush completed")
		}
	}
}

// StartFlush starts a log upload, if anything is pending.
//
// If l is nil, StartFlush is a no-op.
func (lg *Logger) StartFlush() {
	if lg != nil {
		lg.tryDrainWake()
	}
}

// ExpVar report metrics about the logger.
//
//   - counter_upload_calls: Total number of upload attempts.
//
//   - counter_upload_errors: Total number of upload attempts that failed.
//
//   - counter_uploaded_bytes: Total number of bytes successfully uploaded
//     (which is calculated after compression is applied).
//
//   - counter_uploaded_uncompressed_bytes: Total pre-compression body bytes
//     successfully uploaded. When no upload is in flight, divide by successful
//     calls (upload calls minus errors) to obtain the mean uncompressed batch size.
//
//   - counter_uploading_nsecs: Total number of nanoseconds spent uploading.
//
//   - buffer: An optional [metrics.Set] with metrics for the [Buffer].
func (lg *Logger) ExpVar() expvar.Var {
	m := new(metrics.Set)
	m.Set("counter_upload_calls", &lg.uploadCalls)
	m.Set("counter_upload_errors", &lg.failedCalls)
	m.Set("counter_uploaded_bytes", &lg.uploadedBytes)
	m.Set("counter_uploaded_uncompressed_bytes", &lg.uploadedUncompressedBytes)
	m.Set("counter_uploading_nsecs", &lg.uploadingTime)
	if v, ok := lg.buffer.(interface{ ExpVar() expvar.Var }); ok {
		m.Set("buffer", v.ExpVar())
	}
	return m
}

// logtailDisabled is whether logtail uploads to logcatcher are disabled.
var logtailDisabled atomic.Bool

// Disable disables logtail uploads for the lifetime of the process.
func Disable() {
	logtailDisabled.Store(true)
}

// SetEnabled enables or disables log uploading by lg. When disabled, log
// entries passed to lg are dropped rather than buffered or uploaded; already
// buffered entries may still drain. The process-wide [Disable] kill switch
// takes precedence: if Disable has been called, SetEnabled(true) does not
// re-enable uploads.
func (lg *Logger) SetEnabled(enabled bool) {
	lg.disabled.Store(!enabled)
}

var debugWakesAndUploads = envknob.RegisterBool("TS_DEBUG_LOGTAIL_WAKES")

// tryDrainWake tries to send to lg.drainWake, to cause an uploading wakeup.
// It does not block.
func (lg *Logger) tryDrainWake() {
	lg.flushPending.Store(false)
	if debugWakesAndUploads() {
		// Using println instead of log.Printf here to avoid recursing back into
		// ourselves.
		println("logtail: try drain wake, numHTTP:", lg.httpDoCalls.Load())
	}
	select {
	case lg.drainWake <- struct{}{}:
	default:
	}
}

func (lg *Logger) sendLocked(jsonBlob []byte) (int, error) {
	tapSend(jsonBlob)
	if logtailDisabled.Load() || lg.disabled.Load() {
		return len(jsonBlob), nil
	}

	n, err := lg.buffer.Write(jsonBlob)

	flushDelay := defaultFlushDelay
	if lg.flushDelayFn != nil {
		flushDelay = lg.flushDelayFn()
	}
	if flushDelay > 0 {
		if lg.flushPending.CompareAndSwap(false, true) {
			if lg.flushTimer == nil {
				lg.flushTimer = lg.clock.AfterFunc(flushDelay, lg.tryDrainWake)
			} else {
				lg.flushTimer.Reset(flushDelay)
			}
		}
	} else {
		lg.tryDrainWake()
	}
	return n, err
}

// appendMetadata appends optional "logtail", "metrics", and "v" JSON members.
// This assumes dst is already within a JSON object.
// Each member is comma-terminated.
func (lg *Logger) appendMetadata(dst []byte, skipClientTime, skipMetrics bool, procID uint32, procSequence uint64, authID, errDetail string, errData jsontext.Value, level int) []byte {
	if !skipClientTime || procID != 0 || procSequence != 0 || errDetail != "" || errData != nil || authID != "" {
		dst = append(dst, `"logtail":{`...)
		if !skipClientTime {
			dst = append(dst, `"client_time":"`...)
			dst = lg.clock.Now().UTC().AppendFormat(dst, time.RFC3339Nano)
			dst = append(dst, '"', ',')
		}
		if procID != 0 {
			dst = append(dst, `"proc_id":`...)
			dst = strconv.AppendUint(dst, uint64(procID), 10)
			dst = append(dst, ',')
		}
		if procSequence != 0 {
			dst = append(dst, `"proc_seq":`...)
			dst = strconv.AppendUint(dst, procSequence, 10)
			dst = append(dst, ',')
		}
		if authID != "" {
			dst = append(dst, `"auth_id":`...)
			dst, _ = jsontext.AppendQuote(dst, authID)
			dst = append(dst, ',')
		}
		if errDetail != "" || errData != nil {
			dst = append(dst, `"error":{`...)
			if errDetail != "" {
				dst = append(dst, `"detail":`...)
				dst, _ = jsontext.AppendQuote(dst, errDetail)
				dst = append(dst, ',')
			}
			if errData != nil {
				dst = append(dst, `"bad_data":`...)
				dst = append(dst, errData...)
				dst = append(dst, ',')
			}
			dst = bytes.TrimRight(dst, ",")
			dst = append(dst, '}', ',')
		}
		dst = bytes.TrimRight(dst, ",")
		dst = append(dst, '}', ',')
	}

	// Append optional metrics metadata.
	if !skipMetrics && lg.metricsDelta != nil {
		if d := lg.metricsDelta(); d != "" {
			dst = append(dst, `"metrics":"`...)
			dst = append(dst, d...)
			dst = append(dst, '"', ',')
		}
	}

	// Add the optional log level, if non-zero.
	// Note that we only use log levels 1 and 2 currently.
	// It's unlikely we'll ever make it past 9.
	if level > 0 && level < 10 {
		dst = append(dst, `"v":`...)
		dst = append(dst, '0'+byte(level))
		dst = append(dst, ',')
	}

	return dst
}

// appendText appends a raw text message in the Tailscale JSON log entry format.
func (lg *Logger) appendText(dst, src []byte, skipClientTime bool, procID uint32, procSequence uint64, authID string, level int) []byte {
	dst = slices.Grow(dst, len(src))
	dst = append(dst, '{')
	dst = lg.appendMetadata(dst, skipClientTime, false, procID, procSequence, authID, "", nil, level)
	if len(src) == 0 {
		dst = bytes.TrimRight(dst, ",")
		return append(dst, "}\n"...)
	}

	// Append the text string, which may be truncated.
	// Invalid UTF-8 will be mangled with the Unicode replacement character.
	dst = append(dst, `"text":`...)
	dst = appendTruncatedString(dst, src, maxTextSize)
	return append(dst, "}\n"...)
}

// appendTruncatedString appends a JSON string for src,
// truncating the src to be no larger than n.
func appendTruncatedString(dst, src []byte, n int) []byte {
	srcLen := len(src)
	src = truncate.String(src, n)
	dst, _ = jsontext.AppendQuote(dst, src) // ignore error; only occurs for invalid UTF-8
	if srcLen > len(src) {
		dst = dst[:len(dst)-len(`"`)] // trim off preceding double-quote
		dst = append(dst, "…+"...)
		dst = strconv.AppendInt(dst, int64(srcLen-len(src)), 10)
		dst = append(dst, '"') // re-append succeeding double-quote
	}
	return dst
}

// appendTextOrJSONLocked appends a raw text message or a raw JSON object
// in the Tailscale JSON log format.
func (lg *Logger) appendTextOrJSONLocked(dst, src []byte, level int) []byte {
	if lg.includeProcSequence {
		lg.procSequence++
	}
	if len(src) == 0 || src[0] != '{' {
		return lg.appendText(dst, src, lg.skipClientTime, lg.procID, lg.procSequence, lg.getAuthID(), level)
	}

	// Check whether the input is a valid JSON object and
	// whether it contains the reserved "logtail" name at the top-level.
	var logtailKeyOffset, logtailValOffset, logtailValLength int
	validJSON := func() bool {
		// The jsontext.NewDecoder API operates on an io.Reader, for which
		// bytes.Buffer provides a means to convert a []byte into an io.Reader.
		// However, bytes.NewBuffer normally allocates unless
		// we immediately shallow copy it into a pre-allocated Buffer struct.
		// See https://go.dev/issue/67004.
		lg.bytesBuf = *bytes.NewBuffer(src)
		defer func() { lg.bytesBuf = bytes.Buffer{} }() // avoid pinning src

		dec := &lg.jsonDec
		dec.Reset(&lg.bytesBuf)
		if tok, err := dec.ReadToken(); tok.Kind() != '{' || err != nil {
			return false
		}
		for dec.PeekKind() != '}' {
			keyOffset := dec.InputOffset()
			tok, err := dec.ReadToken()
			if err != nil {
				return false
			}
			isLogtail := tok.String() == "logtail"
			valOffset := dec.InputOffset()
			if dec.SkipValue() != nil {
				return false
			}
			if isLogtail {
				logtailKeyOffset = int(keyOffset)
				logtailValOffset = int(valOffset)
				logtailValLength = int(dec.InputOffset()) - logtailValOffset
			}
		}
		if tok, err := dec.ReadToken(); tok.Kind() != '}' || err != nil {
			return false
		}
		if _, err := dec.ReadToken(); err != io.EOF {
			return false // trailing junk after JSON object
		}
		return true
	}()

	// Treat invalid JSON as a raw text message.
	if !validJSON {
		return lg.appendText(dst, src, lg.skipClientTime, lg.procID, lg.procSequence, lg.getAuthID(), level)
	}

	// Check whether the JSON payload is too large.
	// Due to logtail metadata, the formatted log entry could exceed maxSize.
	// That's okay as the Tailscale log service limit is actually 2*maxSize.
	// However, so long as logging applications aim to target the maxSize limit,
	// there should be no trouble eventually uploading logs.
	maxLen := cmp.Or(lg.maxUploadSize, maxSize)
	if len(src) > maxLen {
		errDetail := fmt.Sprintf("entry too large: %d bytes", len(src))
		errData := appendTruncatedString(nil, src, maxLen/len(`\uffff`)) // escaping could increase size

		dst = append(dst, '{')
		dst = lg.appendMetadata(dst, lg.skipClientTime, true, lg.procID, lg.procSequence, lg.getAuthID(), errDetail, errData, level)
		dst = bytes.TrimRight(dst, ",")
		return append(dst, "}\n"...)
	}

	// Check whether the reserved logtail member occurs in the log data.
	// If so, it is moved to the logtail/error member.
	const jsonSeperators = ",:"      // per RFC 8259, section 2
	const jsonWhitespace = " \n\r\t" // per RFC 8259, section 2
	var errDetail string
	var errData jsontext.Value
	if logtailValLength > 0 {
		errDetail = "duplicate logtail member"
		errData = bytes.Trim(src[logtailValOffset:][:logtailValLength], jsonSeperators+jsonWhitespace)
	}
	dst = slices.Grow(dst, len(src))
	dst = append(dst, '{')
	dst = lg.appendMetadata(dst, lg.skipClientTime, true, lg.procID, lg.procSequence, lg.getAuthID(), errDetail, errData, level)
	if logtailValLength > 0 {
		// Exclude original logtail member from the message.
		dst = appendWithoutNewline(dst, src[len("{"):logtailKeyOffset])
		dst = bytes.TrimRight(dst, jsonSeperators+jsonWhitespace)
		dst = appendWithoutNewline(dst, src[logtailValOffset+logtailValLength:])
	} else {
		dst = appendWithoutNewline(dst, src[len("{"):])
	}
	dst = bytes.TrimRight(dst, jsonWhitespace)
	dst = dst[:len(dst)-len("}")]
	dst = bytes.TrimRight(dst, jsonSeperators+jsonWhitespace)
	return append(dst, "}\n"...)
}

// appendWithoutNewline appends src to dst except that it ignores newlines
// since newlines are used to frame individual log entries.
func appendWithoutNewline(dst, src []byte) []byte {
	for _, c := range src {
		if c != '\n' {
			dst = append(dst, c)
		}
	}
	return dst
}

// Logf logs to l using the provided fmt-style format and optional arguments.
func (lg *Logger) Logf(format string, args ...any) {
	fmt.Fprintf(lg, format, args...)
}

// Write logs an encoded JSON blob.
//
// If the []byte passed to Write is not an encoded JSON blob,
// then contents is fit into a JSON blob and written.
//
// This is intended as an interface for the stdlib "log" package.
func (lg *Logger) Write(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	inLen := len(buf) // length as provided to us, before modifications to downstream writers

	level, buf := parseAndRemoveLogLevel(buf)
	if len(buf) > 0 && lg.stderr != nil && lg.stderr != io.Discard && int64(level) <= atomic.LoadInt64(&lg.stderrLevel) {
		if buf[len(buf)-1] == '\n' {
			lg.stderr.Write(buf)
		} else {
			// The log package always line-terminates logs,
			// so this is an uncommon path.
			withNL := append(buf[:len(buf):len(buf)], '\n')
			lg.stderr.Write(withNL)
		}
	}

	lg.writeLock.Lock()
	defer lg.writeLock.Unlock()

	b := lg.appendTextOrJSONLocked(lg.writeBuf[:0], buf, level)
	_, err := lg.sendLocked(b)
	return inLen, err
}

var (
	openBracketV = []byte("[v")
	v1           = []byte("[v1] ")
	v2           = []byte("[v2] ")
	vJSON        = []byte("[v\x00JSON]") // precedes log level '0'-'9' byte, then JSON value
)

// level 0 is normal (or unknown) level; 1+ are increasingly verbose
func parseAndRemoveLogLevel(buf []byte) (level int, cleanBuf []byte) {
	if len(buf) == 0 || buf[0] == '{' || !bytes.Contains(buf, openBracketV) {
		return 0, buf
	}
	if bytes.Contains(buf, v1) {
		return 1, bytes.ReplaceAll(buf, v1, nil)
	}
	if bytes.Contains(buf, v2) {
		return 2, bytes.ReplaceAll(buf, v2, nil)
	}
	if _, after, ok := bytes.Cut(buf, vJSON); ok {
		rest := after
		if len(rest) >= 2 {
			v := rest[0]
			if v >= '0' && v <= '9' {
				return int(v - '0'), rest[1:]
			}
		}
	}
	return 0, buf
}

var (
	tapSetSize atomic.Int32
	tapMu      sync.Mutex
	tapSet     set.HandleSet[chan<- string]
)

// RegisterLogTap registers dst to get a copy of every log write. The caller
// must call unregister when done watching.
//
// This would ideally be a method on Logger, but Logger isn't really available
// in most places; many writes go via stderr which filch redirects to the
// singleton Logger set up early. For better or worse, there's basically only
// one Logger within the program. This mechanism at least works well for
// tailscaled. It works less well for a binary with multiple tsnet.Servers. Oh
// well. This then subscribes to all of them.
func RegisterLogTap(dst chan<- string) (unregister func()) {
	tapMu.Lock()
	defer tapMu.Unlock()
	h := tapSet.Add(dst)
	tapSetSize.Store(int32(len(tapSet)))
	return func() {
		tapMu.Lock()
		defer tapMu.Unlock()
		delete(tapSet, h)
		tapSetSize.Store(int32(len(tapSet)))
	}
}

// tapSend relays the JSON blob to any/all registered local debug log watchers
// (somebody running "tailscale debug daemon-logs").
func tapSend(jsonBlob []byte) {
	if tapSetSize.Load() == 0 {
		return
	}
	s := string(jsonBlob)
	tapMu.Lock()
	defer tapMu.Unlock()
	for _, dst := range tapSet {
		select {
		case dst <- s:
		default:
		}
	}
}

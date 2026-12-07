// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package fastotel

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"tailscale.com/util/httpm"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkresource "go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Compression describes the Content-Encoding with which to send a payload.
type Compression int

const (
	CompressionZstd Compression = iota
	CompressionGzipBestSpeed
	CompressionGzipDefault
	CompressionGzipBestCompression

	CompressionNone Compression = -1
)

// JSONHTTPSpanExporter is an [sdktrace.SpanExporter] which JSON-encodes and
// compresses spans to be sent an OpenTelemetry trace collector.
//
// To use, pass it in a batch span processor to the TracerProvider:
//
//	// import sdktrace "go.opentelemetry.io/otel/sdk/trace"
//	tracerProvider := sdktrace.NewTracerProvider(
//	    // ...other tracer provider options...
//	    sdktrace.WithBatcher(
//	        &fastotel.JSONHTTPSpanExporter{
//	            URL: "https://refinery:8080/v1/traces",
//	            HTTPC: &http.Client{
//	                Transport: http.DefaultTransport,
//	                CheckRedirect: func(req *http.Request, via []*http.Request) error {
//	                    return http.ErrUseLastResponse
//	                },
//	            },
//	            Headers: http.Header{
//	                "User-Agent":    {"service/0.1.2"},
//	                "Authorization": {"Bearer tok-123"},
//	            },
//	            Compression: fastotel.CompressionZstd,
//	            JSONOptions: []jsontext.Options{
//	                jsontext.EscapeForHTML(false),
//	                jsontext.EscapeForJS(false),
//	                jsontext.AllowInvalidUTF8(true),
//	            },
//
//	            OnSuccess: func(succ SpanExportSuccess) {
//	                // ...track success/partial success metrics...
//	            },
//	            OnError: func(ctx context.Context, xerr *SpanExportError) (retry bool) {
//					defer func() {
//						if retry {
//		                	// ...track retry metrics...
//						}
//					}()
//	                // ...customise retries...
//	                return fastotel.DefaultSpanExportErrorHandler(ctx, xerr)
//	            },
//	            OnAbort: func(ctx context.Context, xerr *SpanExportError) (handled bool) {
//	                // ...track dropped span metrics...
//	                return false
//	            },
//	        },
//	        sdktrace.WithBatchTimeout(5*time.Second),   // Maximum time between exports
//	        sdktrace.WithExportTimeout(30*time.Second), // Timeout for exporting
//	    ),
//
// )
type JSONHTTPSpanExporter struct {
	// bufpool for re-using [exportBuffer].
	bufpool sync.Pool

	// HTTPC is the client used to send requests.
	HTTPC *http.Client
	// URL is the scheme://address/path to which we POST spans,
	// e.g. "http://localhost:4317/v1/traces".
	URL string
	// Headers are copied onto all requests sent to URL.
	// e.g. http.Header{"Authorization": {"Bearer tok-123"}}.
	Headers http.Header

	// Compression configures how the span JSON is compressed before sending.
	// The default is [CompressionZstd] for smallest runtime, allocs and payload.
	// If your collector does not support zstd, try [CompressionGzipBestSpeed].
	// [CompressionNone] gives highest compatibility, but largest payloads.
	Compression Compression
	// JSONOptions are options passed to the [jsontext.NewEncoder].
	JSONOptions []jsontext.Options

	// RequestTimeout is a per-request timeout for sending a single request to
	// the collector.
	RequestTimeout time.Duration

	// OnError is a callback for deciding whether an error should be retried.
	// A retry may not be made if the context is cancelled after returning true.
	// If OnError is not set, [DefaultSpanExportErrorHandler] is used.
	// OnError may be called zero or more times for each ExportSpans call.
	//
	// Once OnError returns false, the spans are lost and the error is passed
	// to OnAbort if set, and [otel.Handle].
	//
	// OnError may sleep to back-off retries, but consider ctx.Done().
	OnError func(ctx context.Context, xerr *SpanExportError) (retry bool)

	// OnAbort is called after OnError returns false or ctx is cancelled.
	// If OnAbort is nil, or returns false, [otel.Handle](xerr) is called.
	// OnAbort is called at most once per ExportSpans call.
	OnAbort func(ctx context.Context, xerr *SpanExportError) (handled bool)

	// OnSuccess is a called after our spans are accepted by the collector.
	// Some spans may have been rejected, and some warnings may be present.
	OnSuccess func(succ SpanExportSuccess)
}

// SpanExportError is the argument in [fastotel.JSONHTTPSpanExporter.OnError] calls.
type SpanExportError struct {
	// Counts of spans, links and events we failed to send.
	Counts ExportCounts

	// Attempts is how many attempts were made, starting at 1.
	Attempts int
	// Duration is the time spent across all attempts to this point.
	Duration time.Duration
	// Request is the request which errored.
	Request *http.Request
	// Response is the response we got from the collector, if any. The body will
	// have been closed.
	Response *http.Response
	// Err is always non-nil.
	Err error
}

func (e *SpanExportError) Error() string {
	var sb strings.Builder
	sb.WriteString("span export: ")
	sb.WriteString(strconv.Itoa(e.Attempts))
	sb.WriteString(" attempt")
	if e.Attempts != 1 {
		sb.WriteString("s")
	}
	sb.WriteString(": ")
	if e.Response != nil {
		sb.WriteString(e.Response.Status)
		sb.WriteString(": ")
	}
	sb.WriteString(e.Err.Error())
	return sb.String()
}

// SpanExportSuccess is the argument in [fastotel.JSONHTTPSpanExporter.OnSuccess] callbacks.
type SpanExportSuccess struct {
	// Counts of how many spans, links and events were sent.
	Counts ExportCounts
	// Attempts is how many attempts were made, starting at 1.
	Attempts int
	// Duration is how long the export took to make all attempts.
	Duration time.Duration

	// ExportResponse is the parsed response from the server.
	// It may contain a developer-facing error message/warning from the server.
	// It may contain a non-zero count of rejected spans.
	ExportResponse
}

// ExportCounts counts spans, links and events.
type ExportCounts struct {
	Spans  int64
	Links  int64
	Events int64
}

type ExportResponse struct {
	Response       *http.Response               `json:"-"`
	PartialSuccess ExportResponsePartialSuccess `json:"partialSuccess,omitempty"`
}

type ExportResponsePartialSuccess struct {
	// RejectedSpans is a count of rejected spans. Zero indicates all were accepted.
	RejectedSpans int64 `json:"rejectedSpans,omitempty"`
	// ErrorMessage is a developer-facing human-readable message in English. It
	// should be used either to explain why the server rejected parts of the
	// data during a partial success or to convey warnings/suggestions during a
	// full success. The message should offer guidance on how users can address
	// such issues.
	ErrorMessage string `json:"errorMessage,omitempty"`
}

// DefaultSpanExportErrorHandler is the default [JSONHTTPSpanExporter.OnError]
// which calls the span exporter to retry requests up to 3 times (sleeping an
// extra 100ms for each retry, ±30ms), unless the context was cancelled or we
// got a 2xx status code back.
func DefaultSpanExportErrorHandler(ctx context.Context, xerr *SpanExportError) (retry bool) {
	if xerr.Response != nil {
		if xerr.Response.StatusCode/100 == 4 {
			// Don't retry requests that were rejected by the server.
			return false
		}
		if xerr.Response.StatusCode/100 == 2 {
			// Don't retry successful uploads we failed to marshal.
			return false
		}
	}
	if xerr.Attempts >= 3 {
		return false
	}
	backoff := time.Duration(xerr.Attempts) * 100 * time.Millisecond
	backoff += time.Duration(rand.Int64N(60)-30) * time.Millisecond // Jitter.
	select {
	case <-ctx.Done():
		return false
	case <-time.After(backoff):
		return true
	}
}

// Shutdown implements [sdktrace.SpanExporter.Shutdown]. This is a no-op.
func (j *JSONHTTPSpanExporter) Shutdown(ctx context.Context) error {
	// When batchSpanProcess.Shutdown is called, it stops adding new spans to
	// its queue, any in-flight or subsequent ForceFlush calls immediately
	// return nil, then it waits for any in-flight ExportSpans calls to complete
	// before it stops processing its queue, and finally calls our Shutdown.
	//
	// After all that, our exporter isn't doing anything.
	return nil
}

// panic2err shoves any recovered panic values into err.
// Usage: defer panic2err(&err) // where err is a named return value.
func panic2err(err *error) {
	if r := recover(); r != nil {
		if rerr, ok := r.(error); ok {
			*err = fmt.Errorf("panic: %w", rerr)
		} else {
			*err = fmt.Errorf("panic: %v", r)
		}
	}
}

// ExportSpans actually sends the spans to the collector URL.
// Implements [sdktrace.SpanExporter.ExportSpans].
// It always returns a nil error, but
// OnAbort or [otel.Handle] may be called with a [*SpanExportError].
func (exp *JSONHTTPSpanExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) (err error) {
	defer panic2err(&err)

	if len(spans) == 0 {
		return nil
	}

	start := time.Now()
	var attempts int
	for {
		attempts++

		// Actually upload the spans.
		counts, xres, err := exp.exportSpans(ctx, spans)
		counts.Spans = int64(len(spans))

		// Decide whether to retry any errors.
		if err != nil {
			xerr := &SpanExportError{}
			if !errors.As(err, &xerr) {
				xerr = &SpanExportError{
					Err: err,
				}
			}
			xerr.Counts = counts
			xerr.Attempts = attempts
			xerr.Duration = time.Since(start)

			// Instrumentation/decision of retries
			var retry bool
			if exp.OnError != nil {
				retry = exp.OnError(ctx, xerr)
			} else {
				retry = DefaultSpanExportErrorHandler(ctx, xerr)
			}

			// If we were going to retry but the context was cancelled, abort.
			if retry {
				if cerr := ctx.Err(); cerr != nil {
					xerr.Err = cerr
					retry = false
				}
			}

			if retry {
				continue
			}

			// Instrumentation of failure.
			var handled bool
			if exp.OnAbort != nil {
				handled = exp.OnAbort(ctx, xerr)
			}
			if !handled {
				otel.Handle(xerr)
			}
			return nil
		}

		// Instrumentation of success.
		if exp.OnSuccess != nil {
			exp.OnSuccess(SpanExportSuccess{
				Counts:         counts,
				Attempts:       attempts,
				Duration:       time.Since(start),
				ExportResponse: xres,
			})
		}
		return nil
	}
}

// exportSpans makes a single attempt to send the spans to the collector.
func (exp *JSONHTTPSpanExporter) exportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) (counts ExportCounts, xres ExportResponse, err error) {
	defer panic2err(&err)

	// Get a buffer for serialising the span request body.
	// It is returned to the pool in exportBuffer.Close via http.Client.Do,
	// because Do can return before the transport is done with the Request.Body.
	buf, _ := exp.bufpool.Get().(*exportBuffer)
	if buf == nil {
		buf = &exportBuffer{
			pool: &exp.bufpool,
			body: bytes.NewBuffer(make([]byte, 0, 4096)), // zstd benchmark payload is 2.7kB.
		}
	} else {
		buf.body.Reset()
	}

	// Set up compression.
	var enc string
	switch exp.Compression {
	case CompressionZstd:
		enc = "zstd"
		if buf.comp == nil {
			buf.comp, err = zstd.NewWriter(buf.body)
			if err != nil {
				return counts, xres, fmt.Errorf("creating zstd writer: %w", err)
			}
		}
	case CompressionGzipDefault, CompressionGzipBestCompression, CompressionGzipBestSpeed:
		enc = "gzip"
		if buf.comp == nil {
			switch exp.Compression {
			case CompressionGzipDefault:
				buf.comp = gzip.NewWriter(buf.body)
			case CompressionGzipBestSpeed:
				buf.comp, err = gzip.NewWriterLevel(buf.body, gzip.BestSpeed)
				if err != nil {
					return counts, xres, fmt.Errorf("creating gzip writer: %w", err)
				}
			case CompressionGzipBestCompression:
				buf.comp, err = gzip.NewWriterLevel(buf.body, gzip.BestCompression)
				if err != nil {
					return counts, xres, fmt.Errorf("creating gzip writer: %w", err)
				}
			}
		}
	}

	// Choose the writer based on the compression method.
	var w io.Writer = buf.body
	if buf.comp != nil {
		buf.comp.Reset(buf.body)
		w = buf.comp
	}

	// Write the body to the buffer.
	counts, err = WriteExportTraceServiceRequestJSON(w, spans, exp.JSONOptions...)
	if err != nil {
		return counts, xres, fmt.Errorf("jsonifying spans: %w", err)
	}

	// If we've using compression, we need to close the compressor so it can
	// write the footer to our body.
	if buf.comp != nil {
		if err := buf.comp.Close(); err != nil {
			return counts, xres, fmt.Errorf("closing compressor: %w", err)
		}
	}

	// Build the request.
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(exp.RequestTimeout, 10*time.Second))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, httpm.POST, exp.URL, buf)
	if err != nil {
		return counts, xres, fmt.Errorf("building req: %w", err)
	}
	req.ContentLength = int64(buf.body.Len())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if enc != "" {
		req.Header.Set("Content-Encoding", enc)
	}
	for k, v := range exp.Headers {
		req.Header[k] = v
	}

	// Send the request.
	// This will eventually add buf back to its pool via buf.Close(), which the
	// http transport is supposed to call.
	res, err := exp.HTTPC.Do(req)
	if err != nil {
		return counts, xres, &SpanExportError{
			Err:      fmt.Errorf("sending request: %w", err),
			Request:  req,
			Response: res,
		}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}()
	if res.StatusCode/100 != 2 {
		return counts, xres, &SpanExportError{
			Err:      fmt.Errorf("unexpected status code from %s %s: %s", req.Method, req.URL, res.Status),
			Request:  req,
			Response: res,
		}
	}
	xres.Response = res

	// Exit early if there's no body.
	if res.StatusCode == http.StatusNoContent || res.ContentLength == 0 {
		return counts, xres, nil
	}

	// Unmarshal the response.
	if err := jsonv2.UnmarshalRead(res.Body, &xres); err != nil {
		return counts, xres, &SpanExportError{
			Err:      fmt.Errorf("unmarshalling response: %w", err),
			Request:  req,
			Response: res,
		}
	}
	return counts, xres, nil
}

// exportBuffer holds a bytes.Buffer + gzip.Writer-like compressor pair.
// *exportBuffer implements io.ReadCloser: Close() returns it to the pool.
type exportBuffer struct {
	pool *sync.Pool
	body *bytes.Buffer
	comp compressor
}

func (e *exportBuffer) Read(b []byte) (int, error) {
	return e.body.Read(b)
}

// Close returns the exportBuffer to expbufPool.
// It does not close any underlying compressor.
func (e *exportBuffer) Close() error {
	e.pool.Put(e)
	return nil
}

type compressor interface {
	io.WriteCloser
	Reset(io.Writer)
}

// WriteExportTraceServiceRequestJSON marshals spans in OTLP v1 JSON format.
//
// The JSON format follows the OpenTelemetry Protocol (OTLP) Specification
// protobuf json encoding suitable for sending in a HTTP POST to /v1/traces:
// https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding.
//
// The mimicked protobuf types are:
//
//   - https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/collector/trace/v1#ExportTraceServiceRequest
//   - https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#ResourceSpans
//   - https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/resource/v1#Resource
//   - https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#ScopeSpans
//   - https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/common/v1#InstrumentationScope
//   - https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#Span
//   - https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/common/v1#KeyValue
//
// The order of written resources of instrumentation scopes is pseudo-random.
func WriteExportTraceServiceRequestJSON(w io.Writer, spans []sdktrace.ReadOnlySpan, opts ...jsontext.Options) (ExportCounts, error) {
	e := otelencPool.Get().(*otelenc)
	defer otelencPool.Put(e)
	err := e.write(w, spans, opts)
	return e.counts, err
}

var otelencPool = sync.Pool{New: func() any {
	return &otelenc{}
}}

type otelenc struct {
	tree spantree

	err error
	j   *jsontext.Encoder

	counts ExportCounts
}

// spantree groups spans by:
// - span.Resource.Equivalent()
// - span.InstrumentationScope()
// - list of spans
type spantree map[attribute.Distinct]spantreeRes

type spantreeRes struct {
	res    *sdkresource.Resource
	scopes map[instrumentation.Scope][]sdktrace.ReadOnlySpan
}

// write writes spans to w.
func (e *otelenc) write(w io.Writer, spans []sdktrace.ReadOnlySpan, opts []jsontext.Options) error {
	e.counts = ExportCounts{}

	// Build e.tree.
	e.groupSpans(spans)

	// Give the new writer to the JSON encoder.
	e.err = nil
	if e.j == nil {
		e.j = jsontext.NewEncoder(w, opts...)
	} else {
		e.j.Reset(w, opts...)
	}

	// Emit the JSON.
	e.requestStart()
	for _, rg := range e.tree {
		var writtenResource bool
		for _, ig := range rg.scopes {
			var writtenScope bool
			for _, s := range ig {
				if !writtenResource {
					writtenResource = true
					e.resourceStart(rg.res) // s.Resource() allocates.
				}
				if !writtenScope {
					writtenScope = true
					e.scopeStart(s.InstrumentationScope())
				}
				e.span(s)
			}
			if writtenScope {
				e.scopeEnd()
			}
		}
		if writtenResource {
			e.resourceEnd()
		}
	}
	e.requestEnd()
	if e.err != nil {
		return fmt.Errorf("%w (path %s)", e.err, e.j.StackPointer())
	}
	if e.j.StackDepth() != 0 {
		return fmt.Errorf("json stack depth is: %d: %s", e.j.StackDepth(), e.j.StackPointer())
	}
	return nil
}

// groupSpans constructs the resource/scope/spans tree.
//
// The OTEL wire format groups spans at two levels: the resource level, then the
// instrumentation scope level, before having a flat list of spans.
//
// For each span in spans, distinct resources are identified by
// span.Resource().Equivalent(), within which distinct instrumentation scopes
// are identified by span.InstrumentationScope().
func (e *otelenc) groupSpans(spans []sdktrace.ReadOnlySpan) {
	// Reset the tree.
	//
	// We're going to see the same resources and instrumentation scopes
	// over and over again, so only clear out the slices, keeping their memory.
	// These will be naturally capped by batching performed by the exporter.
	if e.tree == nil {
		e.tree = make(spantree, 3)
	}
	for _, r := range e.tree {
		for k, v := range r.scopes {
			r.scopes[k] = v[:0]
		}
	}

	// Group the spans into the tree.
	for _, s := range spans {
		// Group by resource, into rg.
		res := s.Resource()
		rk := res.Equivalent()
		rg, ok := e.tree[rk]
		if !ok {
			rg = spantreeRes{
				res:    res,
				scopes: make(map[instrumentation.Scope][]sdktrace.ReadOnlySpan, 3),
			}
			e.tree[rk] = rg
		}

		// Group by instrumentation scope, into ig.
		ik := s.InstrumentationScope()
		ig, ok := rg.scopes[ik]
		if !ok {
			ig = make([]sdktrace.ReadOnlySpan, 0, 20)
			rg.scopes[ik] = ig
		}

		rg.scopes[ik] = append(ig, s)
	}
}

// requestStart starts https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/collector/trace/v1#ExportTraceServiceRequest.
func (e *otelenc) requestStart() {
	// { <ExportTraceServiceRequest> "resourceSpans": [ <resourceSpans>
	e.tok(jsontext.BeginObject)
	e.str("resourceSpans")
	e.tok(jsontext.BeginArray)
}

// requestEnd ends https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/collector/trace/v1#ExportTraceServiceRequest.
func (e *otelenc) requestEnd() {
	// </resourceSpans> ] </ExportTraceServiceRequest> }
	e.tok(jsontext.EndArray)
	e.tok(jsontext.EndObject)
}

// resourceStart starts https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#ResourceSpans.
func (e *otelenc) resourceStart(res *sdkresource.Resource) {
	// { <ResourceSpans> "schemaUrl": ""
	e.tok(jsontext.BeginObject)
	e.fieldstropt("schemaUrl", res.SchemaURL())

	// "resource": { <Resource> "attributes": [...] </Resource> }
	// https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/resource/v1#Resource
	if attrs := res.Attributes(); len(attrs) > 0 {
		e.str("resource")
		e.tok(jsontext.BeginObject)
		e.attrs(attrs)
		e.tok(jsontext.EndObject)
	}

	// "scopeSpans": [ <scopeSpans>
	e.str("scopeSpans")
	e.tok(jsontext.BeginArray)
}

// resourceEnd ends https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#ResourceSpans.
func (e *otelenc) resourceEnd() {
	// </scopeSpans> ] </ResourceSpans> }
	e.tok(jsontext.EndArray)
	e.tok(jsontext.EndObject)
}

// scopeStart starts https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#ScopeSpans.
func (e *otelenc) scopeStart(scope instrumentation.Scope) {
	// { <ScopeSpans> "schemaUrl": "...",
	e.tok(jsontext.BeginObject)
	e.fieldstropt("schemaUrl", scope.SchemaURL)
	if scope.Name != "" || scope.Version != "" {
		// "scope": { <InstrumentationScope> "name": "", "version": "" </InstrumentationScope> }
		// https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/common/v1#InstrumentationScope
		e.str("scope")
		e.tok(jsontext.BeginObject)
		e.fieldstropt("name", scope.Name)
		e.fieldstropt("version", scope.Version)
		e.tok(jsontext.EndObject)
	}

	// "spans": [ <spans>
	e.str("spans")
	e.tok(jsontext.BeginArray)
}

// scopeEnd ends https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#ScopeSpans.
func (e *otelenc) scopeEnd() {
	// </spans> ] </ScopeSpans> }
	e.tok(jsontext.EndArray)
	e.tok(jsontext.EndObject)
}

// span encodes https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#Span.
func (e *otelenc) span(s sdktrace.ReadOnlySpan) {
	sc := s.SpanContext()

	// { <Span>
	e.tok(jsontext.BeginObject)

	var (
		traceID      = sc.TraceID()
		spanID       = sc.SpanID()
		parent       = s.Parent()
		parentSpanID = parent.SpanID()
	)
	e.fieldhexstr("traceId", traceID[:])
	e.fieldhexstr("spanId", spanID[:])
	if parentSpanID.IsValid() {
		e.fieldhexstr("parentSpanId", parentSpanID[:])
	}

	e.fieldstr("name", s.Name())
	e.fieldint("kind", otlpSpanKind(s.SpanKind()))
	e.fieldintopt("flags", otlpSpanFlags(sc.TraceFlags(), parent))
	e.fieldint64stropt("startTimeUnixNano", s.StartTime().UnixNano())
	e.fieldint64stropt("endTimeUnixNano", s.EndTime().UnixNano())
	e.fieldintopt("droppedAttributesCount", int64(s.DroppedAttributes()))
	e.fieldintopt("droppedEventsCount", int64(s.DroppedEvents()))
	e.fieldintopt("droppedLinksCount", int64(s.DroppedLinks()))

	if state := sc.TraceState(); state.Len() > 0 {
		// TODO(icio): This uses strings.Builder - reimplement? I doubt we'll
		// use this much. Might be OK like this.
		e.fieldstr("traceState", state.String())
	}

	{
		// "status": { <Status> "code": 1, "message": "" </Status>}
		st := s.Status()
		e.str("status")
		e.tok(jsontext.BeginObject)
		e.fieldintopt("code", otlpStatusCode(st.Code))
		if st.Description != "" {
			e.fieldstropt("message", st.Description)
		}
		e.tok(jsontext.EndObject)
	}

	e.events(s.Events())
	e.links(s.Links())
	e.attrs(s.Attributes())

	// </Span> }
	e.tok(jsontext.EndObject)
}

// otlpSpanKind transforms a SpanKind to an OTLP span kind.
func otlpSpanKind(kind trace.SpanKind) int64 {
	switch kind {
	case trace.SpanKindInternal:
		return 1
	case trace.SpanKindClient:
		return 3
	case trace.SpanKindServer:
		return 2
	case trace.SpanKindProducer:
		return 4
	case trace.SpanKindConsumer:
		return 5
	default:
		return 0
	}
}

func otlpStatusCode(c codes.Code) int64 {
	switch c {
	default:
		return 0
	case codes.Ok:
		return 1 // NOTE: The Ok code in OTLP is 1.
	case codes.Error:
		return 2 // NOTE: The error code in OTLP is 2.
	}
}

func otlpSpanFlags(tf trace.TraceFlags, parent trace.SpanContext) int64 {
	// Lower 8 bits are the W3C TraceFlags.
	flags := int64(tf)
	// Bit 8 (`HAS_IS_REMOTE`) indicates whether the value is known.
	flags |= 1 << 8
	if parent.IsRemote() {
		// Bit 9 (`IS_REMOTE`) indicates whether the span or link is remote.
		flags |= 1 << 9
	}
	return flags
}

// events encodes a "events" field containing multiple
// https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#Span_Event.
func (e *otelenc) events(events []sdktrace.Event) {
	if len(events) == 0 {
		return
	}
	e.counts.Events += int64(len(events))
	e.str("events")
	e.tok(jsontext.BeginArray)
	for _, ev := range events {
		e.tok(jsontext.BeginObject)
		e.fieldint64stropt("timeUnixNano", ev.Time.UnixNano())
		e.fieldstropt("name", ev.Name)
		e.attrs(ev.Attributes)
		e.fieldintopt("droppedAttributesCount", int64(ev.DroppedAttributeCount))
		e.tok(jsontext.EndObject)
	}
	e.tok(jsontext.EndArray)
}

// links encodes a "links" field containing multiple
// https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/trace/v1#Span_Link.
func (e *otelenc) links(links []sdktrace.Link) {
	if len(links) == 0 {
		return
	}
	e.counts.Links += int64(len(links))
	e.str("links")
	e.tok(jsontext.BeginArray)
	for _, lnk := range links {
		e.tok(jsontext.BeginObject)
		traceID, spanID := lnk.SpanContext.TraceID(), lnk.SpanContext.SpanID()
		e.fieldhexstr("traceId", traceID[:])
		e.fieldhexstr("spanId", spanID[:])
		e.fieldintopt("flags", otlpSpanFlags(lnk.SpanContext.TraceFlags(), lnk.SpanContext))
		e.attrs(lnk.Attributes)
		e.fieldintopt("droppedAttributesCount", int64(lnk.DroppedAttributeCount))
		e.tok(jsontext.EndObject)
	}
	e.tok(jsontext.EndArray)
}

// attrs encodes an "attributes" field containing multiple
// https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/common/v1#KeyValue.
func (e *otelenc) attrs(attrs []attribute.KeyValue) {
	if len(attrs) == 0 {
		return
	}

	e.str("attributes")
	e.tok(jsontext.BeginArray)
	for _, attr := range attrs {
		e.tok(jsontext.BeginObject)
		e.fieldstropt("key", string(attr.Key))

		e.str("value")
		e.attrVal(attr.Value)
		e.tok(jsontext.EndObject)
	}
	e.tok(jsontext.EndArray)
}

// attrVal encodes a https://pkg.go.dev/go.opentelemetry.io/proto/otlp@v1.3.1/common/v1#AnyValue.
func (e *otelenc) attrVal(v attribute.Value) {
	// scalars: {"${type}Value": ${value}}, e.g. {"intValue": 3}
	// slices: {"arrayValue": {"values": [{"${type}Value": ${value}}, ...]}}
	switch v.Type() {
	case attribute.BOOL:
		e.attrValBool(v.AsBool())
	case attribute.BOOLSLICE:
		e.attrValBoolSlice(v.AsBoolSlice())
	case attribute.INT64:
		e.attrValInt(v.AsInt64())
	case attribute.INT64SLICE:
		e.attrValIntSlice(v.AsInt64Slice())
	case attribute.FLOAT64:
		e.attrValFloat(v.AsFloat64())
	case attribute.FLOAT64SLICE:
		e.attrValFloatSlice(v.AsFloat64Slice())
	case attribute.STRING:
		e.attrValString(v.AsString())
	case attribute.STRINGSLICE:
		e.attrValStringSlice(v.AsStringSlice())
	default:
		e.attrValString("INVALID")
	}
}

func (e *otelenc) attrValBool(b bool) {
	e.tok(jsontext.BeginObject)
	e.fieldbool("boolValue", b)
	e.tok(jsontext.EndObject)
}

func (e *otelenc) attrValBoolSlice(bs []bool) {
	e.attrSliceOpen()
	for _, b := range bs {
		e.attrValBool(b)
	}
	e.attrSliceClose()
}

func (e *otelenc) attrValInt(n int64) {
	e.tok(jsontext.BeginObject)
	e.fieldint64str("intValue", n)
	e.tok(jsontext.EndObject)
}

func (e *otelenc) attrValIntSlice(ns []int64) {
	e.attrSliceOpen()
	for _, n := range ns {
		e.attrValInt(n)
	}
	e.attrSliceClose()
}

func (e *otelenc) attrValFloat(f float64) {
	e.tok(jsontext.BeginObject)
	e.fieldfloat("doubleValue", f)
	e.tok(jsontext.EndObject)
}

func (e *otelenc) attrValFloatSlice(ns []float64) {
	e.attrSliceOpen()
	for _, n := range ns {
		e.attrValFloat(n)
	}
	e.attrSliceClose()
}

func (e *otelenc) attrValString(s string) {
	e.tok(jsontext.BeginObject)
	e.fieldstr("stringValue", s)
	e.tok(jsontext.EndObject)
}

func (e *otelenc) attrValStringSlice(ss []string) {
	e.attrSliceOpen()
	for _, s := range ss {
		e.attrValString(s)
	}
	e.attrSliceClose()
}

func (e *otelenc) attrSliceOpen() {
	// {"arrayValue": {"values": [
	e.tok(jsontext.BeginObject)
	e.str("arrayValue")
	e.tok(jsontext.BeginObject)
	e.str("values")
	e.tok(jsontext.BeginArray)
}

func (e *otelenc) attrSliceClose() {
	// ]}}
	e.tok(jsontext.EndArray)
	e.tok(jsontext.EndObject)
	e.tok(jsontext.EndObject)
}

func (e *otelenc) tok(t jsontext.Token) {
	if e.err == nil {
		e.err = e.j.WriteToken(t)
	}
}

func (e *otelenc) str(s string) {
	e.tok(jsontext.String(s))
}

func (e *otelenc) field(f string, v jsontext.Token) {
	e.str(f)
	e.tok(v)
}

func (e *otelenc) fieldbool(f string, b bool) {
	e.field(f, jsontext.Bool(b))
}

func (e *otelenc) fieldstr(f, s string) {
	e.field(f, jsontext.String(s))
}

func (e *otelenc) fieldstropt(f, s string) {
	if s != "" {
		e.fieldstr(f, s)
	}
}

func (e *otelenc) fieldhexstr(f string, v []byte) {
	e.str(f)
	b := e.j.AvailableBuffer()
	b = append(b, '"')
	b = hex.AppendEncode(b, v)
	b = append(b, '"')
	e.err = cmp.Or(e.err, e.j.WriteValue(b))
}

func (e *otelenc) fieldint(f string, n int64) {
	e.field(f, jsontext.Int(n))
}

func (e *otelenc) fieldintopt(f string, n int64) {
	if n != 0 {
		e.fieldint(f, n)
	}
}

// fieldint64str writes an int64 field encoded as a JSON string, as required
// by the proto3 JSON mapping for 64-bit integer types (int64, fixed64,
// etc.): https://protobuf.dev/programming-guides/json/. Encoding these as
// JSON numbers breaks strict OTLP/JSON parsers (e.g. husky/refinery) and
// risks precision loss in float64-based JSON decoders.
func (e *otelenc) fieldint64str(f string, n int64) {
	e.str(f)
	b := e.j.AvailableBuffer()
	b = append(b, '"')
	b = strconv.AppendInt(b, n, 10)
	b = append(b, '"')
	e.err = cmp.Or(e.err, e.j.WriteValue(b))
}

func (e *otelenc) fieldint64stropt(f string, n int64) {
	if n != 0 {
		e.fieldint64str(f, n)
	}
}

func (e *otelenc) fieldfloat(f string, n float64) {
	e.field(f, jsontext.Float(n))
}

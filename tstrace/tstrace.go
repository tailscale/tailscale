// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// package tstrace provide configures tracing for control.
package tstrace

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json/jsontext"
	"flag"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"tailscale.com/envknob"
	"tailscale.com/net/tsaddr"
	"tailscale.com/syncs"
	"tailscale.com/tstrace/internal/fastotel"
	"tailscale.com/tsweb"
	"tailscale.com/util/ctxkey"
	"tailscale.com/util/testenv"
	"tailscale.com/version"
)

// Propagation is used to read and write [trace.SpanContext] into transmittable
// sets of headers, e.g. [http.Header] when wrapped in
// [propagation.HeaderCarrier].
var Propagation = fastotel.TraceContext{}

// ForceSampleKey is the key of a trace attribute that will force a
// trace to be sampled. The attribute value should be a boolean 'true'. This
// should only be used for infrequently-occurring traces, such as error cases.
//
// Note that this attribute must be provided when a trace span is constructed,
// using trace.WithAttributes. Attributes that are set using span.SetAttributes
// are not provided in the SamplingParameters used to make a decision.
const ForceSampleKey = attribute.Key("__force_sample")

// ForceSampleContextKey is the same as ForceSampleKey, but can be set in a
// [context.Context] with a value of 'true' to force the trace to be sampled.
//
// It is additive with ForceSampleKey, so if either are set, the trace will be
// forced to be sampled. Setting the value to 'false' explicitly has no
// meaning.
var ForceSampleContextKey = ctxkey.New("force-trace-sample", false)

// SetSamplingRate sets the sampling rate for the sampler. Rate is a value
// between 0 and 1. A rate of 0 means no traces are sampled.
//
// When running in a test binary, the tb argument is required and
// the sample rate will be restored to the previously-set value after
// the test finishes.
func SetSamplingRate(tb testenv.TB, rate float64) {
	if tb == nil {
		if testenv.InTest() {
			panic("tb is required in test binaries")
		}
	} else {
		if testenv.InParallelTest(tb) {
			panic("can't use SetSamplingRate in parallel tests")
		}
		was := float64(sampler.rate.Load()) / float64(rateSamplerMaxUintRate)
		tb.Cleanup(func() { setSamplingRate(was) })
	}
	setSamplingRate(rate)
}

func setSamplingRate(rate float64) {
	sampler.setRate(rate)
}

func init() {
	// Set the default sampling rate to 0.
	sampler.setRate(0)
}

var (
	sampler      rateSampler
	alwaysSample = sdktrace.AlwaysSample()
	neverSample  = sdktrace.NeverSample()

	// forceRecordKey is a context key that can be used to force the sampler to
	// make a certain decision. In production, it will force the sending of the
	// trace to Refinery, but unlike the ForceSampleKey attribute key, it will
	// not force Refinery to send the trace to Honeycomb.
	forceRecordKey = ctxkey.New("force-trace-record", false)
)

// RandomSampler returns the global sampler which follows our configured trace
// rate. This sampler can be used with [sdktrace.ParentBasedSamplerOption].
// [sdktrace.TracerProvider]s created by [New] use this sampler wrapped
// in [sdktrace.ParentBased], by default.
func RandomSampler() *rateSampler {
	return &sampler
}

func NewSamplerForTest() *rateSampler {
	s := new(rateSampler)
	s.setRate(1)
	return s
}

// rateSampler implements the sdktrace.Sampler interface and provides a
// mechanism to update the sampling rate at runtime.
type rateSampler struct {
	rate         atomic.Uint64 // [0, 1<<63]
	alwaysSample atomic.Bool
	underlying   syncs.AtomicValue[sdktrace.Sampler]
}

const rateSamplerMaxUintRate = math.MaxInt64 // Max of [rand.Int64].

func (s *rateSampler) setRate(rate float64) {
	if rate >= 1 {
		// TraceIDRatioBased returns a different type of sampler if the rate >= 1.
		// This breaks the atomic.Value interface.
		s.rate.Store(rateSamplerMaxUintRate)
		s.alwaysSample.Store(true)
		return
	}

	s.alwaysSample.Store(false)
	if rate <= 0 {
		s.rate.Store(0)
		s.underlying.Store(neverSample)
		return
	}
	s.rate.Store(uint64(rate * rateSamplerMaxUintRate))
	s.underlying.Store(sdktrace.TraceIDRatioBased(rate))
}

// ShouldSampleBool returns a boolean indicating whether the next result would
// be sampled. We use this in [NewMiddleware] where we want to decide in advance
// whether a request should be traced.
func (s *rateSampler) ShouldSampleBool(ctx context.Context) bool {
	if ForceSampleContextKey.Value(ctx) {
		return true
	}
	return rand.Int64() <= int64(s.rate.Load())
}

func (s *rateSampler) ShouldSample(parameters sdktrace.SamplingParameters) sdktrace.SamplingResult {
	if sample, ok := s.shouldForceSample(parameters); ok {
		if sample {
			return alwaysSample.ShouldSample(parameters)
		}
		return neverSample.ShouldSample(parameters)
	}
	return s.underlying.Load().ShouldSample(parameters)
}

func (s *rateSampler) shouldForceSample(parameters sdktrace.SamplingParameters) (force, ok bool) {
	if parameters.ParentContext != nil {
		if sample, ok := forceRecordKey.ValueOk(parameters.ParentContext); ok {
			return sample, true
		}

		// Note that if the ForceSampleContextKey is set to 'false', we ignore
		// it.
		if ForceSampleContextKey.Value(parameters.ParentContext) {
			return true, true
		}
	}
	if s.alwaysSample.Load() {
		return true, true
	}

	// Check for the "force sample" attribute.
	for _, v := range parameters.Attributes {
		if v.Key == ForceSampleKey && v.Value.Type() == attribute.BOOL && v.Value.AsBool() {
			return true, true
		}
	}

	return false, false
}

func (s *rateSampler) Description() string {
	return "control-sampler"
}

func init() {
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(cause error) {
		log.Printf("otel error: %s", cause)
	}))
}

// New initializes the tracing system and returns a shutdown function which
// must be called to shutdown and flush the traces to the exporter.
//
// If no o.CollectorAddress is defined or an error is found in config, a working
// no-op TracerProvider and shutdown function are returned, so each program can
// choose whether that's a fatal error.
func New(ctx context.Context, serviceName string, o Options) (tracerProvider trace.TracerProvider, shutdown func(context.Context) error, err error) {
	defer func() {
		// If we return an error, return no-op tracer/shutdown.
		if tracerProvider == nil {
			tracerProvider = noop.NewTracerProvider()
		}
		if shutdown == nil {
			if shutter, ok := tracerProvider.(interface{ Shutdown(context.Context) error }); ok {
				shutdown = shutter.Shutdown
			} else {
				shutdown = func(context.Context) error { return nil }
			}
		}
	}()

	if o.SendToHoneycombDev && o.CollectorAddress == "" {
		// In dev, submit traces directly to Honeycomb dev environment.
		o.CollectorAddress = "api.honeycomb.io"
		o.CollectorHeaders = make(http.Header)
		o.CollectorHeaders.Set("X-Honeycomb-Team", "hcaik_01knhkqse9senrmx040911bynf8d7gqzkcap8p0c6407nxdqzndaf5bjd4")
		o.TraceSampleRate = 1
	}

	// Don't configure tracing if the address is not set or there's no exporter.
	if o.CollectorAddress == "" && o.Exporter == nil {
		return nil, nil, nil
	}

	// Use the default service name.
	if o.Exporter == nil {
		o.Exporter, err = buildDefaultExporter(ctx, o)
		if err != nil {
			return nil, nil, err
		}
	}
	if o.Resource == nil {
		// Create the resource describing all spans created by this process.
		o.Resource, err = resource.New(ctx, append(
			[]resource.Option{
				resource.WithAttributes(
					semconv.ServiceName(serviceName),
					semconv.ServiceVersion(version.Long()),
				),
			},
			o.ResourceOpts...,
		)...)
		if err != nil {
			return nil, nil, fmt.Errorf("creating resource: %w", err)
		}
	}
	if o.IDGenerator == nil {
		o.IDGenerator = newRandomIDGenerator()
	}

	// Create the tracer provider which ultimately creates Tracers and Spans.
	var tp trace.TracerProvider

	// Use OTEL sdktrace
	stp := sdktrace.NewTracerProvider(
		// TODO: configure in some manner
		sdktrace.WithSampler(sdktrace.ParentBased(&sampler, o.ParentSamplerOpts...)),
		// Traces are sent in batches.
		sdktrace.WithSpanProcessor(o.Exporter),
		sdktrace.WithResource(o.Resource),
		sdktrace.WithIDGenerator(o.IDGenerator),
	)
	tp = stp
	shutdown = stp.Shutdown

	if o.TraceSampleRate >= 0 {
		SetSamplingRate(o.TB, o.TraceSampleRate)
	}
	return tp, shutdown, nil
}

func buildDefaultExporter(ctx context.Context, o Options) (sdktrace.SpanProcessor, error) {
	// The exporter, for sending traces to the collector.
	// We wrap this in a batcher below.
	h := o.CollectorHeaders
	exporter, err := newExporter(ctx, o.CollectorAddress, h, o.CollectorForceHTTP)
	if err != nil {
		return nil, fmt.Errorf("creating exporter: %w", err)
	}

	maxQueueSize := cmp.Or(envknob.RegisterInt("TS_TRACE_MAX_EXPORT_QUEUE_SIZE")(), 4096)
	maxBatchSize := cmp.Or(envknob.RegisterInt("TS_TRACE_MAX_EXPORT_BATCH_SIZE")(), 1024)

	// The batcher, which batches individual spans before export.
	batcherOpts := make([]sdktrace.BatchSpanProcessorOption, 0, len(o.BatcherOpts)+4)
	for _, o := range o.BatcherOpts {
		batcherOpts = append(batcherOpts, o)
	}
	batcherOpts = append(batcherOpts,
		sdktrace.WithMaxQueueSize(maxQueueSize),         // Max items pending export.
		sdktrace.WithMaxExportBatchSize(maxBatchSize),   // Max spans in one export.
		sdktrace.WithBatchTimeout(500*time.Millisecond), // Max time between exports.
		sdktrace.WithExportTimeout(30*time.Second),      // Max time spent on one export.)
	)
	batcher := sdktrace.NewBatchSpanProcessor(exporter, batcherOpts...)

	return batcher, nil
}

// Options for [New].
type Options struct {
	// Resource lets you override the resource to use for traces.
	Resource *resource.Resource

	// IDGenerator lets you override the ID generator to use for traces.
	IDGenerator sdktrace.IDGenerator

	// Exporter lets you override the exporting logic that [Init] creates.
	// Useful for testing code that calls [Init] and accepts [Options].
	Exporter sdktrace.SpanProcessor

	// TraceSampleRate is passed to [SetSamplingRate] when non-negative.
	TraceSampleRate float64
	// ParentSamplerOpts customize how local- and remote-traces' recording
	// status impacts the local trace provider.
	ParentSamplerOpts []sdktrace.ParentBasedSamplerOption

	// BatcherOpts are used to customise the way Spans are batched before they
	// are exported.
	BatcherOpts []sdktrace.BatchSpanProcessorOption

	// CollectorAddress is the host:port of the OpenTelemetry collector service,
	// e.g. Jaeger, Honeycomb Refinery, or Honeycomb itself. We connect to this
	// service over https unless CollectorForceHTTP is true.
	//
	// If empty, [InitTracing] does nothing.
	CollectorAddress string
	// CollectorForceHTTP forces us to connect to CollectorAddress over HTTP,
	// instead of HTTPS, even if the address is not localhost.
	CollectorForceHTTP bool
	// CollectorHeaders are additional headers added to all HTTP requests to
	// the OpenTelemetry collector.
	CollectorHeaders http.Header

	// ResourceOpts are used when calling [resource.New].
	ResourceOpts []resource.Option

	// SendToHoneycombDev causes logs to be sent to the Honeycomb dev environment
	// using built-in credentials, if and only if running in dev or test.
	SendToHoneycombDev bool

	TB testenv.TB // if in a test
}

// RegisterFlags adds standard trace configuration flags, such that calling
// flag.Parse() sets the respective fields in o.
func RegisterFlags(o *Options) {
	flag.Float64Var(&o.TraceSampleRate, "trace-rate", -1, "the tracing sample rate in the range 0 (none) to 1 (all) (ignored by default)")

	// Set CollectorForceHTTP to true if --collector-addr and
	// --collector-allow-http are the same address. These funcs are invoked in
	// the order the arguments appear on the command-line, so we take care to
	// support either order.
	var addrAllowHTTP string
	flag.Func("collector-addr", "tracing collector address. If no address is provided, tracing is not enabled.", func(addr string) error {
		o.CollectorAddress = addr
		o.CollectorForceHTTP = addr == addrAllowHTTP
		return nil
	})
	flag.Func("collector-allow-http", "if set to the same value as collector-addr, traces are sent over HTTP instead of HTTPS.", func(addr string) error {
		addrAllowHTTP = addr
		o.CollectorForceHTTP = addrAllowHTTP == o.CollectorAddress
		return nil
	})
	flag.BoolVar(&o.SendToHoneycombDev, "trace-to-honeycomb-dev", false, "if true, tstrace will send traces to the Honeycomb dev environment using built-in credentials, if and only if running in dev or test.")
}

// randomIDGenerator is a trace ID generator that generates random IDs. We use
// this instead of the default trace ID generator because the default generator
// uses a mutex which gets very expensive with high concurrency.
// See https://github.com/open-telemetry/opentelemetry-go/pull/3134
type randomIDGenerator struct{}

var _ sdktrace.IDGenerator = (*randomIDGenerator)(nil)

func newRandomIDGenerator() randomIDGenerator {
	return randomIDGenerator{}
}

var (
	// Assert that trace.TraceID and SpanID are sized correctly.
	_ [8]byte  = trace.SpanID{}
	_ [16]byte = trace.TraceID{}
)

func (gen randomIDGenerator) NewSpanID(ctx context.Context, traceID trace.TraceID) (sid trace.SpanID) {
	binary.NativeEndian.PutUint64(sid[:], rand.Uint64())
	return sid
}

func (gen randomIDGenerator) NewIDs(ctx context.Context) (tid trace.TraceID, sid trace.SpanID) {
	return newTraceID(), gen.NewSpanID(ctx, tid)
}

func newTraceID() (tid trace.TraceID) {
	binary.NativeEndian.PutUint64(tid[:8], rand.Uint64())
	binary.NativeEndian.PutUint64(tid[8:], rand.Uint64())
	return tid
}

// newExporter returns an opentelementry exporter.
func newExporter(ctx context.Context, collectorAddr string, headers http.Header, forceHTTP bool) (sdktrace.SpanExporter, error) {
	return &fastotel.JSONHTTPSpanExporter{
		// Export options.
		HTTPC:   http.DefaultClient,
		URL:     exporterURL(forceHTTP, collectorAddr, "/v1/traces"),
		Headers: headers,

		Compression: fastotel.CompressionZstd,
		JSONOptions: []jsontext.Options{
			jsontext.EscapeForHTML(false),
			jsontext.EscapeForJS(false),
			jsontext.AllowInvalidUTF8(true),
		},

		// Exporter callbacks for tracking metrics.
		OnError: func(ctx context.Context, xerr *fastotel.SpanExportError) (retry bool) {
			if fastotel.DefaultSpanExportErrorHandler(ctx, xerr) {
				return true
			}
			return false
		},
		OnSuccess: func(succ fastotel.SpanExportSuccess) {
			if succ.PartialSuccess.ErrorMessage != "" {
				log.Printf("otel exporter warning: %s", succ.PartialSuccess.ErrorMessage)
			}
		},
		OnAbort: func(ctx context.Context, xerr *fastotel.SpanExportError) (handled bool) {
			return false // Pass the error to otel.Handle.
		},
	}, nil
}

func exporterURL(forceHTTP bool, hostport, path string) string {
	if exportWithHTTP(hostport, forceHTTP) {
		return "http://" + hostport + "/" + strings.TrimLeft(path, "/")
	}
	return "https://" + hostport + "/" + strings.TrimLeft(path, "/")
}

// exportWithHTTP reports whether traces should be sent to
// collectorAddr using plain HTTP instead of HTTPS (the default).
func exportWithHTTP(collectorAddr string, forceHTTP bool) bool {
	if forceHTTP {
		return true
	}
	ap, err := netip.ParseAddrPort(collectorAddr)
	if err == nil {
		if tsaddr.IsTailscaleIP(ap.Addr()) || ap.Addr().IsLoopback() {
			return true
		}
	} else if strings.HasPrefix(collectorAddr, "localhost:") {
		return true
	}
	return false
}

type attrBag struct{ attrs []attribute.KeyValue }

func (b *attrBag) reset() {
	b.attrs = b.attrs[:0]
}

func (b *attrBag) add(kv attribute.KeyValue) {
	if kv.Key == "" {
		return
	}
	b.attrs = append(b.attrs, kv)
}

var attrPool = syncs.Pool[*attrBag]{New: func() *attrBag { return &attrBag{} }}

// IDPropagationTransport is a http.RoundTripper transport which forwards a
// [tsweb.RequestID] and [trace.SpanContext] from the request's context to the
// server handling the request in the tsweb.RequestIDHeader header, if not
// already set.
//
// We use this when forwarding requests from control.Server in-memory to
// controlapi.apiService to ensure that they use the same RequestID all the way
// through, making it easier to correlate the logs.
type IDPropagationTransport struct {
	Base http.RoundTripper
}

func (idt *IDPropagationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx := r.Context()

	var id tsweb.RequestID
	if r.Header.Get(tsweb.RequestIDHeader) == "" {
		id = tsweb.RequestIDKey.Value(ctx)
	}

	var sc trace.SpanContext
	if r.Header.Get("Traceparent") == "" {
		sc = trace.SpanContextFromContext(ctx)
	}

	if id != "" || sc.IsValid() {
		r = r.Clone(ctx)
		if id != "" {
			r.Header.Set(tsweb.RequestIDHeader, id.String())
		}
		if sc.IsValid() {
			// TODO(icio): We've already got the SpanContext, can we not pass it in?
			Propagation.Inject(ctx, propagation.HeaderCarrier(r.Header))
		}
	}

	return idt.Base.RoundTrip(r)
}

// FuncExporter is a [sdktrace.SpanExporter] implemented by funcs.
//
// It is primarily meant for tests.
type FuncExporter struct {
	// SpanExporter is used as the fallback if ExportSpansFunc
	// or ShutdownFunc are nil.
	sdktrace.SpanExporter

	// ExportSpansFunc, if non-nil, is used instead of SpanExporter.ExportSpansFunc.
	ExportSpansFunc func(ctx context.Context, spans []sdktrace.ReadOnlySpan) error

	// ShutdownFunc, if non-nil, is used instead of SpanExporter.ShutdownFunc.
	ShutdownFunc func(ctx context.Context) error
}

func (e *FuncExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if e.ExportSpansFunc == nil {
		return e.SpanExporter.ExportSpans(ctx, spans)
	}
	return e.ExportSpansFunc(ctx, spans)
}

func (e *FuncExporter) Shutdown(ctx context.Context) error {
	if e.ShutdownFunc == nil {
		return e.SpanExporter.Shutdown(ctx)
	}
	return e.ShutdownFunc(ctx)
}

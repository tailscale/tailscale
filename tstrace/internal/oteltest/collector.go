// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package oteltest provides a stub OTEL server for use in testing.
package oteltest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	huskyotlp "github.com/honeycombio/husky/otlp"
	"github.com/klauspost/compress/zstd"
	"github.com/tinylib/msgp/msgp"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	otlptracesvc "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

type ReqLog struct {
	Method  string
	URL     string
	Headers http.Header
	Body    []byte // Decoded
	Export  *otlptracesvc.ExportTraceServiceRequest
}

type Collector struct {
	URL     string
	Addr    string
	ReqLogs []ReqLog
}

// NewCollector starts a http server which receives Open Telemetry Protocol
// trace exports, and records them in ReqLogs. The server can decode zstd and
// gzip, and unmarshal JSON and protobuf.
func NewCollector(tb testing.TB) *Collector {
	col := &Collector{}

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte

		// Read the body.
		if r.Body != nil {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				tb.Errorf("reading request body: %s", err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			body = b
		}

		// Decode it.
		if enc := r.Header.Get("Content-Encoding"); len(body) > 0 && enc != "" {
			b, err := decode(body, enc)
			if err != nil {
				tb.Errorf("decoding request body as %q: %s", enc, err)
				if errors.Is(err, errors.ErrUnsupported) {
					http.Error(w, err.Error(), http.StatusUnsupportedMediaType)
				} else {
					http.Error(w, err.Error(), http.StatusBadRequest)
				}
				return
			}
			body = b
		}

		// Parse it.
		var exp otlptracesvc.ExportTraceServiceRequest
		switch ct := r.Header.Get("Content-Type"); ct {
		case "application/json":
			// Format the JSON so we can log it with line numbers, correlated
			// with any positions referenced by the parse error messages, if
			// we need to debug them.
			j, err := formattedJSON(body)
			if err != nil {
				tb.Errorf("formatting request json: %s", err)
				http.Error(w, "json formatting: "+err.Error(), http.StatusBadRequest)
				return
			}

			// Unmarshal the request we made, using the canonical OTLP/JSON
			// decoder from the OTel collector's pdata module, and convert it
			// to the otlptracesvc type via their shared protobuf wire format.
			req := ptraceotlp.NewExportRequest()
			if err := req.UnmarshalJSON(j); err != nil {
				for i, s := 1, bufio.NewScanner(bytes.NewReader(j)); s.Scan(); i++ {
					tb.Logf("% 3d  %s", i, s.Text())
				}
				tb.Errorf("unmarshalling request json: %s", err)
				http.Error(w, "otlpjson: "+err.Error(), http.StatusBadRequest)
				return
			}
			pb, err := req.MarshalProto()
			if err != nil {
				tb.Errorf("proto-marshalling pdata-decoded request: %s", err)
				http.Error(w, "pdata to protobuf: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := proto.Unmarshal(pb, &exp); err != nil {
				tb.Errorf("proto-unmarshalling pdata-converted request: %s", err)
				http.Error(w, "proto: "+err.Error(), http.StatusBadRequest)
				return
			}

			// Check that husky (used by Honeycomb Refinery, based on
			// github.com/valyala/fastjson) decodes the JSON request to the
			// same data as the canonical pdata decoding above.
			if err := checkHuskyJSON(r.Context(), body, pb); err != nil {
				tb.Errorf("husky json decoding check: %s", err)
				http.Error(w, "husky: "+err.Error(), http.StatusBadRequest)
				return
			}
		case "application/x-protobuf":
			// Unmarshal the protobuf back into spans.
			err := proto.Unmarshal(body, &exp)
			if err != nil {
				tb.Errorf("proto-unmarshalling request protobuf: %s", err)
				http.Error(w, "proto: "+err.Error(), http.StatusBadRequest)
				return
			}
		default:
			tb.Errorf("unhandled content-type: %s", ct)
			http.Error(w, "unhandled content-type", http.StatusUnsupportedMediaType)
			return
		}

		// Log it.
		col.ReqLogs = append(col.ReqLogs, ReqLog{
			Method:  r.Method,
			URL:     r.URL.String(),
			Headers: r.Header.Clone(),
			Body:    body,
			Export:  &exp,
		})
		w.Write([]byte(`{"partialSuccess": {"rejectedSpans": 3, "errorMessage": "a warning"}}`))
	}))
	tb.Cleanup(s.Close)

	col.URL = s.URL
	col.Addr = strings.TrimPrefix(col.URL, "http://")
	return col
}

// decode bytes with Content-Encoding enc into their unencoded form.
func decode(b []byte, enc string) ([]byte, error) {
	switch enc {
	case "":
		return b, nil
	case "zstd":
		z, err := zstd.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		defer z.Close()
		return io.ReadAll(z)
	case "gzip":
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		defer z.Close()
		return io.ReadAll(z)
	default:
		return nil, fmt.Errorf("%w: %q", errors.ErrUnsupported, enc)
	}
}

func formattedJSON(in []byte) ([]byte, error) {
	var b bytes.Buffer
	err := jsonv1.Indent(&b, in, "", "  ")
	return b.Bytes(), err
}

// checkHuskyJSON checks that husky (the OTLP translation library used by
// Honeycomb Refinery, whose JSON decoder is based on
// github.com/valyala/fastjson) decodes the JSON request body to the same data
// as pb, the canonical pdata decoding of the same body re-encoded as
// protobuf.
//
// Husky does not decode into an [otlptracesvc.ExportTraceServiceRequest]: its
// direct JSON codepath translates straight into Honeycomb events. So instead
// we run pb through husky's protobuf codepath and compare the resulting
// events against those husky produced from the JSON body. Any difference
// means husky's fastjson decoding disagrees with pdata's.
func checkHuskyJSON(ctx context.Context, jsonBody, pb []byte) error {
	fromJSON, err := huskyTranslate(ctx, jsonBody, "application/json")
	if err != nil {
		return fmt.Errorf("translating json: %w", err)
	}

	fromProto, err := huskyTranslate(ctx, pb, "application/x-protobuf")
	if err != nil {
		return fmt.Errorf("translating protobuf: %w", err)
	}

	if diff := cmp.Diff(fromProto, fromJSON); diff != "" {
		return fmt.Errorf("husky decoded the json request differently from pdata (-protobuf +json):\n%s", diff)
	}
	return nil
}

// huskyBatch is a husky [huskyotlp.BatchMsgp] with the events' messagepack
// attributes decoded for comparison.
type huskyBatch struct {
	Dataset string
	Events  []huskyEvent
}

type huskyEvent struct {
	Attributes map[string]any
	Timestamp  time.Time
	SampleRate int32
}

// huskyTranslate translates an OTLP trace request body with husky, decoding
// the messagepack event attributes it produces so they can be compared.
func huskyTranslate(ctx context.Context, body []byte, contentType string) ([]huskyBatch, error) {
	res, err := huskyotlp.TranslateTraceRequestFromReaderSizedWithMsgp(
		ctx,
		io.NopCloser(bytes.NewReader(body)),
		huskyotlp.RequestInfo{
			// Any non-classic (not 32 hex chars) API key works here: it is
			// only used to decide how the target dataset is derived.
			ApiKey:      "oteltest-collector-e-and-s-key",
			ContentType: contentType,
		},
		int64(len(body)),
	)
	if err != nil {
		return nil, err
	}

	batches := make([]huskyBatch, 0, len(res.Batches))
	for _, b := range res.Batches {
		hb := huskyBatch{Dataset: b.Dataset}
		for _, e := range b.Events {
			attrs, _, err := msgp.ReadIntfBytes(e.Attributes)
			if err != nil {
				return nil, fmt.Errorf("decoding msgp attributes: %w", err)
			}
			m, ok := attrs.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("msgp attributes are %T, not a map", attrs)
			}
			hb.Events = append(hb.Events, huskyEvent{
				Attributes: m,
				Timestamp:  e.Timestamp,
				SampleRate: e.SampleRate,
			})
		}
		batches = append(batches, hb)
	}
	return batches, nil
}

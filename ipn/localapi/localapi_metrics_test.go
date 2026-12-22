// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnauth"
	"tailscale.com/util/clientmetric"
)

func postClientMetrics(t *testing.T, h *Handler, updates []clientmetric.MetricUpdate) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(updates)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/localapi/v0/upload-client-metrics", strings.NewReader(string(b)))
	rec := httptest.NewRecorder()
	h.serveUploadClientMetrics(rec, req)
	return rec
}

func TestServeUploadClientMetricsRequiresPermitWrite(t *testing.T) {
	const name = "test_localapi_metrics_denied"
	h := handlerForTest(t, &Handler{
		Actor:       &ipnauth.TestActor{Name: "alice"},
		PermitWrite: false,
	})
	rec := postClientMetrics(t, h, []clientmetric.MetricUpdate{{
		Name:  name,
		Type:  "counter",
		Value: 1,
		Op:    "add",
	}})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	metricsMu.Lock()
	_, ok := metrics[name]
	metricsMu.Unlock()
	if ok {
		t.Fatalf("metric %q registered despite denied request", name)
	}
}

func TestServeUploadClientMetricsBounds(t *testing.T) {
	h := handlerForTest(t, &Handler{
		Actor:       &ipnauth.TestActor{Name: "alice"},
		PermitWrite: true,
	})

	t.Run("invalid_name", func(t *testing.T) {
		rec := postClientMetrics(t, h, []clientmetric.MetricUpdate{{
			Name:  "bad-name",
			Type:  "counter",
			Value: 1,
		}})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
	})

	t.Run("name_too_long", func(t *testing.T) {
		rec := postClientMetrics(t, h, []clientmetric.MetricUpdate{{
			Name:  strings.Repeat("a", maxClientMetricNameLen+1),
			Type:  "counter",
			Value: 1,
		}})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
	})

	t.Run("too_many_updates", func(t *testing.T) {
		updates := make([]clientmetric.MetricUpdate, maxClientMetricsPerRequest+1)
		for i := range updates {
			updates[i] = clientmetric.MetricUpdate{Name: fmt.Sprintf("test_m_%d", i), Type: "counter", Value: 1}
		}
		rec := postClientMetrics(t, h, updates)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
	})

	t.Run("body_too_large", func(t *testing.T) {
		body := strings.Repeat(" ", maxClientMetricsBodyBytes) + "[]"
		req := httptest.NewRequest("POST", "/localapi/v0/upload-client-metrics", strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.serveUploadClientMetrics(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
		}
	})

	t.Run("invalid_update_is_atomic", func(t *testing.T) {
		name := fmt.Sprintf("test_localapi_metrics_atomic_%d", time.Now().UnixNano())
		rec := postClientMetrics(t, h, []clientmetric.MetricUpdate{
			{Name: name, Type: "counter", Value: 1},
			{Name: fmt.Sprintf("test_localapi_metrics_bad_%d", time.Now().UnixNano()), Type: "bogus", Value: 1},
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
		metricsMu.Lock()
		_, ok := metrics[name]
		metricsMu.Unlock()
		if ok {
			t.Fatalf("metric %q registered despite invalid update in same request", name)
		}
	})

	t.Run("registry_limit", func(t *testing.T) {
		metricsMu.Lock()
		saved := metrics
		metrics = make(map[string]*clientmetric.Metric, maxClientMetrics)
		for i := range maxClientMetrics {
			metrics[fmt.Sprintf("test_dummy_metric_%d", i)] = nil
		}
		metricsMu.Unlock()
		t.Cleanup(func() {
			metricsMu.Lock()
			metrics = saved
			metricsMu.Unlock()
		})

		rec := postClientMetrics(t, h, []clientmetric.MetricUpdate{{
			Name:  "test_localapi_metrics_over_limit",
			Type:  "counter",
			Value: 1,
		}})
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusTooManyRequests, rec.Body.String())
		}
	})

	t.Run("valid_updates", func(t *testing.T) {
		counterName := fmt.Sprintf("test_localapi_counter_%d", time.Now().UnixNano())
		gaugeName := fmt.Sprintf("test_localapi_gauge_%d", time.Now().UnixNano())
		if rec := postClientMetrics(t, h, []clientmetric.MetricUpdate{
			{Name: counterName, Type: "counter", Value: 2, Op: "add"},
			{Name: gaugeName, Type: "gauge", Value: 5, Op: "set"},
		}); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
		}
		if rec := postClientMetrics(t, h, []clientmetric.MetricUpdate{
			{Name: counterName, Value: 3, Op: "add"},
			{Name: gaugeName, Value: -2, Op: "add"},
		}); rec.Code != http.StatusOK {
			t.Fatalf("second status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
		}
		metricsMu.Lock()
		counter := metrics[counterName]
		gauge := metrics[gaugeName]
		metricsMu.Unlock()
		if counter == nil || counter.Value() != 5 {
			t.Fatalf("counter %q = %v, want 5", counterName, counter)
		}
		if gauge == nil || gauge.Value() != 3 {
			t.Fatalf("gauge %q = %v, want 3", gaugeName, gauge)
		}
	})
}

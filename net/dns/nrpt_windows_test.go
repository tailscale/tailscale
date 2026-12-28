// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"reflect"
	"testing"
)

type recordingNRPTWriter struct {
	calls   []string
	failOn  string
	failErr error
}

func (r *recordingNRPTWriter) SetDWordValue(name string, value uint32) error {
	r.calls = append(r.calls, name)
	if r.failOn == name {
		return r.failErr
	}
	return nil
}

func (r *recordingNRPTWriter) SetStringsValue(name string, value []string) error {
	r.calls = append(r.calls, name)
	if r.failOn == name {
		return r.failErr
	}
	return nil
}

func (r *recordingNRPTWriter) SetStringValue(name string, value string) error {
	r.calls = append(r.calls, name)
	if r.failOn == name {
		return r.failErr
	}
	return nil
}

func TestWriteNRPTValuesToOrder(t *testing.T) {
	w := &recordingNRPTWriter{}
	if err := writeNRPTValuesTo(w, "100.100.100.100", []string{".ts.net"}); err != nil {
		t.Fatalf("writeNRPTValuesTo returned unexpected error: %v", err)
	}

	want := []string{
		nrptRuleVersionName,
		nrptRuleServersName,
		nrptRuleFlagsName,
		nrptRuleDomsName,
	}
	if !reflect.DeepEqual(w.calls, want) {
		t.Fatalf("write order = %v, want %v (Name must be written last)", w.calls, want)
	}
}

func TestWriteNRPTValuesToStopsOnError(t *testing.T) {
	wantErr := errors.New("registry write failed")
	w := &recordingNRPTWriter{
		failOn:  nrptRuleServersName,
		failErr: wantErr,
	}
	err := writeNRPTValuesTo(w, "100.100.100.100", []string{".ts.net"})
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
	wantCalls := []string{nrptRuleVersionName, nrptRuleServersName}
	if !reflect.DeepEqual(w.calls, wantCalls) {
		t.Fatalf("calls = %v, want %v", w.calls, wantCalls)
	}
}

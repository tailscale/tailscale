// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_debug

package main

import (
	"context"
	"runtime"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"
	"tailscale.com/tstrace"
)

var tstraceOpts tstrace.Options

func init() {
	hookRegisterTraceFlags.Set(func() {
		tstrace.RegisterFlags(&tstraceOpts)
	})
	hookInitTracerProvider.Set(func(ctx context.Context) (trace.TracerProvider, func(context.Context) error, error) {
		tstraceOpts.ResourceOpts = append(tstraceOpts.ResourceOpts,
			resource.WithAttributes(
				attribute.String("os.type", runtime.GOOS),
				attribute.String("host.arch", runtime.GOARCH),
			),
		)
		return tstrace.New(ctx, "tailscaled", tstraceOpts)
	})
}

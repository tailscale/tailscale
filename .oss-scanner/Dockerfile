# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause

# Image used by OSS Scanner (github.com/anthropics/oss-scanner): builds this repo in a
# container, then audits it offline. Fetch everything the audit needs during this build.

FROM golang:1-trixie

ENV DEBIAN_FRONTEND=noninteractive \
    GOTOOLCHAIN=local

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*

# OSS Scanner contract: the checkout lives inside the image, at /src
COPY . /src
WORKDIR /src

# Build with Tailscale's Go fork, pinned by go.toolchain.rev and downloaded on first use of ./tool/go
RUN ./tool/go mod download && ./tool/go mod verify

# Build with debug info so stack traces match source, then compile every test binary to warm the caches
RUN ./tool/go build -gcflags='all=-N -l' ./cmd/... \
    && ./tool/go test -count=1 -run '^$' ./... \
    && ./tool/go test -race -count=1 -run '^$' ./...

# Smoke-test the image, but don't fail the build, test validation is not the goal
RUN ./tool/go test -short ./... || echo "WARNING: go test reported failures"

# The audit runs offline. Fail fast if anything still tries to fetch a module
ENV GOPROXY=off \
    GOSUMDB=off

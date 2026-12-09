// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	// zoneCacheTTL is how long the cached zones are used before they are refreshed.
	zoneCacheTTL = time.Minute
	// zoneCacheMinRefresh is the minimum interval between the refreshes
	// caused by lookups of zones that are not in the cache.
	zoneCacheMinRefresh = time.Second
)

// zones maps IPv6 zone names to interface indexes and back.
var zones zoneCache

// zoneCache is a cache of IPv6 zones, that is, of network interface names
// and indexes. Unlike the net package's own zone lookups,
// [net.InterfaceByName] and [net.InterfaceByIndex] enumerate all network
// adapters on every call, which takes about a millisecond
// and is too slow for the send and receive paths.
//
// The zero value is ready to use.
type zoneCache struct {
	fetchMu sync.Mutex // held while enumerating interfaces; acquired before mu

	mu          sync.RWMutex
	lastFetched time.Time
	toIndex     map[string]uint32
	toName      map[uint32]string
}

// refresh updates the cache if it is older than maxAge.
func (zc *zoneCache) refresh(maxAge time.Duration) {
	fresh := func() bool {
		zc.mu.RLock()
		defer zc.mu.RUnlock()
		return time.Since(zc.lastFetched) < maxAge
	}
	if fresh() {
		return
	}
	// Let one goroutine at a time enumerate the interfaces,
	// and the others use what it gets.
	zc.fetchMu.Lock()
	defer zc.fetchMu.Unlock()
	if fresh() {
		return
	}
	ift, err := net.Interfaces()

	zc.mu.Lock()
	defer zc.mu.Unlock()
	zc.lastFetched = time.Now() // even on failure, so as not to retry on every lookup
	if err != nil {
		return
	}
	zc.toIndex = make(map[string]uint32, len(ift))
	zc.toName = make(map[uint32]string, len(ift))
	for _, ifi := range ift {
		zc.toIndex[ifi.Name] = uint32(ifi.Index)
		zc.toName[uint32(ifi.Index)] = ifi.Name
	}
}

// index returns the index of the network interface with the given name.
func (zc *zoneCache) index(name string) (index uint32, ok bool) {
	return lookupZone(zc, func(zc *zoneCache) map[string]uint32 { return zc.toIndex }, name)
}

// name returns the name of the network interface with the given index.
func (zc *zoneCache) name(index uint32) (name string, ok bool) {
	return lookupZone(zc, func(zc *zoneCache) map[uint32]string { return zc.toName }, index)
}

// lookupZone looks up key in the map that toMap returns for zc.
func lookupZone[K comparable, V any](zc *zoneCache, toMap func(*zoneCache) map[K]V, key K) (value V, ok bool) {
	// Refresh the cache if it is stale, and again, at a limited rate,
	// if the interface is not in it, as it may be a new one.
	for _, maxAge := range [...]time.Duration{zoneCacheTTL, zoneCacheMinRefresh} {
		zc.refresh(maxAge)
		zc.mu.RLock()
		value, ok = toMap(zc)[key]
		zc.mu.RUnlock()
		if ok {
			break
		}
	}
	return value, ok
}

// zoneFromInterfaceIndex returns the IPv6 zone for the given non-zero
// scope ID. Like the net package, it is the name of the network interface
// with that index, or the decimal index if there is no such interface.
func zoneFromInterfaceIndex(index uint32) string {
	if name, ok := zones.name(index); ok {
		return name
	}
	return strconv.FormatUint(uint64(index), 10)
}

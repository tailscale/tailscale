// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package osrouter

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/types/logger"
	"tailscale.com/util/backoff"
	"tailscale.com/util/clientmetric"
)

// nlaCategorySetter changes the network category of the Tailscale
// interface from public to private, leaving domain-authenticated
// networks unchanged.
//
// As of tailscale/tailscale#22989, connectivity does not depend
// on the network category, as Tailscale traffic is permitted
// via hard WFP filters rather than via netsh rules.
//
// But it is still set to private, if possible, so that Windows
// and other software show and treat the network as private rather
// than public.
//
// Windows does not let it be changed while NLA is identifying
// the network, which may take a while, so it retries in a goroutine,
// and gives up after [nlaCategoryTimeout].
type nlaCategorySetter struct {
	logf logger.Logf
	luid winipcfg.LUID

	// mu protects the fields below, as stop may be called concurrently with start.
	mu     sync.Mutex
	cancel context.CancelFunc // stops the goroutine; nil if not started or stopped
	done   chan struct{}      // closed when the goroutine exits
	addrs  []netip.Prefix     // interface addresses when the goroutine was last started
}

const (
	nlaCategoryTimeout        = 15 * time.Minute
	nlaCategoryInitialBackoff = 10 * time.Second
	nlaCategoryMaxBackoff     = 5 * time.Minute
)

var (
	metricNetworkAlreadyPrivate       = clientmetric.NewGauge("router_windows_network_already_private")
	metricNetworkMadePrivate          = clientmetric.NewGauge("router_windows_network_made_private")
	metricNetworkDomainAuthenticated  = clientmetric.NewGauge("router_windows_network_domain_authenticated")
	metricNetworkCategoryAccessDenied = clientmetric.NewGauge("router_windows_network_category_access_denied")
	metricNetworkCategoryError        = clientmetric.NewGauge("router_windows_network_category_error")
	metricNetworkCategoryGaveUp       = clientmetric.NewGauge("router_windows_network_category_gave_up")

	// The Network List Service could not start, as it is disabled
	// or a service it depends on, such as NLA, failed to start.
	metricNetworkListServiceDisabled         = clientmetric.NewGauge("router_windows_network_list_service_disabled")
	metricNetworkListServiceDependencyFailed = clientmetric.NewGauge("router_windows_network_list_service_dependency_failed")
)

// start starts the goroutine, unless it is already running,
// or the addresses of the interface have not changed since it was last started.
func (s *nlaCategorySetter) start(addrs []netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Equal(addrs, s.addrs) {
		return
	}
	s.addrs = slices.Clone(addrs)
	if s.done != nil {
		select {
		case <-s.done:
			s.cancel()
		default:
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), nlaCategoryTimeout)
	s.cancel, s.done = cancel, make(chan struct{})
	go s.run(ctx, s.done)
}

// stop stops the goroutine, if it is running. It does not wait for it to exit,
// as a call into the Network List Manager cannot be interrupted.
func (s *nlaCategorySetter) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addrs = nil
	if s.cancel == nil {
		return
	}
	s.cancel()
	s.cancel, s.done = nil, nil
}

// run calls [setPrivateNetwork] until it succeeds, ctx is done,
// or the Network List Service turns out to be unavailable, and then closes done.
func (s *nlaCategorySetter) run(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	bo := backoff.NewBackoff("setPrivateNetwork", s.logf, nlaCategoryMaxBackoff,
		backoff.WithInitialBackoff(nlaCategoryInitialBackoff))
	var lastErr string
	for ctx.Err() == nil {
		status, err := setPrivateNetwork(s.luid)
		// Retrying does not help if the Network List Service cannot start.
		disabled := errors.Is(err, windows.ERROR_SERVICE_DISABLED)
		accessDenied := errors.Is(err, windows.ERROR_ACCESS_DENIED)
		dependencyFailed := errors.Is(err, windows.ERROR_SERVICE_DEPENDENCY_FAIL)
		if disabled || dependencyFailed || accessDenied {
			if disabled {
				metricNetworkCategoryAccessDenied.Set(0)
				metricNetworkListServiceDisabled.Set(1)
				metricNetworkListServiceDependencyFailed.Set(0)
			} else if dependencyFailed {
				metricNetworkCategoryAccessDenied.Set(0)
				metricNetworkListServiceDisabled.Set(0)
				metricNetworkListServiceDependencyFailed.Set(1)
				metricNetworkCategoryAccessDenied.Set(0)
			} else if accessDenied {
				// HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\EveryNetwork\CategoryReadOnly
				// policy prevents changing the network category.
				metricNetworkCategoryAccessDenied.Set(1)
				metricNetworkListServiceDisabled.Set(0)
				metricNetworkListServiceDependencyFailed.Set(0)
			}
			metricNetworkCategoryError.Set(1)
			metricNetworkCategoryGaveUp.Set(1)
			s.logf("setPrivateNetwork: giving up: %v", err)
			return
		}
		if err != nil {
			metricNetworkCategoryError.Set(1)
		} else if status == networkNotFound {
			err = errors.New("network not found")
		}
		if err == nil {
			if lastErr != "" {
				s.logf("setPrivateNetwork: success")
			}
			s.reportStatus(status)
			return
		}
		if msg := err.Error(); msg != lastErr {
			s.logf("setPrivateNetwork: %v", err)
			lastErr = msg
		}
		bo.BackOff(ctx, err)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		s.logf("setPrivateNetwork: giving up after %v", nlaCategoryTimeout)
		metricNetworkCategoryGaveUp.Set(1)
	}
}

// reportStatus sets the client metrics for a successful [setPrivateNetwork] call.
// The failure metrics are only cleared here, so that they do not flap between attempts.
func (s *nlaCategorySetter) reportStatus(status networkCategoryStatus) {
	var alreadyPrivate, madePrivate, domainAuthenticated int64
	switch status {
	case networkAlreadyPrivate:
		alreadyPrivate = 1
	case networkMadePrivate:
		madePrivate = 1
	case networkDomainAuthenticated:
		domainAuthenticated = 1
	}
	metricNetworkAlreadyPrivate.Set(alreadyPrivate)
	metricNetworkMadePrivate.Set(madePrivate)
	metricNetworkDomainAuthenticated.Set(domainAuthenticated)
	metricNetworkCategoryAccessDenied.Set(0)
	metricNetworkCategoryError.Set(0)
	metricNetworkCategoryGaveUp.Set(0)
	metricNetworkListServiceDisabled.Set(0)
	metricNetworkListServiceDependencyFailed.Set(0)
}

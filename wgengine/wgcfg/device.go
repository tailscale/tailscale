// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wgcfg

import (
	"fmt"
	"slices"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
)

// NewDevice returns a wireguard-go Device configured for Tailscale use. opts are
// applied last.
func NewDevice(tunDev tun.Device, bind conn.Bind, logger *device.Logger, opts ...device.Option) *device.Device {
	return device.NewDevice(tunDev, bind, logger, slices.Concat(getMemoryOptions(), []device.Option{getDeviceMetrics()}, opts)...)
}

func getDeviceMetrics() device.Option {
	return device.WithMetrics(device.Metrics{
		MessageInitiationTXAttemptInitial:       metricMessageInitiationTXAttemptInitial,
		MessageHybridInitiationTXAttemptInitial: metricMessageHybridInitiationTXAttemptInitial,
		MessageInitiationTXAttemptRetry:         metricMessageInitiationTXAttemptRetry,
		MessageHybridInitiationTXAttemptRetry:   metricMessageHybridInitiationTXAttemptRetry,
		MessageResponseTXAttempt:                metricMessageResponseTXAttempt,
		MessageHybridResponseTXAttempt:          metricMessageHybridResponseTXAttempt,
		MessageCookieReplyTXAttempt:             metricMessageCookieReplyTXAttempt,
		HandshakeInitiatorCompleted:             metricHandshakeInitiatorCompleted,
		HandshakeHybridInitiatorCompleted:       metricHandshakeHybridInitiatorCompleted,
		HandshakeResponderCompleted:             metricHandshakeResponderCompleted,
		HandshakeHybridResponderCompleted:       metricHandshakeHybridResponderCompleted,
		MessageTransportRXDroppedReplay:         metricMessageTransportRXDroppedReplay,
	})
}

var (
	metricMessageInitiationTXAttemptInitial       = clientmetric.NewCounter("wireguard_message_initiation_tx_attempt_initial")
	metricMessageHybridInitiationTXAttemptInitial = clientmetric.NewCounter("wireguard_message_hybrid_initiation_tx_attempt_initial")
	metricMessageInitiationTXAttemptRetry         = clientmetric.NewCounter("wireguard_message_initiation_tx_attempt_retry")
	metricMessageHybridInitiationTXAttemptRetry   = clientmetric.NewCounter("wireguard_message_hybrid_initiation_tx_attempt_retry")
	metricMessageResponseTXAttempt                = clientmetric.NewCounter("wireguard_message_response_tx_attempt")
	metricMessageHybridResponseTXAttempt          = clientmetric.NewCounter("wireguard_message_hybrid_response_tx_attempt")
	metricMessageCookieReplyTXAttempt             = clientmetric.NewCounter("wireguard_message_cookie_reply_tx_attempt")
	metricHandshakeInitiatorCompleted             = clientmetric.NewCounter("wireguard_handshake_initiator_completed")
	metricHandshakeHybridInitiatorCompleted       = clientmetric.NewCounter("wireguard_handshake_hybrid_initiator_completed")
	metricHandshakeResponderCompleted             = clientmetric.NewCounter("wireguard_handshake_responder_completed")
	metricHandshakeHybridResponderCompleted       = clientmetric.NewCounter("wireguard_handshake_hybrid_responder_completed")
	metricMessageTransportRXDroppedReplay         = clientmetric.NewCounter("wireguard_message_transport_rx_dropped_replay")
)

// NewPeerLookupFunc returns a [device.PeerLookupFunc] that lazily
// creates peers using peerConfig as the source of each peer's allowed IPs and
// optional pre-shared key. The peer's endpoint is derived from its public key
// via bind.
func NewPeerLookupFunc(bind conn.Bind, logf logger.Logf, peerConfig func(device.NoisePublicKey) (PeerConfig, bool)) device.PeerLookupFunc {
	return func(pubk device.NoisePublicKey) (_ *device.NewPeerConfig, ok bool) {
		conf, ok := peerConfig(pubk)
		if !ok {
			return nil, false
		}
		ep, err := bind.ParseEndpoint(fmt.Sprintf("%x", pubk[:]))
		if err != nil {
			logf("wgcfg: failed to parse endpoint for peer %x: %v", pubk[:8], err)
			return nil, false
		}
		return &device.NewPeerConfig{
			AllowedIPs:   conf.AllowedIPs,
			PresharedKey: conf.PresharedKey,
			Hybrid:       conf.Hybrid,
			Endpoint:     ep,
		}, true
	}
}

// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package apitype contains types for the Tailscale LocalAPI and control plane API.
package apitype

import (
	"net/netip"

	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/ctxkey"
)

// LocalAPIHost is the Host header value used by the LocalAPI.
const LocalAPIHost = "local-tailscaled.sock"

// RequestReasonHeader is the header used to pass justification for a LocalAPI request,
// such as when a user wants to perform an action they don't have permission for,
// and a policy allows it with justification. As of 2025-01-29, it is only used to
// allow a user to disconnect Tailscale when the "always-on" mode is enabled.
//
// The header value is base64-encoded using the standard encoding defined in RFC 4648.
//
// See tailscale/corp#26146.
const RequestReasonHeader = "X-Tailscale-Reason"

// RequestReasonKey is the context key used to pass the request reason
// when making a LocalAPI request via [local.Client].
// It's value is a raw string. An empty string means no reason was provided.
//
// See tailscale/corp#26146.
var RequestReasonKey = ctxkey.New(RequestReasonHeader, "")

// WhoIsResponse is the JSON type returned by tailscaled debug server's /whois?ip=$IP handler.
// In successful whois responses, Node and UserProfile are never nil.
type WhoIsResponse struct {
	Node        *tailcfg.Node
	UserProfile *tailcfg.UserProfile

	// CapMap is a map of capabilities to their values.
	// See tailcfg.PeerCapMap and tailcfg.PeerCapability for details.
	CapMap tailcfg.PeerCapMap
}

// FileTarget is a node to which files can be sent, and the PeerAPI
// URL base to do so via.
type FileTarget struct {
	Node *tailcfg.Node

	// PeerAPI is the http://ip:port URL base of the node's PeerAPI,
	// without any path (not even a single slash).
	PeerAPIURL string
}

type WaitingFile struct {
	Name string
	Size int64
}

// SetPushDeviceTokenRequest is the body POSTed to the LocalAPI endpoint /set-device-token.
type SetPushDeviceTokenRequest struct {
	// PushDeviceToken is the iOS/macOS APNs device token (and any future Android equivalent).
	PushDeviceToken string
}

// ReloadConfigResponse is the response to a LocalAPI reload-config request.
//
// There are three possible outcomes: (false, "") if no config mode in use,
// (true, "") on success, or (false, "error message") on failure.
type ReloadConfigResponse struct {
	Reloaded bool   // whether the config was reloaded
	Err      string // any error message
}

// ExitNodeSuggestionResponse is the response to a LocalAPI suggest-exit-node GET request.
// It returns the StableNodeID, name, and location of a suggested exit node for the client making the request.
type ExitNodeSuggestionResponse struct {
	ID       tailcfg.StableNodeID
	Name     string
	Location tailcfg.LocationView `json:",omitzero"`
}

// DNSOSConfig mimics dns.OSConfig without forcing us to import the entire dns package
// into the CLI.
type DNSOSConfig struct {
	Nameservers   []string
	SearchDomains []string
	MatchDomains  []string
}

// DNSQueryResponse is the response to a DNS query request sent via LocalAPI.
type DNSQueryResponse struct {
	// Bytes is the raw DNS response bytes.
	Bytes []byte
	// Resolvers is the list of resolvers that the forwarder deemed able to resolve the query.
	Resolvers []*dnstype.Resolver
}

// OptionalFeatures describes which optional features are enabled in the build.
type OptionalFeatures struct {
	// Features is the map of optional feature names to whether they are
	// enabled.
	//
	// Disabled features may be absent from the map. (That is, false values
	// are not guaranteed to be present.)
	Features map[string]bool

	// Disabled is the list of features disabled at runtime via the
	// TS_DISABLE_FEATURE environment variable, whether or not this build
	// contains them. A name listed here that is absent from Features
	// either named an unknown feature or one not linked into this build.
	Disabled []string `json:",omitempty"`
}

// ServiceClientPrefRequest is the body POSTed to the LocalAPI endpoint /localapi/v0/prefs/service-clients.
// Empty values for Client, Username, and DatabaseName mean "don't change this value".
type ServiceClientPrefRequest struct {
	// Key is the identifier for the service client pref. Required. Format is "<serviceName>:<port>"
	// where serviceName is a [tailcfg.ServiceName], e.g. "svc:my-db:5432".
	Key string

	// Client is the name of the client that the user picked in the service launch. Optional.
	Client string `json:",omitzero"`

	// Username is the username that the user entered in the service launch. Optional.
	Username string `json:",omitzero"`

	// DatabaseName is the database name that the user entered in the service launch. Optional.
	DatabaseName string `json:",omitzero"`
}

// LocalService is a listener run by a program on a device,
// on a port that tailscaled assigned or that the program chose,
// that the tailnet peers allowed to may reach and find.
// A program registers one with [LocalServiceRegisterRequest].
type LocalService struct {
	// Name identifies the service.
	// It is also the name of the app capability that
	// the tailnet policy grants to the peers that may connect to it,
	// and has the form of one: {domain}/{path},
	// such as "tailperf.io/tailperf".
	// The domain is two or more DNS labels separated by dots,
	// the path is one or more DNS labels separated by slashes,
	// and both are in lower case.
	Name string

	// Proto is "tcp" or "udp".
	Proto string

	// Port is the port the program listens on.
	Port uint16

	// Addrs are the Tailscale IP addresses of the device
	// that the service can be reached on.
	// A service without them listens on all of the device's addresses.
	Addrs []netip.Addr `json:",omitempty"`

	// Description is free-form text about the service,
	// such as the program's version. Optional.
	Description string `json:",omitempty"`
}

// LocalServiceRegisterRequest is the body POSTed to the LocalAPI endpoint
// /localapi/v0/local-services/register.
// The service stays registered until the request is closed
// or the registration is released with a [LocalServiceReleaseRequest].
type LocalServiceRegisterRequest struct {
	// Name is the [LocalService.Name] of the service.
	Name string

	// Protos are the protocols of the service: "tcp", "udp" or both.
	Protos []string

	// Description is the [LocalService.Description] of the service.
	// It is at most 255 bytes long. Optional.
	Description string `json:",omitempty"`

	// Port, if not zero, is the port that the program listens on,
	// or is about to, for tailscaled to register the service on as it is.
	// Only a program that administers the device may ask for one:
	// one run by root or the operator user,
	// or on Windows by an administrator, LocalSystem
	// or the user that tailscaled itself runs as.
	// Others get a 403, as does everyone who may not register the service,
	// and a port that another service is registered on gets a 409.
	// tailscaled does not check that the port is free,
	// as the program may listen on it already.
	//
	// Without it, tailscaled assigns the service a port.
	Port uint16 `json:",omitempty"`
}

// LocalServiceRegistered is the first line of the response
// to a [LocalServiceRegisterRequest].
// The response then stays open for as long as the service is registered.
type LocalServiceRegistered struct {
	// ID identifies the registration in a [LocalServiceActivateRequest]
	// and a [LocalServiceReleaseRequest].
	ID string

	// Port is the port reserved for the service, on all its protocols:
	// the [LocalServiceRegisterRequest.Port] if the program asked for one,
	// or else the one that tailscaled assigned.
	// The program listens on it and then activates the registration.
	Port uint16
}

// LocalServiceActivateRequest is the body POSTed to the LocalAPI endpoint
// /localapi/v0/local-services/activate by a program
// that listens on the port of its registration.
// Peers can reach and find the service from then on.
type LocalServiceActivateRequest struct {
	// ID is the [LocalServiceRegistered.ID] of the registration.
	ID string

	// Addrs are the Tailscale IP addresses of this device
	// that the program listens on, which need not be all of them:
	// a host without IPv6 cannot listen on the IPv6 one.
	// Peers are only let through to those addresses.
	// Without them, the program is taken to listen on all
	// of the device's Tailscale addresses.
	Addrs []netip.Addr `json:",omitempty"`
}

// LocalServiceReleaseRequest is the body POSTed to the LocalAPI endpoint
// /localapi/v0/local-services/release by a program
// that is done with its registration.
// The registration has ended when the response arrives,
// unlike after closing the register request,
// which tailscaled only notices a moment later.
type LocalServiceReleaseRequest struct {
	// ID is the [LocalServiceRegistered.ID] of the registration.
	ID string
}

// LocalServicePeer is a device that offers local services.
type LocalServicePeer struct {
	StableID tailcfg.StableNodeID

	// Name is the device's MagicDNS name, with a trailing dot.
	Name string

	// Addrs are the device's Tailscale IP addresses.
	Addrs []netip.Addr

	// Online is whether the device is connected to the coordination server.
	// It is always true for this device.
	Online bool

	// IsSelf is whether the device is this device.
	IsSelf bool

	// Services are the local services the device offers,
	// one for each protocol of a service.
	Services []LocalService
}

// LocalServicePeers is the response from the LocalAPI endpoint
// /localapi/v0/local-services/peers.
type LocalServicePeers struct {
	Peers []LocalServicePeer
}

// LocalServiceResolved is the response from the LocalAPI endpoint
// /localapi/v0/local-services/resolve.
type LocalServiceResolved struct {
	Peer LocalServicePeer
}

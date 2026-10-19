// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipn

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"tailscale.com/drive"
	"tailscale.com/feature/taildrop/taildroptype"
	"tailscale.com/health"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/empty"
	"tailscale.com/types/key"
	"tailscale.com/types/structs"
	"tailscale.com/types/views"
	"tailscale.com/util/syspolicy/policyclient"
)

type State int

const (
	NoState          State = 0
	InUseOtherUser   State = 1
	NeedsLogin       State = 2
	NeedsMachineAuth State = 3
	Stopped          State = 4
	Starting         State = 5
	Running          State = 6
)

// GoogleIDToken Type is the tailcfg.Oauth2Token.TokenType for the Google
// ID tokens used by the Android client.
const GoogleIDTokenType = "ts_android_google_login"

var stateStrings = [...]string{
	"NoState",
	"InUseOtherUser",
	"NeedsLogin",
	"NeedsMachineAuth",
	"Stopped",
	"Starting",
	"Running",
}

func (s State) String() string {
	return stateStrings[s]
}

// StateFromString parses s as a State string value.
func StateFromString(s string) (_ State, ok bool) {
	i := slices.Index(stateStrings[:], s)
	if i == -1 {
		return NoState, false
	}
	return State(i), true
}

// EngineStatus contains WireGuard engine stats.
type EngineStatus struct {
	RBytes, WBytes int64
	NumLive        int
	LiveDERPs      int // number of active DERP connections
	LivePeers      map[key.NodePublic]ipnstate.PeerStatusLite
}

// NotifyWatchOpt is a bitmask of options about what type of Notify messages
// to subscribe to.
type NotifyWatchOpt uint64

// NotifyWatchOpt values.
//
// These aren't declared using Go's iota because they're not purely internal to
// the process and iota should not be used for values that are serialized to
// disk or network. In this case, these values come over the network via the
// LocalAPI, a mostly stable API.
const (
	// NotifyWatchEngineUpdates, if set, causes Engine updates to be sent to the
	// client either regularly or when they change, without having to ask for
	// each one via Engine.RequestStatus.
	NotifyWatchEngineUpdates NotifyWatchOpt = 1 << 0

	NotifyInitialState NotifyWatchOpt = 1 << 1 // if set, the first Notify message (sent immediately) will contain the current State + BrowseToURL + SessionID
	NotifyInitialPrefs NotifyWatchOpt = 1 << 2 // if set, the first Notify message (sent immediately) will contain the current Prefs

	// ObsoleteNotifyInitialNetMap is a formerly valid bit (previously named
	// NotifyInitialNetMap) that asked for the first Notify message to
	// carry the full netmap in the since-removed Notify.NetMap field.
	// Subscription requests that set it are now rejected by
	// [ValidateNotifyWatchOpt]. Watchers seed their view from
	// [NotifyInitialStatus] instead, and those that need more than the
	// status fetch what they need via other LocalAPI methods. The bit
	// value remains reserved so it is never reused with a different
	// meaning.
	ObsoleteNotifyInitialNetMap NotifyWatchOpt = 1 << 3

	NotifyNoPrivateKeys        NotifyWatchOpt = 1 << 4 // (no-op) it used to redact private keys; now they always are and this does nothing
	NotifyInitialDriveShares   NotifyWatchOpt = 1 << 5 // if set, the first Notify message (sent immediately) will contain the current Taildrive Shares
	NotifyInitialOutgoingFiles NotifyWatchOpt = 1 << 6 // if set, the first Notify message (sent immediately) will contain the current Taildrop OutgoingFiles

	NotifyInitialHealthState NotifyWatchOpt = 1 << 7 // if set, the first Notify message (sent immediately) will contain the current health.State of the client

	// ObsoleteNotifyRateLimit is a formerly valid bit (previously named
	// NotifyRateLimit) that asked tailscaled to rate limit spammy netmap
	// updates to every few seconds. It became meaningless once tailscaled
	// stopped emitting [Notify.NetMap] on runtime (non-initial) bus
	// messages, so subscription requests that set it are now rejected by
	// [ValidateNotifyWatchOpt]. The bit value remains reserved so it is
	// never reused with a different meaning.
	ObsoleteNotifyRateLimit NotifyWatchOpt = 1 << 8

	NotifyHealthActions NotifyWatchOpt = 1 << 9 // if set, include PrimaryActions in health.State. Otherwise append the action URL to the text

	NotifyInitialSuggestedExitNode NotifyWatchOpt = 1 << 10 // if set, the first Notify message (sent immediately) will contain the current SuggestedExitNode if available

	NotifyInitialClientVersion NotifyWatchOpt = 1 << 11 // if set, the first Notify message (sent immediately) will contain the current ClientVersion if available and if update checks are enabled

	// NotifyPeerChanges, if set, opts the watcher into peer-set delta
	// notifications: [Notify.PeersChanged] (peer added or full-Node
	// replaced) and [Notify.PeersRemoved] (peer removed by NodeID).
	//
	// Without this bit, peer adds/removes/replacements are not delivered
	// over the bus at all (consumers fall back to fetching the netmap on
	// demand).
	//
	// Watchers that want narrower per-field updates as well (Online,
	// LastSeen, DERPHome, Endpoints) should additionally set
	// [NotifyPeerPatches]. Without [NotifyPeerPatches], any per-field
	// patch tailscaled would have emitted as a [tailcfg.PeerChange] is
	// promoted into a full-Node entry in [Notify.PeersChanged] for this
	// watcher, so a watcher that opts only into [NotifyPeerChanges] still
	// observes every per-peer mutation; it just receives them as full
	// Nodes rather than narrow patches. The cost is bus bandwidth.
	//
	// Watchers typically pair this with [NotifyInitialStatus] to seed
	// their initial state.
	NotifyPeerChanges NotifyWatchOpt = 1 << 12

	// NotifyNoNetMap historically suppressed the legacy Notify.NetMap
	// field on runtime (non-initial) Notify messages on platforms where
	// tailscaled still emitted it by default. That field no longer
	// exists, so this bit is now a no-op. It remains accepted for
	// compatibility with clients that set it.
	NotifyNoNetMap NotifyWatchOpt = 1 << 13

	// NotifyInitialStatus, if set, causes the first Notify message (sent
	// immediately) to contain the current [ipnstate.Status] in
	// [Notify.InitialStatus]. Together with [Notify.SelfChange] and
	// [Notify.PeersChanged] on subsequent messages, it lets a watcher
	// stitch together a continuous view of the local node's state as a
	// stable, client-facing snapshot type, without needing the netmap.
	//
	// The status is sized to the subscription: its per-peer entries
	// (Status.Peer) are only populated if the watcher also set
	// [NotifyPeerChanges] or [NotifyPeerPatches], since building them is
	// O(peers) and only peer-delta subscribers need a peer baseline.
	// Self-only watchers get Status.Self and the scalar fields.
	NotifyInitialStatus NotifyWatchOpt = 1 << 14

	// NotifyPeerPatches, if set, opts the watcher into narrow per-field
	// peer patches via [Notify.PeerChangedPatch]. It implies
	// [NotifyPeerChanges]: a watcher with [NotifyPeerPatches] also
	// receives [Notify.PeersChanged] and [Notify.PeersRemoved].
	//
	// This is the lower-bandwidth mode: changes to fields that fit in a
	// [tailcfg.PeerChange] (currently Online, LastSeen, DERPHome,
	// Endpoints) ride as patches; only changes that don't fit ride as
	// full Nodes in [Notify.PeersChanged].
	//
	// Without this bit but with [NotifyPeerChanges], the producer
	// promotes any patch into a full-Node entry in [Notify.PeersChanged]
	// for this session, at the cost of bandwidth.
	NotifyPeerPatches NotifyWatchOpt = 1 << 15

	// NotifyInProcessNoDisconnect, if set, marks this watcher as an
	// in-process subscriber that must not be disconnected for falling behind
	// on its notification queue. Instead, if its queue fills, Notify
	// production blocks until the watcher catches up.
	//
	// Callers using this bit must receive and process notifications promptly.
	// Their callbacks must not call back into LocalBackend or wait on work that
	// might call back into LocalBackend, because the producer might be holding
	// LocalBackend's mutex while waiting for the watcher to catch up.
	//
	// This bit is only valid for in-process callers of
	// LocalBackend.WatchNotificationsAs. LocalAPI WatchIPNBus clients must
	// not request it.
	NotifyInProcessNoDisconnect NotifyWatchOpt = 1 << 16

	// NotifySysPolicyChanges, if set, causes the first Notify message, which is sent
	// immediately, to contain the current effective [setting.Snapshot] in
	// [Notify.Policy]. [Notify.Policy] is included in subsequent messages whenever
	// the effective policy changes.
	//
	// The snapshot is scoped to the connected user's identity (on Windows,
	// derived from the named-pipe token's SID).
	//
	// The [setting.Snapshot] that is delivered is a full snapshot on every
	// change.
	NotifySysPolicyChanges NotifyWatchOpt = 1 << 17

	// NotifyPeerWireGuardState, if set, opts the watcher into
	// WireGuard session state notifications via [Notify.PeerState].
	// The first Notify sent to the watcher includes a dump of current
	// non-zero peer states, and subsequent Notifies include per-peer
	// state changes.
	NotifyPeerWireGuardState NotifyWatchOpt = 1 << 18

	// NotifySuspendWhenBehind, if set, makes tailscaled suspend the watcher
	// instead of closing the watch when it falls behind. The watcher gets a
	// [Notify] with [Notify.Suspended] set and nothing else until the client
	// resumes the session via the "resume-ipn-bus" LocalAPI endpoint or
	// LocalBackend.ResumeWatchNotifications. Resuming replays the initial
	// Notify and new notifications follow from there.
	//
	// GUI clients want this when closing the watch has side effects, such as
	// on Windows, where the last client disconnecting can reset the backend
	// state.
	//
	// It requires [NotifyInitialState] and cannot be combined with
	// [NotifyInProcessNoDisconnect].
	NotifySuspendWhenBehind NotifyWatchOpt = 1 << 19

	// NotifyInitialTaildropConsentRequests includes the current pending Taildrop
	// approvals in the first notification. Subsequent changes are always sent.
	NotifyInitialTaildropConsentRequests NotifyWatchOpt = 1 << 20
)

// String implements the [fmt.Stringer] interface.
// Returns the string representation of all the bits joined by the bitwise-or "|" operator.
func (o NotifyWatchOpt) String() string {
	if o == NotifyWatchOpt(0) {
		return fmt.Sprintf("%T(%#x)", o, uint64(o))
	}

	pkg, _, found := strings.Cut(fmt.Sprintf("%T", o), ".")

	var bits []string
	var mask NotifyWatchOpt
	try := func(bit NotifyWatchOpt, s string) {
		if o&bit == 0 {
			return
		}
		if found {
			bits = append(bits, pkg+"."+s)
		} else {
			bits = append(bits, s)
		}
		mask |= bit
	}
	try(NotifyWatchEngineUpdates, "NotifyWatchEngineUpdates")
	try(NotifyInitialState, "NotifyInitialState")
	try(NotifyInitialPrefs, "NotifyInitialPrefs")
	try(ObsoleteNotifyInitialNetMap, "ObsoleteNotifyInitialNetMap")
	try(NotifyNoPrivateKeys, "NotifyNoPrivateKeys")
	try(NotifyInitialDriveShares, "NotifyInitialDriveShares")
	try(NotifyInitialOutgoingFiles, "NotifyInitialOutgoingFiles")
	try(NotifyInitialHealthState, "NotifyInitialHealthState")
	try(ObsoleteNotifyRateLimit, "ObsoleteNotifyRateLimit")
	try(NotifyHealthActions, "NotifyHealthActions")
	try(NotifyInitialSuggestedExitNode, "NotifyInitialSuggestedExitNode")
	try(NotifyInitialClientVersion, "NotifyInitialClientVersion")
	try(NotifyPeerChanges, "NotifyPeerChanges")
	try(NotifyNoNetMap, "NotifyNoNetMap")
	try(NotifyInitialStatus, "NotifyInitialStatus")
	try(NotifyPeerPatches, "NotifyPeerPatches")
	try(NotifyInProcessNoDisconnect, "NotifyInProcessNoDisconnect")
	try(NotifySysPolicyChanges, "NotifySysPolicyChanges")
	try(NotifyPeerWireGuardState, "NotifyPeerWireGuardState")
	try(NotifySuspendWhenBehind, "NotifySuspendWhenBehind")
	try(NotifyInitialTaildropConsentRequests, "NotifyInitialTaildropConsentRequests")

	if mask != o {
		bits = append(bits, fmt.Sprintf("%T(%#x)", o, uint64(o^mask))) // unknown
	}

	if len(bits) == 1 {
		return bits[0]
	}
	// Multiple values, so we need to wrap with parentheses.
	return "(" + strings.Join(bits, " | ") + ")"
}

// AppendText implements the [encoding.TextAppender] interface
// by encoding its textual representation.
func (o NotifyWatchOpt) AppendText(b []byte) ([]byte, error) {
	return strconv.AppendUint(b, uint64(o), 10), nil
}

// MarshalText implements the [encoding.TextMarshaler] interface
// by encoding its textual representation.
func (o NotifyWatchOpt) MarshalText() (text []byte, err error) {
	return o.AppendText(nil)
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface
// by decoding its textual representation.
func (o *NotifyWatchOpt) UnmarshalText(text []byte) error {
	v, err := strconv.ParseUint(string(text), 10, 64)
	if err != nil {
		return err
	}
	*o = NotifyWatchOpt(v)
	return nil
}

// ValidateNotifyWatchOpt reports whether mask is a valid WatchIPNBus
// subscription mask.
func ValidateNotifyWatchOpt(mask NotifyWatchOpt) error {
	if mask&ObsoleteNotifyRateLimit != 0 {
		return errors.New("the NotifyRateLimit IPN bus subscription bit is no longer supported")
	}
	if mask&ObsoleteNotifyInitialNetMap != 0 {
		return errors.New("the NotifyInitialNetMap IPN bus subscription bit is no longer supported; seed from NotifyInitialStatus instead")
	}
	if mask&NotifySuspendWhenBehind != 0 {
		if mask&NotifyInitialState == 0 {
			return errors.New("NotifySuspendWhenBehind requires NotifyInitialState")
		}
		if mask&NotifyInProcessNoDisconnect != 0 {
			return errors.New("NotifySuspendWhenBehind is incompatible with NotifyInProcessNoDisconnect")
		}
	}
	return nil
}

// NodeGUIVisibility contains GUI presentation metadata for a node.
type NodeGUIVisibility struct {
	HideInGUI bool
}

// Notify is a communication from a backend (e.g. tailscaled) to a frontend
// (cmd/tailscale, iOS, macOS, Win Tasktray).
// In any given notification, any or all of these may be nil, meaning
// that they have not changed.
// They are JSON-encoded on the wire, despite the lack of struct tags.
//
// API maturity: this type is not considered a stable API and is
// subject to change between releases.
type Notify struct {
	_       structs.Incomparable
	Version string // version number of IPN backend

	// SessionID identifies the unique WatchIPNBus session.
	// This field is only set in the first message when requesting
	// NotifyInitialState. Clients must store it on their side as
	// following notifications will not include this field.
	SessionID string `json:",omitzero"`

	// ErrMessage, if non-nil, contains a critical error message.
	// For State InUseOtherUser, ErrMessage is not critical and just contains the details.
	ErrMessage *string

	// Suspended, if true, means the watcher fell behind and tailscaled has
	// stopped sending it notifications. Nothing else arrives until the
	// client resumes the session; see [NotifySuspendWhenBehind].
	Suspended bool `json:",omitzero"`

	LoginFinished *empty.Message // non-nil when/if the login process succeeded
	State         *State         // if non-nil, the new or current IPN state
	Prefs         *PrefsView     // if non-nil && Valid, the new or current preferences

	// SelfChange, if non-nil, indicates that this node's own [tailcfg.Node]
	// has changed: addresses, name, key expiry, capabilities, etc. It carries
	// the new self node so reactive consumers (containerboot, kube agents,
	// sniproxy, etc.) can read the current self state without watching the
	// full netmap.
	//
	// Runtime self changes are not gated by any subscription bit: every
	// watcher receives them. There is no initial SelfChange; watchers
	// that need the current self node at the start of a session should
	// set [NotifyInitialStatus] and seed from InitialStatus.Self.
	//
	// Consumers that need additional state (peers, DNS config, etc.)
	// should react to SelfChange by fetching what they need via other
	// LocalAPI methods, such as LocalClient.Status or
	// LocalClient.DNSConfig.
	SelfChange *tailcfg.Node `json:",omitzero"`

	// InitialStatus, if non-nil, is the current [ipnstate.Status]. It is
	// only set in the first Notify of a session when the watcher requested
	// [NotifyInitialStatus]. Together with subsequent [Notify.SelfChange]
	// and [Notify.PeerChanges] messages, it lets a watcher stitch together
	// a continuous view of node state without fetching the netmap.
	InitialStatus *ipnstate.Status `json:",omitzero"`

	// NodeGUIVisibility, when non-empty, lists the nodes that GUI clients
	// should hide, keyed by stable node ID, among the nodes this Notify
	// covers: all nodes if it carries [Notify.Policy] (initially and on
	// policy change), or the peers in [Notify.PeersChanged] otherwise.
	// Covered nodes absent from the map are visible, so a Notify carrying
	// Policy replaces any previously received visibility state, while one
	// carrying PeersChanged updates it for the changed peers only.
	//
	// It is populated for watchers that requested [NotifySysPolicyChanges];
	// incremental updates additionally require [NotifyPeerChanges].
	//
	// This is presentation metadata only. Nodes remain present in status,
	// peer notifications, and the underlying netmap.
	NodeGUIVisibility map[tailcfg.StableNodeID]NodeGUIVisibility `json:",omitzero"`

	// PeerChangedPatch, if non-empty, lists narrow per-field peer patches
	// since the last Notify (currently Online, LastSeen, DERPHome,
	// Endpoints). It mirrors [tailcfg.MapResponse.PeersChangedPatch].
	//
	// Peer additions and any peer change that can't be expressed as a
	// [tailcfg.PeerChange] travel in [Notify.PeersChanged]; peer removals
	// in [Notify.PeersRemoved].
	//
	// Watchers must opt in to receive this field by setting
	// [NotifyPeerPatches]; without that bit (but with [NotifyPeerChanges])
	// the producer promotes each patch into a full-Node entry in
	// [Notify.PeersChanged] instead.
	//
	// The [tailcfg.PeerChange] type may grow more fields over time;
	// consumers that see a [tailcfg.PeerChange] with a field they don't
	// recognize should re-fetch the affected node by NodeID via
	// [LocalClient.PeerByID] (an O(1) lookup) to learn its current value
	// rather than ignoring the change.
	PeerChangedPatch []*tailcfg.PeerChange `json:",omitzero"`

	// PeersChanged, if non-empty, lists peers whose full [tailcfg.Node]
	// has been added or replaced since the last Notify. A node ID may
	// appear here either because it is a brand-new peer or because the
	// control plane sent a fresh full Node for an existing peer when the
	// change wasn't expressible as a [tailcfg.PeerChange] patch (e.g. a
	// CapMap, Addresses, Hostinfo, or Tags change). Consumers should
	// upsert by NodeID.
	//
	// This mirrors [tailcfg.MapResponse.PeersChanged] semantics; peer
	// removals travel in [Notify.PeersRemoved] and narrow per-field
	// patches in [Notify.PeerChanges].
	PeersChanged []*tailcfg.Node `json:",omitzero"`

	// PeersRemoved, if non-empty, lists [tailcfg.NodeID]s that have been
	// removed from the netmap since the last Notify. See
	// [Notify.PeersChanged]. This mirrors
	// [tailcfg.MapResponse.PeersRemoved].
	PeersRemoved []tailcfg.NodeID `json:",omitzero"`

	// UserProfiles, if non-empty, carries [tailcfg.UserProfileView]
	// entries that have been added or updated since the last Notify on
	// this session. Watchers must opt in via [NotifyPeerChanges] or
	// [NotifyPeerPatches]; this field is gated on the same bits as
	// [Notify.PeersChanged] / [Notify.PeerChangedPatch] because its
	// only purpose is to let those consumers resolve the [tailcfg.UserID]
	// referenced by a peer Node.
	//
	// The producer guarantees that any UserID referenced by a peer in
	// a [Notify.PeersChanged] / [Notify.PeerChangedPatch] entry will
	// have its profile delivered either earlier on this same session
	// (via an earlier Notify carrying UserProfiles) or in this same
	// Notify. A consumer that sees a
	// UserID it doesn't recognize on a session that opted in to
	// peer-change notifications can treat it as a bug; the
	// [LocalClient.UserProfile] LocalAPI fallback exists for sessions
	// that didn't subscribe with the peer-change bits or that need to
	// look up a UserID for any other reason.
	//
	// The values are [tailcfg.UserProfileView] so they share backing
	// memory with the producer's tracking maps; consumers should treat
	// them as read-only and use [tailcfg.UserProfileView.AsStruct] or
	// the per-field accessors to read them.
	UserProfiles map[tailcfg.UserID]tailcfg.UserProfileView `json:",omitzero"`

	// PeerState, if non-empty, carries WireGuard session states keyed by stable
	// node ID. Watchers must opt in via [NotifyPeerWireGuardState].
	PeerState map[tailcfg.StableNodeID]PeerState `json:",omitzero"`

	Engine      *EngineStatus // if non-nil, the new or current wireguard stats
	BrowseToURL *string       // if non-nil, UI should open a browser right now

	// FilesWaiting if non-nil means that files are buffered in
	// the Tailscale daemon and ready for local transfer to the
	// user's preferred storage location.
	//
	// Deprecated: use LocalClient.AwaitWaitingFiles instead.
	FilesWaiting *empty.Message `json:",omitzero"`

	// IncomingFiles, if non-nil, specifies which files are in the
	// process of being received. A nil IncomingFiles means this
	// Notify should not update the state of file transfers. A non-nil
	// but empty IncomingFiles means that no files are in the middle
	// of being transferred.
	//
	// Deprecated: use LocalClient.AwaitWaitingFiles instead.
	IncomingFiles []PartialFile `json:",omitzero"`

	// OutgoingFiles, if non-nil, tracks which files are in the process of
	// being sent via TailDrop, including files that finished, whether
	// successful or failed. This slice is sorted by Started time, then Name.
	OutgoingFiles []*OutgoingFile `json:",omitzero"`

	// TaildropConsentRequests, if non-nil, is the full set of inbound Taildrop
	// transfers currently awaiting the device owner's approval, sorted by
	// Requested time.
	//
	// A non-nil but empty slice means there are no outstanding requests, which
	// is how a GUI learns to dismiss a prompt it is showing. A nil slice means
	// this Notify carries no information about consent requests.
	TaildropConsentRequests []taildroptype.ConsentRequest `json:",omitzero"`

	// LocalTCPPort, if non-nil, informs the UI frontend which
	// (non-zero) localhost TCP port it's listening on.
	// This is currently only used by Tailscale when run in the
	// macOS Network Extension.
	LocalTCPPort *uint16 `json:",omitzero"`

	// ClientVersion, if non-nil, describes whether a client version update
	// is available.
	ClientVersion *tailcfg.ClientVersion `json:",omitzero"`

	// DriveShares tracks the full set of current DriveShares that we're
	// publishing. Some client applications, like the MacOS and Windows clients,
	// will listen for updates to this and handle serving these shares under
	// the identity of the unprivileged user that is running the application. A
	// nil value here means that we're not broadcasting shares information, an
	// empty value means that there are no shares.
	DriveShares views.SliceView[*drive.Share, drive.ShareView]

	// Health is the last-known health state of the backend. When this field is
	// non-nil, a change in health verified, and the API client should surface
	// any changes to the user in the UI.
	Health *health.State `json:",omitzero"`

	// SuggestedExitNode, if non-nil, is the node that the backend has determined to
	// be the best exit node for the current network conditions.
	SuggestedExitNode *tailcfg.StableNodeID `json:",omitzero"`

	// Policy, if non-nil, is the effective policy snapshot for the
	// connected user. It is scoped per-user: per-user policy settings
	// are merged with device-wide settings, with device-wide taking
	// precedence. Sent initially when [NotifySysPolicyChanges] is set,
	// and on change thereafter.
	Policy *policyclient.PolicySnapshot `json:",omitzero"`

	// type is mirrored in xcode/IPN/Core/LocalAPI/Model/LocalAPIModel.swift
}

// PeerWireGuardState is the WireGuard session state for a peer.
//
// It JSON-marshals as a lowercase string (e.g. "handshake", "established")
// rather than its integer value, so the wire format does not depend on the
// numeric constants below.
type PeerWireGuardState uint8

const (
	PeerWireGuardStateNone        PeerWireGuardState = 0
	PeerWireGuardStateHandshake   PeerWireGuardState = 1
	PeerWireGuardStateEstablished PeerWireGuardState = 2
	PeerWireGuardStateExpired     PeerWireGuardState = 3
)

// String returns the lowercase string form of s used by [PeerWireGuardState.MarshalText].
func (s PeerWireGuardState) String() string {
	switch s {
	case PeerWireGuardStateNone:
		return "none"
	case PeerWireGuardStateHandshake:
		return "handshake"
	case PeerWireGuardStateEstablished:
		return "established"
	case PeerWireGuardStateExpired:
		return "expired"
	}
	return fmt.Sprintf("PeerWireGuardState(%d)", uint8(s))
}

// MarshalText implements [encoding.TextMarshaler].
func (s PeerWireGuardState) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (s *PeerWireGuardState) UnmarshalText(b []byte) error {
	switch string(b) {
	case "none":
		*s = PeerWireGuardStateNone
	case "handshake":
		*s = PeerWireGuardStateHandshake
	case "established":
		*s = PeerWireGuardStateEstablished
	case "expired":
		*s = PeerWireGuardStateExpired
	default:
		return fmt.Errorf("unknown PeerWireGuardState %q", b)
	}
	return nil
}

// PeerState is the per-peer WireGuard session state delivered in
// [Notify.PeerState].
type PeerState struct {
	// PeerWireGuardState is the current WireGuard session state for the peer.
	PeerWireGuardState PeerWireGuardState

	// PeerWireGuardStateAt is the wall-clock time at which the peer entered
	// [PeerState.PeerWireGuardState], as observed by tailscaled.
	// It is tracked by [LocalBackend] even when no watchers are subscribed,
	// so a later subscriber's initial snapshot reflects the true transition
	// time rather than the subscription time.
	PeerWireGuardStateAt time.Time

	// Protocol is the protocol of the peer's WireGuard session,
	// such as [ipnstate.ProtocolWireGuardV1TSPQHybridV1].
	// It is only set in [PeerWireGuardStateEstablished].
	Protocol string `json:",omitzero"`
}

// IsZero reports whether no field of n is set.
func (n Notify) IsZero() bool {
	return reflect.ValueOf(n).IsZero()
}

func (n Notify) String() string {
	var sb strings.Builder
	sb.WriteString("Notify{")
	if n.ErrMessage != nil {
		fmt.Fprintf(&sb, "err=%q ", *n.ErrMessage)
	}
	if n.Suspended {
		sb.WriteString("Suspended ")
	}
	if n.LoginFinished != nil {
		sb.WriteString("LoginFinished ")
	}
	if n.State != nil {
		fmt.Fprintf(&sb, "state=%v ", *n.State)
	}
	if n.Prefs != nil && n.Prefs.Valid() {
		fmt.Fprintf(&sb, "%v ", n.Prefs.Pretty())
	}
	if n.SelfChange != nil {
		fmt.Fprintf(&sb, "SelfChange(%v) ", n.SelfChange.StableID)
	}
	if n.PeerChangedPatch != nil {
		fmt.Fprintf(&sb, "PeerChangedPatch(%d) ", len(n.PeerChangedPatch))
	}
	if len(n.PeerState) > 0 {
		fmt.Fprintf(&sb, "PeerState(%d) ", len(n.PeerState))
	}
	if n.Engine != nil {
		fmt.Fprintf(&sb, "wg=%v ", *n.Engine)
	}
	if n.BrowseToURL != nil {
		sb.WriteString("URL=<...> ")
	}
	if n.FilesWaiting != nil {
		sb.WriteString("FilesWaiting ")
	}
	if len(n.IncomingFiles) != 0 {
		sb.WriteString("IncomingFiles ")
	}
	if len(n.TaildropConsentRequests) != 0 {
		fmt.Fprintf(&sb, "TaildropConsentRequests=%d ", len(n.TaildropConsentRequests))
	}
	if n.LocalTCPPort != nil {
		fmt.Fprintf(&sb, "tcpport=%v ", n.LocalTCPPort)
	}
	if n.Health != nil {
		sb.WriteString("Health{...} ")
	}
	if n.SuggestedExitNode != nil {
		fmt.Fprintf(&sb, "SuggestedExitNode=%v ", *n.SuggestedExitNode)
	}

	s := sb.String()
	if s == "Notify{" {
		return "Notify{}"
	} else {
		return s[0:len(s)-1] + "}"
	}
}

// PartialFile represents an in-progress incoming file transfer.
type PartialFile struct {
	Name         string    // e.g. "foo.jpg"
	Started      time.Time // time transfer started
	DeclaredSize int64     // or -1 if unknown
	Received     int64     // bytes copied thus far

	// PartialPath is set non-empty in "direct" file mode to the
	// in-progress '*.partial' file's path when the peerapi isn't
	// being used; see LocalBackend.SetDirectFileRoot.
	PartialPath string `json:",omitempty"`
	FinalPath   string `json:",omitempty"`

	// Done is set in "direct" mode when the partial file has been
	// closed and is ready for the caller to rename away the
	// ".partial" suffix.
	Done bool `json:",omitempty"`
}

// OutgoingFile represents an in-progress outgoing file transfer.
type OutgoingFile struct {
	ID           string               `json:",omitempty"` // unique identifier for this transfer (a type 4 UUID)
	PeerID       tailcfg.StableNodeID `json:",omitempty"` // identifier for the peer to which this is being transferred
	Name         string               `json:",omitempty"` // e.g. "foo.jpg"
	Started      time.Time            // time transfer started
	DeclaredSize int64                // or -1 if unknown
	Sent         int64                // bytes copied thus far
	Finished     bool                 // indicates whether or not the transfer finished
	Succeeded    bool                 // for a finished transfer, indicates whether or not it was successful

	// WaitingForConsent means the peer has requested approval from its user.
	WaitingForConsent bool `json:",omitzero"`

	// Declined means the receiver declined consent, rather than the transfer
	// failing for another reason. It is meaningful when Finished is true.
	Declined bool `json:",omitzero"`

	// CompletedAt is when the transfer finished, successfully or otherwise.
	// Together with Started it includes staging and waiting for approval.
	CompletedAt time.Time `json:",omitzero"`
}

// StateKey is an opaque identifier for a set of LocalBackend state
// (preferences, private keys, etc.). It is also used as a key for
// the various LoginProfiles that the instance may be signed into.
//
// Additionally, the StateKey can be debug setting name:
//
//   - "_debug_magicsock_until" with value being a unix timestamp stringified
//   - "_debug_<component>_until" with value being a unix timestamp stringified
type StateKey string

// DebuggableComponents is a list of components whose debugging can be turned on
// and off individually using the tailscale debug command.
var DebuggableComponents = []string{
	"magicsock",
	"sockstats",
	"syspolicy",
}

type Options struct {
	// FrontendLogID is the public logtail id used by the frontend.
	FrontendLogID string
	// UpdatePrefs, if provided, overrides the Prefs already stored in the
	// backend state, *except* for the Persist member.
	//
	// TODO(apenwarr): Rename this to Prefs, and possibly move Prefs.Persist
	// elsewhere entirely (as it always should have been).
	UpdatePrefs *Prefs
	// AuthKey is an optional node auth key used to authorize a
	// new node key without user interaction.
	AuthKey string
}

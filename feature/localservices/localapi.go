// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localservices

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"sync"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/localapi"
	"tailscale.com/util/httpm"
)

// maxRequestBytes is the largest request body accepted.
const maxRequestBytes = 64 << 10

// writeAccessIsPrivileged is whether write access to the LocalAPI
// is only had by those who administer the device:
// root, the operator user and the user that tailscaled runs as.
// It is not on Windows, where every user allowed to connect has it,
// and [administersDevice] tells those users apart.
// It is a variable for tests.
var writeAccessIsPrivileged = runtime.GOOS != "windows"

// processUserID returns the ID of the user that tailscaled runs as,
// in the form that [ipnauth.Actor.UserID] has.
// It is only known on Windows, and is empty elsewhere.
// It is a variable for tests.
var processUserID = sync.OnceValues(currentProcessUserID)

// administersDevice reports whether the LocalAPI client
// that actor stands for, which has write access,
// is one of those who administer the device.
// Where write access is privileged, every such client is.
// On Windows, it takes LocalSystem, an elevated administrator,
// or the user that tailscaled itself runs as,
// which is the case of a developer who runs tailscaled by hand.
// A client that is not known is none of them.
func administersDevice(actor ipnauth.Actor) bool {
	if writeAccessIsPrivileged {
		return true
	}
	if actor == nil {
		return false
	}
	if actor.IsLocalSystem() || actor.IsLocalAdmin("") {
		return true
	}
	uid, err := processUserID()
	return err == nil && uid != "" && actor.UserID() == uid
}

// checkRegisterAccess reports whether the LocalAPI client of h,
// which has write access, may register a service.
// That takes a client that passes [administersDevice].
// Where every user has write access, as on Windows,
// any program of any user could otherwise claim any name,
// and with it the connections of the peers granted the capability of that name.
// A client that may register a service may also choose its port,
// and with it the port that tailscaled lets the peers through to.
func checkRegisterAccess(h *localapi.Handler) error {
	if administersDevice(h.Actor) {
		return nil
	}
	return errors.New("access denied: registering a local service requires an administrator or the user that tailscaled runs as")
}

// extensionFor returns the extension of h's backend for a request
// with the given method from a caller with the access it needs.
// Otherwise, it responds with an error and returns ok=false.
func extensionFor(h *localapi.Handler, w http.ResponseWriter, r *http.Request, method string, permitted bool) (_ *extension, ok bool) {
	if !permitted {
		http.Error(w, "local-services access denied", http.StatusForbidden)
		return nil, false
	}
	if r.Method != method {
		http.Error(w, "use "+method, http.StatusMethodNotAllowed)
		return nil, false
	}
	ext, ok := ipnlocal.GetExt[*extension](h.LocalBackend())
	if !ok {
		http.Error(w, "misconfigured localservices extension", http.StatusInternalServerError)
		return nil, false
	}
	return ext, true
}

// readJSON decodes the body of r into v.
// Otherwise, it responds with an error and returns false.
//
// The whole body is read, rather than decoded as a stream,
// as net/http only reports that the client has gone
// once the handler has read the body to its end.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err == nil {
		err = json.Unmarshal(body, v)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// serveRegister handles POST /localapi/v0/local-services/register.
// It registers the service of an [apitype.LocalServiceRegisterRequest],
// responds with an [apitype.LocalServiceRegistered] line,
// and keeps the service registered and the response open
// until the client closes the request or the extension ends the registration.
// Besides write access, the client needs to pass [checkRegisterAccess].
// The service gets the port that the request asks for,
// or else one that tailscaled assigns.
func serveRegister(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	if !h.PermitWrite {
		http.Error(w, "access denied: registering a local service requires write access to the LocalAPI, which root and the operator user have", http.StatusForbidden)
		return
	}
	ext, ok := extensionFor(h, w, r, httpm.POST, true)
	if !ok {
		return
	}
	if err := checkRegisterAccess(h); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	var req apitype.LocalServiceRegisterRequest
	if !readJSON(w, r, &req) {
		return
	}
	reg, err := ext.reserve(req.Name, req.Protos, req.Description, req.Port, false)
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, errNotAllowed):
			status = http.StatusForbidden
		case errors.Is(err, errNameTaken), errors.Is(err, errPortTaken):
			status = http.StatusConflict
		case errors.Is(err, errUnavailable):
			status = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer reg.Close()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(apitype.LocalServiceRegistered{ID: reg.id, Port: reg.port}); err != nil {
		return
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	select {
	case <-r.Context().Done():
	case <-reg.Done():
	}
}

// serveActivate handles POST /localapi/v0/local-services/activate.
// It activates the registration of an [apitype.LocalServiceActivateRequest],
// or responds with a 404 if there is none.
func serveActivate(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	ext, ok := extensionFor(h, w, r, httpm.POST, h.PermitWrite)
	if !ok {
		return
	}
	var req apitype.LocalServiceActivateRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := ext.activate(req.ID, req.Addrs...); err != nil {
		status := http.StatusNotFound
		if errors.Is(err, errNotSelfAddr) {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, struct{}{})
}

// serveRelease handles POST /localapi/v0/local-services/release.
// It ends the registration of an [apitype.LocalServiceReleaseRequest],
// and with it the response to the register request that made it,
// or responds with a 404 if there is none.
// The registration has ended by the time it responds,
// so that its owner can register the name again at once,
// which it cannot after closing the register request:
// that only ends the registration once the server notices.
func serveRelease(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	ext, ok := extensionFor(h, w, r, httpm.POST, h.PermitWrite)
	if !ok {
		return
	}
	var req apitype.LocalServiceReleaseRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := ext.release(req.ID); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, struct{}{})
}

// serviceName returns the valid service name in the name query parameter.
// Otherwise, it responds with an error and returns ok=false.
func serviceName(w http.ResponseWriter, r *http.Request) (name string, ok bool) {
	name = r.FormValue("name")
	if name == "" {
		http.Error(w, "missing name", http.StatusBadRequest)
		return "", false
	}
	// Features may register names in the domains of Tailscale.
	if err := validateName(name, true); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return "", false
	}
	return name, true
}

// serveResolve handles GET /localapi/v0/local-services/resolve.
// It responds with an [apitype.LocalServiceResolved] for the service
// named by the name query parameter on the device that has
// the Tailscale IP address or stable node ID of the peer parameter.
// The device comes without services if it does not offer that one
// to this device.
// A device that does not respond is asked again for up to [resolveTimeout],
// as the first contact with it can take a while,
// before the response is a 502.
//
// It never responds with a 404, which a client can so take
// to mean a tailscaled without the feature.
func serveResolve(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	ext, ok := extensionFor(h, w, r, httpm.GET, h.PermitRead)
	if !ok {
		return
	}
	name, ok := serviceName(w, r)
	if !ok {
		return
	}
	peer := r.FormValue("peer")
	if peer == "" {
		http.Error(w, "missing peer", http.StatusBadRequest)
		return
	}
	p, err := ext.resolve(r.Context(), name, peer)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errUnknownPeer) {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, apitype.LocalServiceResolved{Peer: p})
}

// servePeers handles GET /localapi/v0/local-services/peers.
// It responds with an [apitype.LocalServicePeers] listing the devices
// of this device's user that offer the local service
// named by the name query parameter.
func servePeers(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	ext, ok := extensionFor(h, w, r, httpm.GET, h.PermitRead)
	if !ok {
		return
	}
	name, ok := serviceName(w, r)
	if !ok {
		return
	}
	writeJSON(w, apitype.LocalServicePeers{Peers: ext.peers(r.Context(), name)})
}

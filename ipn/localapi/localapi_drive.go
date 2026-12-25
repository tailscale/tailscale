// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_drive

package localapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path"

	"tailscale.com/drive"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/util/httpm"
)

func init() {
	Register("drive/fileserver-address", (*Handler).serveDriveServerAddr)
	Register("drive/shares", (*Handler).serveShares)
}

// maxDriveBodyBytes bounds the small non-JSON bodies accepted by the
// Taildrive LocalAPI handlers.
const maxDriveBodyBytes = 4 << 10

// driveShareActorCanManage reports whether the connected actor is allowed to
// modify or remove the given share. A share is owned by the local user it is
// served as (Share.As); local administrators and tailscaled itself may manage
// all shares.
func (h *Handler) driveShareActorCanManage(share drive.ShareView) bool {
	if h.Actor == nil {
		return false
	}
	if ipnauth.IsTailscaled(h.Actor) || h.Actor.IsLocalAdmin(h.b.OperatorUserID()) {
		return true
	}
	username, err := h.Actor.Username()
	if err != nil || username == "" {
		return false
	}
	return share.As() == username
}

// findDriveShare returns the current share with the given normalized name.
func (h *Handler) findDriveShare(name string) (drive.ShareView, bool) {
	shares := h.b.DriveGetShares()
	for _, share := range shares.All() {
		if share.Name() == name {
			return share, true
		}
	}
	return drive.ShareView{}, false
}

// serveDriveServerAddr handles updates of the Taildrive file server address.
func (h *Handler) serveDriveServerAddr(w http.ResponseWriter, r *http.Request) {
	if !h.PermitWrite {
		http.Error(w, "drive fileserver address access denied", http.StatusForbidden)
		return
	}
	if r.Method != httpm.PUT {
		http.Error(w, "only PUT allowed", http.StatusMethodNotAllowed)
		return
	}

	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDriveBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "drive fileserver address too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	h.b.DriveSetServerAddr(string(b))
	w.WriteHeader(http.StatusCreated)
}

// serveShares handles the management of Taildrive shares.
//
// PUT - adds or updates an existing share
// DELETE - removes a share
// GET - gets a list of all shares, sorted by name
// POST - renames an existing share
func (h *Handler) serveShares(w http.ResponseWriter, r *http.Request) {
	if r.Method == httpm.GET {
		if !h.PermitRead {
			http.Error(w, "drive shares access denied", http.StatusForbidden)
			return
		}
	} else if !h.PermitWrite {
		http.Error(w, "drive shares access denied", http.StatusForbidden)
		return
	}
	if !h.b.DriveSharingEnabled() {
		http.Error(w, `taildrive sharing not enabled, please add the attribute "drive:share" to this node in your ACLs' "nodeAttrs" section`, http.StatusForbidden)
		return
	}
	switch r.Method {
	case httpm.PUT:
		var share drive.Share
		err := json.NewDecoder(r.Body).Decode(&share)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if name, err := drive.NormalizeShareName(share.Name); err == nil {
			if existing, ok := h.findDriveShare(name); ok && !h.driveShareActorCanManage(existing) {
				http.Error(w, "share is owned by another user", http.StatusForbidden)
				return
			}
		}
		share.Path = path.Clean(share.Path)
		fi, err := os.Stat(share.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !fi.IsDir() {
			http.Error(w, "not a directory", http.StatusBadRequest)
			return
		}
		// Always record the connected user as the share owner, both to run
		// the share as that user where supported and to enforce share
		// ownership on subsequent mutations (including platforms where
		// drive.AllowShareAs() is false, where driveimpl ignores Share.As
		// for subprocess routing).
		if h.Actor == nil {
			http.Error(w, "missing actor identity", http.StatusForbidden)
			return
		}
		username, err := h.Actor.Username()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		share.As = username
		err = h.b.DriveSetShare(&share)
		if err != nil {
			if errors.Is(err, drive.ErrInvalidShareName) {
				http.Error(w, "invalid share name", http.StatusBadRequest)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
	case httpm.DELETE:
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDriveBodyBytes))
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "share name too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		name, err := drive.NormalizeShareName(string(b))
		if err != nil {
			http.Error(w, "invalid share name", http.StatusBadRequest)
			return
		}
		if existing, ok := h.findDriveShare(name); ok && !h.driveShareActorCanManage(existing) {
			http.Error(w, "share is owned by another user", http.StatusForbidden)
			return
		}
		err = h.b.DriveRemoveShare(name)
		if err != nil {
			if os.IsNotExist(err) {
				http.Error(w, "share not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case httpm.POST:
		var names [2]string
		err := json.NewDecoder(r.Body).Decode(&names)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		oldName, err := drive.NormalizeShareName(names[0])
		if err != nil {
			http.Error(w, "invalid share name", http.StatusBadRequest)
			return
		}
		newName, err := drive.NormalizeShareName(names[1])
		if err != nil {
			http.Error(w, "invalid share name", http.StatusBadRequest)
			return
		}
		if existing, ok := h.findDriveShare(oldName); ok && !h.driveShareActorCanManage(existing) {
			http.Error(w, "share is owned by another user", http.StatusForbidden)
			return
		}
		if existing, ok := h.findDriveShare(newName); ok && !h.driveShareActorCanManage(existing) {
			http.Error(w, "share is owned by another user", http.StatusForbidden)
			return
		}
		err = h.b.DriveRenameShare(oldName, newName)
		if err != nil {
			if os.IsNotExist(err) {
				http.Error(w, "share not found", http.StatusNotFound)
				return
			}
			if os.IsExist(err) {
				http.Error(w, "share name already used", http.StatusBadRequest)
				return
			}
			if errors.Is(err, drive.ErrInvalidShareName) {
				http.Error(w, "invalid share name", http.StatusBadRequest)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case httpm.GET:
		shares := h.b.DriveGetShares()
		err := json.NewEncoder(w).Encode(shares)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	default:
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

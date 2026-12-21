// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// Package winnet contains Windows-specific networking code.
package winnet

import (
	"syscall"
	"unsafe"

	"github.com/dblohm7/wingoes"
	"golang.org/x/sys/windows"
	"tailscale.com/util/must"
)

var (
	CLSID_NetworkListManager = must.Get(windows.GUIDFromString("{DCB00C01-570F-4A9B-8D69-199FDBA5723B}"))
	IID_INetworkListManager  = must.Get(windows.GUIDFromString("{DCB00000-570F-4A9B-8D69-199FDBA5723B}"))
)

var procCoCreateInstance = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")

// iDispatch is the base of the network list manager's interfaces.
// We call their methods directly rather than through IDispatch.
type iDispatch struct {
	RawVTable *iDispatchVtbl
}

type iDispatchVtbl struct {
	QueryInterface   uintptr
	AddRef           uintptr
	Release          uintptr
	GetTypeInfoCount uintptr
	GetTypeInfo      uintptr
	GetIDsOfNames    uintptr
	Invoke           uintptr
}

func (d *iDispatch) Release() {
	syscall.SyscallN(d.RawVTable.Release, uintptr(unsafe.Pointer(d)))
}

type NetworkListManager struct {
	iDispatch
}

type INetworkListManagerVtbl struct {
	iDispatchVtbl
	GetNetworks               uintptr
	GetNetwork                uintptr
	GetNetworkConnections     uintptr
	GetNetworkConnection      uintptr
	Get_IsConnectedToInternet uintptr
	Get_IsConnected           uintptr
	GetConnectivity           uintptr
}

type iEnumNetworkConnections struct {
	iDispatch
}

type iEnumNetworkConnectionsVtbl struct {
	iDispatchVtbl
	Get__NewEnum uintptr
	Next         uintptr
	Skip         uintptr
	Reset        uintptr
	Clone        uintptr
}

type INetworkConnection struct {
	iDispatch
}

type ConnectionList []*INetworkConnection

type INetworkConnectionVtbl struct {
	iDispatchVtbl
	GetNetwork                uintptr
	Get_IsConnectedToInternet uintptr
	Get_IsConnected           uintptr
	GetConnectivity           uintptr
	GetConnectionId           uintptr
	GetAdapterId              uintptr
	GetDomainType             uintptr
}

type INetwork struct {
	iDispatch
}

type INetworkVtbl struct {
	iDispatchVtbl
	GetName                    uintptr
	SetName                    uintptr
	GetDescription             uintptr
	SetDescription             uintptr
	GetNetworkId               uintptr
	GetDomainType              uintptr
	GetNetworkConnections      uintptr
	GetTimeCreatedAndConnected uintptr
	Get_IsConnectedToInternet  uintptr
	Get_IsConnected            uintptr
	GetConnectivity            uintptr
	GetCategory                uintptr
	SetCategory                uintptr
}

// NewNetworkListManager returns the network list manager.
// COM must be initialized on the calling thread.
func NewNetworkListManager() (*NetworkListManager, error) {
	const clsctxAll = 0x17 // CLSCTX_ALL
	var m *NetworkListManager

	r, _, _ := syscall.SyscallN(
		procCoCreateInstance.Addr(),
		uintptr(unsafe.Pointer(&CLSID_NetworkListManager)),
		0, // pUnkOuter
		clsctxAll,
		uintptr(unsafe.Pointer(&IID_INetworkListManager)),
		uintptr(unsafe.Pointer(&m)),
	)
	if int32(r) < 0 {
		return nil, wingoes.ErrorFromHRESULT(wingoes.HRESULT(r))
	}

	return m, nil
}

func (cl ConnectionList) Release() {
	for _, v := range cl {
		v.Release()
	}
}

func (m *NetworkListManager) GetNetworkConnections() (ConnectionList, error) {
	var enum *iEnumNetworkConnections

	r, _, _ := syscall.SyscallN(
		m.VTable().GetNetworkConnections,
		uintptr(unsafe.Pointer(m)),
		uintptr(unsafe.Pointer(&enum)),
	)
	if int32(r) < 0 {
		return nil, wingoes.ErrorFromHRESULT(wingoes.HRESULT(r))
	}
	defer enum.Release()

	cl := ConnectionList{}

	for {
		var nco *INetworkConnection
		var fetched uint32

		r, _, _ := syscall.SyscallN(
			enum.VTable().Next,
			uintptr(unsafe.Pointer(enum)),
			1, // celt
			uintptr(unsafe.Pointer(&nco)),
			uintptr(unsafe.Pointer(&fetched)),
		)
		if int32(r) < 0 {
			cl.Release()
			return nil, wingoes.ErrorFromHRESULT(wingoes.HRESULT(r))
		}
		if fetched == 0 {
			return cl, nil
		}
		cl = append(cl, nco)
	}
}

func (n *INetwork) GetCategory() (int32, error) {
	var result int32

	r, _, _ := syscall.SyscallN(
		n.VTable().GetCategory,
		uintptr(unsafe.Pointer(n)),
		uintptr(unsafe.Pointer(&result)),
	)
	if int32(r) < 0 {
		return 0, wingoes.ErrorFromHRESULT(wingoes.HRESULT(r))
	}

	return result, nil
}

func (n *INetwork) SetCategory(v int32) error {
	r, _, _ := syscall.SyscallN(
		n.VTable().SetCategory,
		uintptr(unsafe.Pointer(n)),
		uintptr(v),
	)
	if int32(r) < 0 {
		return wingoes.ErrorFromHRESULT(wingoes.HRESULT(r))
	}

	return nil
}

func (m *NetworkListManager) VTable() *INetworkListManagerVtbl {
	return (*INetworkListManagerVtbl)(unsafe.Pointer(m.RawVTable))
}

func (e *iEnumNetworkConnections) VTable() *iEnumNetworkConnectionsVtbl {
	return (*iEnumNetworkConnectionsVtbl)(unsafe.Pointer(e.RawVTable))
}

func (n *INetwork) VTable() *INetworkVtbl {
	return (*INetworkVtbl)(unsafe.Pointer(n.RawVTable))
}

func (v *INetworkConnection) VTable() *INetworkConnectionVtbl {
	return (*INetworkConnectionVtbl)(unsafe.Pointer(v.RawVTable))
}

func (v *INetworkConnection) GetNetwork() (*INetwork, error) {
	var result *INetwork

	r, _, _ := syscall.SyscallN(
		v.VTable().GetNetwork,
		uintptr(unsafe.Pointer(v)),
		uintptr(unsafe.Pointer(&result)),
	)
	if int32(r) < 0 {
		return nil, wingoes.ErrorFromHRESULT(wingoes.HRESULT(r))
	}

	return result, nil
}

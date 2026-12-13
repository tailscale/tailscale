// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Win32 DNS settings struct versions and flags from netioapi.h.
// Available on Windows 10 version 2004 (build 19041) and later.
const (
	dnsSettingsVersion1          = 1
	dnsInterfaceSettingsVersion1 = 1

	dnsSettingIPv6                = 0x0001
	dnsSettingNameServer          = 0x0002
	dnsSettingSearchList          = 0x0004
	dnsSettingRegistrationEnabled = 0x0008
	dnsSettingRegisterAdapterName = 0x0010
	dnsSettingDomain              = 0x0020
	dnsSettingHostname            = 0x0040
	dnsSettingEnableLLMNR         = 0x0080
	dnsSettingQueryAdapterName    = 0x0100
	dnsSettingProfileNameServer   = 0x0200
)

// DsGetDcNameW flags from dsgetdc.h.
const (
	dsBackgroundOnly = 0x00000100
	dsReturnDNSName  = 0x40000000
)

// dnsInterfaceSettings mirrors Win32 DNS_INTERFACE_SETTINGS (version 1) from netioapi.h.
//
// The explicit 4-byte padding after Version ensures Flags is 8-byte aligned on
// 32-bit Windows (GOARCH=386/arm), matching MSVC's ULONG64 alignment.
type dnsInterfaceSettings struct {
	Version             uint32
	_                   uint32
	Flags               uint64
	Domain              *uint16
	NameServer          *uint16
	SearchList          *uint16
	RegistrationEnabled uint32
	RegisterAdapterName uint32
	EnableLLMNR         uint32
	QueryAdapterName    uint32
	ProfileNameServer   *uint16
}

// interfaceDNSSettingsSnapshot is the Go-owned copy of values returned by
// GetInterfaceDnsSettings.
type interfaceDNSSettingsSnapshot struct {
	Domain              string
	NameServer          string
	SearchList          string
	RegistrationEnabled uint32
	RegisterAdapterName uint32
	EnableLLMNR         uint32
	QueryAdapterName    uint32
	ProfileNameServer   string
}

// globalDNSSettingsSnapshot is the Go-owned copy of values returned by
// GetDnsSettings.
type globalDNSSettingsSnapshot struct {
	Hostname   string
	Domain     string
	SearchList string
}

// domainControllerInfo mirrors Win32 DOMAIN_CONTROLLER_INFOW from dsgetdc.h.
type domainControllerInfo struct {
	DomainControllerName        *uint16
	DomainControllerAddress     *uint16
	DomainControllerAddressType uint32
	DomainGuid                  windows.GUID
	DomainName                  *uint16
	DnsForestName               *uint16
	Flags                       uint32
	DcSiteName                  *uint16
	ClientSiteName              *uint16
}

var (
	modiphlpapi                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetDnsSettings           = modiphlpapi.NewProc("GetDnsSettings")
	procSetDnsSettings           = modiphlpapi.NewProc("SetDnsSettings")
	procFreeDnsSettings          = modiphlpapi.NewProc("FreeDnsSettings")
	procGetInterfaceDnsSettings  = modiphlpapi.NewProc("GetInterfaceDnsSettings")
	procSetInterfaceDnsSettings  = modiphlpapi.NewProc("SetInterfaceDnsSettings")
	procFreeInterfaceDnsSettings = modiphlpapi.NewProc("FreeInterfaceDnsSettings")

	moddnsapi                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = moddnsapi.NewProc("DnsFlushResolverCache")
	procDnsNotifyResolver     = moddnsapi.NewProc("DnsNotifyResolver")

	modnetapi32      = windows.NewLazySystemDLL("netapi32.dll")
	procDsGetDcNameW = modnetapi32.NewProc("DsGetDcNameW")

	modktmw32               = windows.NewLazySystemDLL("ktmw32.dll")
	procCreateTransaction   = modktmw32.NewProc("CreateTransaction")
	procCommitTransaction   = modktmw32.NewProc("CommitTransaction")
	procRollbackTransaction = modktmw32.NewProc("RollbackTransaction")

	modadvapi32                 = windows.NewLazySystemDLL("advapi32.dll")
	procRegCreateKeyTransactedW = modadvapi32.NewProc("RegCreateKeyTransactedW")
	procRegOpenKeyTransactedW   = modadvapi32.NewProc("RegOpenKeyTransactedW")
	procRegDeleteKeyTransactedW = modadvapi32.NewProc("RegDeleteKeyTransactedW")

	modole32              = windows.NewLazySystemDLL("ole32.dll")
	procCoCreateInstance  = modole32.NewProc("CoCreateInstance")
	procCoSetProxyBlanket = modole32.NewProc("CoSetProxyBlanket")

	modoleaut32        = windows.NewLazySystemDLL("oleaut32.dll")
	procSysAllocString = modoleaut32.NewProc("SysAllocString")
	procSysFreeString  = modoleaut32.NewProc("SysFreeString")
	procVariantClear   = modoleaut32.NewProc("VariantClear")
)

// hasDnsSettingsAPI reports whether iphlpapi.dll exports the global
// GetDnsSettings/SetDnsSettings/FreeDnsSettings APIs (Windows 10 2004+, build 19041).
func hasDnsSettingsAPI() bool {
	return procGetDnsSettings.Find() == nil &&
		procSetDnsSettings.Find() == nil &&
		procFreeDnsSettings.Find() == nil
}

// hasInterfaceDnsSettingsAPI reports whether iphlpapi.dll exports the per-interface
// GetInterfaceDnsSettings/SetInterfaceDnsSettings/FreeInterfaceDnsSettings APIs
// (Windows 10 2004+, build 19041).
func hasInterfaceDnsSettingsAPI() bool {
	return procGetInterfaceDnsSettings.Find() == nil &&
		procSetInterfaceDnsSettings.Find() == nil &&
		procFreeInterfaceDnsSettings.Find() == nil
}

// hasDnsFlushResolverCache reports whether dnsapi!DnsFlushResolverCache is available.
func hasDnsFlushResolverCache() bool {
	return procDnsFlushResolverCache.Find() == nil
}

// hasDnsNotifyResolver reports whether dnsapi!DnsNotifyResolver is available.
func hasDnsNotifyResolver() bool {
	return procDnsNotifyResolver.Find() == nil
}

// hasRegTransactedAPI reports whether KTM transacted registry APIs
// (ktmw32.dll + advapi32!Reg*TransactedW) are available.
func hasRegTransactedAPI() bool {
	return procCreateTransaction.Find() == nil &&
		procCommitTransaction.Find() == nil &&
		procRollbackTransaction.Find() == nil &&
		procRegCreateKeyTransactedW.Find() == nil &&
		procRegOpenKeyTransactedW.Find() == nil &&
		procRegDeleteKeyTransactedW.Find() == nil
}

// getGlobalDNSSettings retrieves global DNS settings via iphlpapi!GetDnsSettings.
func getGlobalDNSSettings() (globalDNSSettingsSnapshot, error) {
	if err := procGetDnsSettings.Find(); err != nil {
		return globalDNSSettingsSnapshot{}, err
	}
	if err := procFreeDnsSettings.Find(); err != nil {
		return globalDNSSettingsSnapshot{}, err
	}

	raw := dnsSettings{Version: dnsSettingsVersion1}
	r0, _, _ := syscall.SyscallN(procGetDnsSettings.Addr(), uintptr(unsafe.Pointer(&raw)))
	if r0 != 0 {
		return globalDNSSettingsSnapshot{}, syscall.Errno(r0)
	}
	defer syscall.SyscallN(procFreeDnsSettings.Addr(), uintptr(unsafe.Pointer(&raw)))

	return globalDNSSettingsSnapshot{
		Hostname:   windows.UTF16PtrToString(raw.Hostname),
		Domain:     windows.UTF16PtrToString(raw.Domain),
		SearchList: windows.UTF16PtrToString(raw.SearchList),
	}, nil
}

// setGlobalDNSSearchList sets the global DNS suffix search list via
// iphlpapi!SetDnsSettings, passing only DNS_SETTING_SEARCHLIST so Hostname
// and Domain are never modified.
//
// An empty searchList clears the global SearchList (Windows requires a non-nil
// pointer to an empty UTF-16 string rather than NULL).
func setGlobalDNSSearchList(searchList string) error {
	if err := procSetDnsSettings.Find(); err != nil {
		return err
	}
	sl16, err := windows.UTF16PtrFromString(searchList)
	if err != nil {
		return err
	}
	raw := dnsSettings{
		Version:    dnsSettingsVersion1,
		Flags:      dnsSettingSearchList,
		SearchList: sl16,
	}
	r0, _, _ := syscall.SyscallN(procSetDnsSettings.Addr(), uintptr(unsafe.Pointer(&raw)))
	if r0 != 0 {
		return syscall.Errno(r0)
	}
	return nil
}

// callInterfaceDNSSettingsProc invokes GetInterfaceDnsSettings or
// SetInterfaceDnsSettings, handling the Windows ABI for passing a 16-byte GUID
// struct by value across architectures:
//   - amd64: structs > 8 bytes are passed by hidden pointer in RCX.
//   - arm64: structs <= 16 bytes are passed in two 64-bit registers (X0, X1).
//   - 386/arm: structs are passed as four 32-bit words.
func callInterfaceDNSSettingsProc(proc *windows.LazyProc, guid windows.GUID, settings *dnsInterfaceSettings) error {
	if err := proc.Find(); err != nil {
		return err
	}
	var r0 uintptr
	switch runtime.GOARCH {
	case "amd64":
		// guid is a value parameter, so &guid points to our local copy.
		r0, _, _ = syscall.SyscallN(proc.Addr(), uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(settings)))
	case "arm64":
		var words [2]uintptr
		*(*windows.GUID)(unsafe.Pointer(&words)) = guid
		r0, _, _ = syscall.SyscallN(proc.Addr(), words[0], words[1], uintptr(unsafe.Pointer(settings)))
	case "386", "arm":
		var words [4]uintptr
		*(*windows.GUID)(unsafe.Pointer(&words)) = guid
		r0, _, _ = syscall.SyscallN(proc.Addr(), words[0], words[1], words[2], words[3], uintptr(unsafe.Pointer(settings)))
	default:
		return fmt.Errorf("unsupported windows GOARCH %q", runtime.GOARCH)
	}
	if r0 != 0 {
		return syscall.Errno(r0)
	}
	return nil
}

// getInterfaceDNSSettings retrieves per-interface DNS settings via
// iphlpapi!GetInterfaceDnsSettings.
func getInterfaceDNSSettings(guid windows.GUID, ipv6 bool) (interfaceDNSSettingsSnapshot, error) {
	if err := procFreeInterfaceDnsSettings.Find(); err != nil {
		return interfaceDNSSettingsSnapshot{}, err
	}
	raw := dnsInterfaceSettings{Version: dnsInterfaceSettingsVersion1}
	if ipv6 {
		raw.Flags = dnsSettingIPv6
	}
	if err := callInterfaceDNSSettingsProc(procGetInterfaceDnsSettings, guid, &raw); err != nil {
		return interfaceDNSSettingsSnapshot{}, err
	}
	defer syscall.SyscallN(procFreeInterfaceDnsSettings.Addr(), uintptr(unsafe.Pointer(&raw)))

	return interfaceDNSSettingsSnapshot{
		Domain:              windows.UTF16PtrToString(raw.Domain),
		NameServer:          windows.UTF16PtrToString(raw.NameServer),
		SearchList:          windows.UTF16PtrToString(raw.SearchList),
		RegistrationEnabled: raw.RegistrationEnabled,
		RegisterAdapterName: raw.RegisterAdapterName,
		EnableLLMNR:         raw.EnableLLMNR,
		QueryAdapterName:    raw.QueryAdapterName,
		ProfileNameServer:   windows.UTF16PtrToString(raw.ProfileNameServer),
	}, nil
}

// setInterfaceDNSSettings applies per-interface DNS settings via
// iphlpapi!SetInterfaceDnsSettings.
//
// Callers must pass non-nil pointers to empty UTF-16 strings (as returned by
// windows.UTF16PtrFromString("")) rather than nil when clearing string fields
// whose corresponding Flags bits are set; passing nil returns ERROR_INVALID_PARAMETER.
func setInterfaceDNSSettings(guid windows.GUID, settings *dnsInterfaceSettings) error {
	return callInterfaceDNSSettingsProc(procSetInterfaceDnsSettings, guid, settings)
}

// dnsFlushResolverCache flushes the Windows DNS client resolver cache directly
// via dnsapi!DnsFlushResolverCache without spawning ipconfig.exe.
func dnsFlushResolverCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	r1, _, e1 := procDnsFlushResolverCache.Call()
	if r1 == 0 {
		if e1 != nil && e1 != windows.ERROR_SUCCESS {
			return e1
		}
		return errors.New("DnsFlushResolverCache returned FALSE")
	}
	return nil
}

// dnsNotifyResolver notifies the Windows DNS client service (Dnscache) to
// reload DNS configuration via dnsapi!DnsNotifyResolver(0, 0).
func dnsNotifyResolver() error {
	if err := procDnsNotifyResolver.Find(); err != nil {
		return err
	}
	r0, _, _ := procDnsNotifyResolver.Call(0, 0)
	if r0 != 0 {
		return syscall.Errno(r0)
	}
	return nil
}

// getADForestName returns the Active Directory forest root DNS name
// (DnsForestName) via netapi32!DsGetDcNameW using DS_BACKGROUND_ONLY so it
// never blocks on unreachable domain controllers.
//
// On non-domain-joined machines, DsGetDcNameW returns windows.ERROR_NO_SUCH_DOMAIN.
func getADForestName() (string, error) {
	if err := procDsGetDcNameW.Find(); err != nil {
		return "", err
	}
	var dcInfo *domainControllerInfo
	r0, _, _ := procDsGetDcNameW.Call(
		0, // ComputerName (local)
		0, // DomainName (primary domain)
		0, // DomainGuid
		0, // SiteName
		dsBackgroundOnly|dsReturnDNSName,
		uintptr(unsafe.Pointer(&dcInfo)),
	)
	if r0 != 0 {
		return "", syscall.Errno(r0)
	}
	if dcInfo == nil {
		return "", nil
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(dcInfo)))
	return windows.UTF16PtrToString(dcInfo.DnsForestName), nil
}

// createRegTransaction creates a new Kernel Transaction Manager (KTM)
// transaction handle for atomic registry operations.
func createRegTransaction() (windows.Handle, error) {
	if err := procCreateTransaction.Find(); err != nil {
		return 0, err
	}
	h, _, err := procCreateTransaction.Call(0, 0, 0, 0, 0, 0, 0)
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		if err != nil && err != windows.ERROR_SUCCESS {
			return 0, err
		}
		return 0, errors.New("CreateTransaction failed")
	}
	return windows.Handle(h), nil
}

// commitRegTransaction commits a KTM transaction created by createRegTransaction.
func commitRegTransaction(tx windows.Handle) error {
	if err := procCommitTransaction.Find(); err != nil {
		return err
	}
	r, _, err := procCommitTransaction.Call(uintptr(tx))
	if r == 0 {
		if err != nil && err != windows.ERROR_SUCCESS {
			return err
		}
		return errors.New("CommitTransaction failed")
	}
	return nil
}

// rollbackRegTransaction rolls back an uncommitted KTM transaction.
func rollbackRegTransaction(tx windows.Handle) error {
	if err := procRollbackTransaction.Find(); err != nil {
		return err
	}
	r, _, err := procRollbackTransaction.Call(uintptr(tx))
	if r == 0 {
		if err != nil && err != windows.ERROR_SUCCESS {
			return err
		}
		return errors.New("RollbackTransaction failed")
	}
	return nil
}

// regCreateKeyTransacted creates or opens a registry key as part of tx.
func regCreateKeyTransacted(root registry.Key, subKey string, access uint32, tx windows.Handle) (registry.Key, error) {
	if err := procRegCreateKeyTransactedW.Find(); err != nil {
		return 0, err
	}
	subKey16, err := windows.UTF16PtrFromString(subKey)
	if err != nil {
		return 0, err
	}
	var out windows.Handle
	var disp uint32
	r0, _, _ := procRegCreateKeyTransactedW.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(subKey16)),
		0, // Reserved
		0, // lpClass
		0, // dwOptions (REG_OPTION_NON_VOLATILE)
		uintptr(access),
		0, // lpSecurityAttributes
		uintptr(unsafe.Pointer(&out)),
		uintptr(unsafe.Pointer(&disp)),
		uintptr(tx),
		0, // pExtendedParameter
	)
	if r0 != 0 {
		return 0, syscall.Errno(r0)
	}
	return registry.Key(out), nil
}

// regOpenKeyTransacted opens an existing registry key as part of tx.
func regOpenKeyTransacted(root registry.Key, subKey string, access uint32, tx windows.Handle) (registry.Key, error) {
	if err := procRegOpenKeyTransactedW.Find(); err != nil {
		return 0, err
	}
	subKey16, err := windows.UTF16PtrFromString(subKey)
	if err != nil {
		return 0, err
	}
	var out windows.Handle
	r0, _, _ := procRegOpenKeyTransactedW.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(subKey16)),
		0, // ulOptions
		uintptr(access),
		uintptr(unsafe.Pointer(&out)),
		uintptr(tx),
		0, // pExtendedParameter
	)
	if r0 != 0 {
		return 0, syscall.Errno(r0)
	}
	return registry.Key(out), nil
}

// regDeleteKeyTransacted deletes a registry subkey as part of tx.
func regDeleteKeyTransacted(root registry.Key, subKey string, tx windows.Handle) error {
	if err := procRegDeleteKeyTransactedW.Find(); err != nil {
		return err
	}
	subKey16, err := windows.UTF16PtrFromString(subKey)
	if err != nil {
		return err
	}
	r0, _, _ := procRegDeleteKeyTransactedW.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(subKey16)),
		0, // samDesired
		0, // Reserved
		uintptr(tx),
		0, // pExtendedParameter
	)
	if r0 != 0 {
		return syscall.Errno(r0)
	}
	return nil
}

var (
	clsidWbemLocator = windows.GUID{Data1: 0x4590F811, Data2: 0x1D3A, Data3: 0x11D0, Data4: [8]byte{0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
	iidIWbemLocator  = windows.GUID{Data1: 0xDC12A687, Data2: 0x737F, Data3: 0x11CF, Data4: [8]byte{0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
)

type comObject struct {
	vtbl *uintptr
}

func (o *comObject) method(idx uintptr) uintptr {
	return *(*uintptr)(unsafe.Add(unsafe.Pointer(o.vtbl), idx*unsafe.Sizeof(uintptr(0))))
}

func (o *comObject) release() {
	if o != nil {
		// IUnknown::Release is always vtable slot 2.
		syscall.SyscallN(o.method(2), uintptr(unsafe.Pointer(o)))
	}
}

// oleVariant matches the Win32 VARIANT struct layout for scalar/BSTR types:
// 24 bytes on 64-bit Windows (8 + 8 + 8) and 16 bytes on 32-bit Windows (8 + 4 + 4).
type oleVariant struct {
	vt   uint16
	r1   uint16
	r2   uint16
	r3   uint16
	val  uintptr
	val2 uintptr
}

func allocBSTR(s string) (uintptr, error) {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return 0, err
	}
	b, _, _ := syscall.SyscallN(procSysAllocString.Addr(), uintptr(unsafe.Pointer(p)))
	if b == 0 {
		return 0, errors.New("SysAllocString failed")
	}
	return b, nil
}

func freeBSTR(b uintptr) {
	if b != 0 {
		syscall.SyscallN(procSysFreeString.Addr(), b)
	}
}

// disableNetBIOSLive disables NetBIOS over TCP/IP on the live adapter identified
// by guid by invoking Win32_NetworkAdapterConfiguration.SetTcpipNetbios(2)
// directly over COM/WMI (without spawning PowerShell).
//
// Writing NetbiosOptions=2 to the registry alone does not cause netbt.sys to
// reload for an active adapter, and dhcpcsvc!DhcpNotifyConfigChange does not
// stop netbt.sys from emitting UDP/137 NetBIOS queries on the wire. Calling
// SetTcpipNetbios(2) triggers the internal NDIS PnP reconfigure event for NetBT
// so NetBIOS queries stop immediately.
func disableNetBIOSLive(guid windows.GUID) error {
	return setTcpipNetbiosWMI(guid, 2)
}

func setTcpipNetbiosWMI(guid windows.GUID, option uint32) error {
	for _, proc := range []*windows.LazyProc{
		procCoCreateInstance,
		procCoSetProxyBlanket,
		procSysAllocString,
		procSysFreeString,
		procVariantClear,
	} {
		if err := proc.Find(); err != nil {
			return err
		}
	}

	// COM apartment state is per-OS-thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	const (
		rpcEChangedMode     = 0x80010106
		clsctxInprocServer  = 0x1
		rpcCAuthnWinnt      = 10
		rpcCAuthzNone       = 0
		rpcCAuthnLevelCall  = 3
		rpcCImpLevelImp     = 3
		eoacNone            = 0
		wbemFlagForwardOnly = 0x20
		wbemFlagReturnImm   = 0x10
		wbemNextTimeoutMs   = 5000
		vtI4                = 3
		vtBSTR              = 8
	)

	err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED)
	if err == nil || err == syscall.Errno(windows.S_FALSE) {
		defer windows.CoUninitialize()
	} else if err != syscall.Errno(rpcEChangedMode) {
		return fmt.Errorf("CoInitializeEx: %w", err)
	}

	var locator *comObject
	hr, _, _ := syscall.SyscallN(
		procCoCreateInstance.Addr(),
		uintptr(unsafe.Pointer(&clsidWbemLocator)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIWbemLocator)),
		uintptr(unsafe.Pointer(&locator)),
	)
	if int32(hr) < 0 || locator == nil {
		return fmt.Errorf("CoCreateInstance(WbemLocator): HRESULT 0x%08x", uint32(hr))
	}
	defer locator.release()

	nsBSTR, err := allocBSTR(`ROOT\CIMV2`)
	if err != nil {
		return err
	}
	defer freeBSTR(nsBSTR)

	var services *comObject
	// IWbemLocator::ConnectServer (vtable index 3).
	hr, _, _ = syscall.SyscallN(
		locator.method(3),
		uintptr(unsafe.Pointer(locator)),
		nsBSTR,
		0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&services)),
	)
	if int32(hr) < 0 || services == nil {
		return fmt.Errorf("IWbemLocator::ConnectServer: HRESULT 0x%08x", uint32(hr))
	}
	defer services.release()

	hr, _, _ = syscall.SyscallN(
		procCoSetProxyBlanket.Addr(),
		uintptr(unsafe.Pointer(services)),
		rpcCAuthnWinnt,
		rpcCAuthzNone,
		0,
		rpcCAuthnLevelCall,
		rpcCImpLevelImp,
		0,
		eoacNone,
	)
	if int32(hr) < 0 {
		return fmt.Errorf("CoSetProxyBlanket: HRESULT 0x%08x", uint32(hr))
	}

	wqlBSTR, err := allocBSTR("WQL")
	if err != nil {
		return err
	}
	defer freeBSTR(wqlBSTR)

	// guid.String() is formatted from a validated windows.GUID ({xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}).
	queryBSTR, err := allocBSTR(fmt.Sprintf("SELECT __RELPATH FROM Win32_NetworkAdapterConfiguration WHERE SettingID='%s'", guid.String()))
	if err != nil {
		return err
	}
	defer freeBSTR(queryBSTR)

	var enum *comObject
	// IWbemServices::ExecQuery (vtable index 20).
	hr, _, _ = syscall.SyscallN(
		services.method(20),
		uintptr(unsafe.Pointer(services)),
		wqlBSTR,
		queryBSTR,
		wbemFlagForwardOnly|wbemFlagReturnImm,
		0,
		uintptr(unsafe.Pointer(&enum)),
	)
	if int32(hr) < 0 || enum == nil {
		return fmt.Errorf("IWbemServices::ExecQuery: HRESULT 0x%08x", uint32(hr))
	}
	defer enum.release()

	var inst *comObject
	var returned uint32
	// IEnumWbemClassObject::Next (vtable index 4).
	hr, _, _ = syscall.SyscallN(
		enum.method(4),
		uintptr(unsafe.Pointer(enum)),
		uintptr(wbemNextTimeoutMs),
		1,
		uintptr(unsafe.Pointer(&inst)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if int32(hr) < 0 || returned == 0 || inst == nil {
		return fmt.Errorf("Win32_NetworkAdapterConfiguration for %s not found (HRESULT 0x%08x, returned %d)", guid.String(), uint32(hr), returned)
	}
	defer inst.release()

	relPathProp, err := windows.UTF16PtrFromString("__RELPATH")
	if err != nil {
		return err
	}
	var relPathVar oleVariant
	// IWbemClassObject::Get (vtable index 4).
	hr, _, _ = syscall.SyscallN(
		inst.method(4),
		uintptr(unsafe.Pointer(inst)),
		uintptr(unsafe.Pointer(relPathProp)),
		0,
		uintptr(unsafe.Pointer(&relPathVar)),
		0, 0,
	)
	if int32(hr) < 0 {
		return fmt.Errorf("IWbemClassObject::Get(__RELPATH): HRESULT 0x%08x", uint32(hr))
	}
	defer syscall.SyscallN(procVariantClear.Addr(), uintptr(unsafe.Pointer(&relPathVar)))
	if relPathVar.vt != vtBSTR || relPathVar.val == 0 {
		return fmt.Errorf("unexpected __RELPATH variant type %d", relPathVar.vt)
	}

	classBSTR, err := allocBSTR("Win32_NetworkAdapterConfiguration")
	if err != nil {
		return err
	}
	defer freeBSTR(classBSTR)

	var cls *comObject
	// IWbemServices::GetObject (vtable index 6).
	hr, _, _ = syscall.SyscallN(
		services.method(6),
		uintptr(unsafe.Pointer(services)),
		classBSTR,
		0, 0,
		uintptr(unsafe.Pointer(&cls)),
		0,
	)
	if int32(hr) < 0 || cls == nil {
		return fmt.Errorf("IWbemServices::GetObject(Win32_NetworkAdapterConfiguration): HRESULT 0x%08x", uint32(hr))
	}
	defer cls.release()

	methodName16, err := windows.UTF16PtrFromString("SetTcpipNetbios")
	if err != nil {
		return err
	}
	var inParamsDef *comObject
	// IWbemClassObject::GetMethod (vtable index 19).
	hr, _, _ = syscall.SyscallN(
		cls.method(19),
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(methodName16)),
		0,
		uintptr(unsafe.Pointer(&inParamsDef)),
		0,
	)
	if int32(hr) < 0 || inParamsDef == nil {
		return fmt.Errorf("IWbemClassObject::GetMethod(SetTcpipNetbios): HRESULT 0x%08x", uint32(hr))
	}
	defer inParamsDef.release()

	var inParams *comObject
	// IWbemClassObject::SpawnInstance (vtable index 15).
	hr, _, _ = syscall.SyscallN(
		inParamsDef.method(15),
		uintptr(unsafe.Pointer(inParamsDef)),
		0,
		uintptr(unsafe.Pointer(&inParams)),
	)
	if int32(hr) < 0 || inParams == nil {
		return fmt.Errorf("IWbemClassObject::SpawnInstance: HRESULT 0x%08x", uint32(hr))
	}
	defer inParams.release()

	paramName16, err := windows.UTF16PtrFromString("TcpipNetbiosOptions")
	if err != nil {
		return err
	}
	optVar := oleVariant{vt: vtI4, val: uintptr(option)}
	// IWbemClassObject::Put (vtable index 5).
	hr, _, _ = syscall.SyscallN(
		inParams.method(5),
		uintptr(unsafe.Pointer(inParams)),
		uintptr(unsafe.Pointer(paramName16)),
		0,
		uintptr(unsafe.Pointer(&optVar)),
		0,
	)
	if int32(hr) < 0 {
		return fmt.Errorf("IWbemClassObject::Put(TcpipNetbiosOptions): HRESULT 0x%08x", uint32(hr))
	}

	methodBSTR, err := allocBSTR("SetTcpipNetbios")
	if err != nil {
		return err
	}
	defer freeBSTR(methodBSTR)

	var outParams *comObject
	// IWbemServices::ExecMethod (vtable index 24).
	hr, _, _ = syscall.SyscallN(
		services.method(24),
		uintptr(unsafe.Pointer(services)),
		relPathVar.val,
		methodBSTR,
		0, 0,
		uintptr(unsafe.Pointer(inParams)),
		uintptr(unsafe.Pointer(&outParams)),
		0,
	)
	if int32(hr) < 0 {
		return fmt.Errorf("IWbemServices::ExecMethod(SetTcpipNetbios): HRESULT 0x%08x", uint32(hr))
	}
	if outParams != nil {
		defer outParams.release()
		retProp, err := windows.UTF16PtrFromString("ReturnValue")
		if err != nil {
			return err
		}
		var retVar oleVariant
		hr, _, _ = syscall.SyscallN(
			outParams.method(4),
			uintptr(unsafe.Pointer(outParams)),
			uintptr(unsafe.Pointer(retProp)),
			0,
			uintptr(unsafe.Pointer(&retVar)),
			0, 0,
		)
		if int32(hr) >= 0 {
			defer syscall.SyscallN(procVariantClear.Addr(), uintptr(unsafe.Pointer(&retVar)))
			retVal := uint32(retVar.val)
			// ReturnValue 0 = success, 1 = success (reboot required).
			if retVal != 0 && retVal != 1 {
				return fmt.Errorf("SetTcpipNetbios(%d) returned %d", option, retVal)
			}
		}
	}
	return nil
}

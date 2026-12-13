// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/atomicfile"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/syncs"
	"tailscale.com/types/logger"
	"tailscale.com/util/backoff"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/syspolicy/policyclient"
	"tailscale.com/util/syspolicy/ptype"
	"tailscale.com/util/winutil"
	"tailscale.com/util/winutil/gp"
)

const (
	versionKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

	legacyHostsHeader = "# TailscaleHostsSectionStart"
	legacyHostsFooter = "# TailscaleHostsSectionEnd"
)

var configureWSL = envknob.RegisterBool("TS_DEBUG_CONFIGURE_WSL")

type windowsManager struct {
	logf       logger.Logf
	guid       string
	ifGUID     windows.GUID
	ifLUID     winipcfg.LUID
	knobs      *controlknobs.Knobs // or nil
	nrptDB     *nrptRuleDatabase
	searchList *searchListManager
	wslManager *wslManager
	polc       policyclient.Client
	doV4       bool
	doV6       bool
	doNetBIOS  bool

	eventClient              *eventbus.Client // or nil when bus == nil
	gpWatcher                *gp.ChangeWatcher
	unregisterPolicyChangeCb func() // called when the manager is closing

	hostsCleanupCancel context.CancelFunc

	opMu            syncs.Mutex // serializes SetDNS and Close teardown
	mu              syncs.Mutex
	closing         bool
	netBIOSDisabled bool
}

// NewOSConfigurator creates a new OS configurator.
//
// The health tracker, eventbus and the knobs may be nil.
func NewOSConfigurator(logf logger.Logf, health *health.Tracker, bus *eventbus.Bus, polc policyclient.Client, knobs *controlknobs.Knobs, interfaceName string) (OSConfigurator, error) {
	if polc == nil {
		panic("nil policyclient.Client")
	}
	ret := &windowsManager{
		logf:       logf,
		guid:       interfaceName,
		knobs:      knobs,
		polc:       polc,
		wslManager: newWSLManager(logf, health),
	}

	if err := ret.checkInterfaces(); err != nil {
		return nil, err
	}

	ret.searchList = newSearchListManager(logf, health, ret.guid, ret.ifLUID)
	if err := ret.searchList.Recover(); err != nil {
		logf("searchlist startup recovery: %v", err) // non-fatal
	}

	if isWindows10OrBetter() {
		ret.nrptDB = newNRPTRuleDatabase(logf)
	}

	if bus != nil {
		ret.eventClient = bus.Client("dns.windowsManager")
		eventbus.SubscribeFunc(ret.eventClient, ret.onNetMonChange)
	}

	if w, err := gp.NewChangeWatcher(gp.MachinePolicy, ret.onGPChange); err != nil {
		logf("error starting Group Policy watcher for SearchList: %v", err) // non-fatal
	} else {
		ret.gpWatcher = w
	}

	var err error
	if ret.unregisterPolicyChangeCb, err = polc.RegisterChangeCallback("", ret.sysPolicyChanged); err != nil {
		logf("error registering policy change callback: %v", err) // non-fatal
	}

	// Best-effort one-time cleanup of any legacy Tailscale section left in
	// C:\Windows\System32\drivers\etc\hosts by older Tailscale versions.
	// Runs asynchronously so large user hosts files never stall startup or SetDNS.
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), hostsRetryMaxWait)
	ret.hostsCleanupCancel = cleanupCancel
	go ret.cleanupLegacyHostsFile(cleanupCtx, cleanupCancel)

	go func() {
		// Log WSL status once at startup.
		if distros, err := wslDistros(); err != nil {
			logf("WSL: could not list distributions: %v", err)
		} else {
			logf("WSL: found %d distributions", len(distros))
		}
	}()

	return ret, nil
}

func (m *windowsManager) onNetMonChange(_ netmon.ChangeDelta) {
	changed, err := m.searchList.Sync()
	if err != nil {
		m.logf("searchlist sync on network change: %v", err)
		return
	}
	if changed {
		Flush()
	}
}

func (m *windowsManager) onGPChange() {
	changed, err := m.searchList.Sync()
	if err != nil {
		m.logf("searchlist sync on Group Policy change: %v", err)
		return
	}
	if changed {
		Flush()
	}
}

func (m *windowsManager) checkInterfaces() error {
	guid, err := windows.GUIDFromString(m.guid)
	if err != nil {
		return err
	}
	m.ifGUID = guid

	luid, err := winipcfg.LUIDFromGUID(&guid)
	if err != nil {
		return err
	}
	m.ifLUID = luid

	_, err = luid.IPInterface(windows.AF_INET)
	if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("getting AF_INET interface: %w", err)
	}
	m.doV4 = err == nil

	_, err = luid.IPInterface(windows.AF_INET6)
	if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("getting AF_INET6 interface: %w", err)
	}
	m.doV6 = err == nil

	if !m.doV4 && !m.doV6 {
		return errors.New("no IP interfaces available for dns configuration")
	}

	// NetBIOS over TCP/IP (NetBT) binds to IPv4 interfaces.
	// GetIpInterfaceEntry only accepts AF_INET/AF_INET6 (passing AF_NETBIOS
	// always returns ERROR_INVALID_PARAMETER), so enable NetBT disablement
	// whenever IPv4 is active on the adapter.
	m.doNetBIOS = m.doV4
	return nil
}

func (m *windowsManager) openInterfaceKey(pfx winutil.RegistryPathPrefix) (registry.Key, error) {
	path := pfx.WithSuffix(m.guid)
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, string(path), registry.SET_VALUE)
	if err != nil {
		return 0, fmt.Errorf("opening %s: %w", path, err)
	}
	return key, nil
}

func (m *windowsManager) muteKeyNotFoundIfClosing(err error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closing || (!errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) && !errors.Is(err, windows.ERROR_NOT_FOUND)) {
		return err
	}

	return nil
}

func delValue(key registry.Key, name string) error {
	if err := key.DeleteValue(name); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}

// setSplitDNS configures one or more NRPT (Name Resolution Policy Table) rules
// to resolve queries for domains using resolvers, rather than the
// system's "primary" resolver.
//
// If no resolvers are provided, the Tailscale NRPT rules are deleted.
func (m *windowsManager) setSplitDNS(resolvers []netip.Addr, domains []dnsname.FQDN) error {
	if m.nrptDB == nil {
		if len(resolvers) == 0 {
			// Just a no-op in this case.
			return nil
		}
		return fmt.Errorf("Split DNS unsupported on this Windows version")
	}

	defer m.nrptDB.NotifyPolicyChanged()
	if len(resolvers) == 0 {
		return m.nrptDB.DelAllRuleKeys()
	}

	servers := make([]string, 0, len(resolvers))
	for _, resolver := range resolvers {
		servers = append(servers, resolver.String())
	}

	return m.nrptDB.WriteSplitDNSConfig(servers, domains)
}

// removeLegacyTailscaleHostsSection removes any legacy
// "# TailscaleHostsSectionStart" .. "# TailscaleHostsSectionEnd" block written
// by older Tailscale versions. It returns nil if no legacy section is present
// so callers do not rewrite the hosts file unnecessarily.
func removeLegacyTailscaleHostsSection(prevHostsFile []byte) []byte {
	if !bytes.Contains(prevHostsFile, []byte(legacyHostsHeader)) {
		return nil
	}

	var out bytes.Buffer
	out.Grow(len(prevHostsFile))
	var found bool
	var inSection bool

	rest := prevHostsFile
	for len(rest) > 0 {
		var rawLine []byte
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			rawLine = rest[:idx+1]
			rest = rest[idx+1:]
		} else {
			rawLine = rest
			rest = nil
		}

		trimmed := string(bytes.TrimSpace(rawLine))
		if trimmed == legacyHostsHeader {
			found = true
			inSection = true
			continue
		}
		if inSection {
			if trimmed == legacyHostsFooter {
				inSection = false
			}
			continue
		}
		out.Write(rawLine)
	}

	if !found || inSection {
		return nil
	}
	if out.Len() == 0 {
		return []byte{}
	}
	return out.Bytes()
}

const (
	hostsRetryInitialWait = 250 * time.Millisecond
	hostsRetryMaxWait     = 30 * time.Second // in total
)

// cleanupLegacyHostsFile performs a one-time best-effort removal of any legacy
// Tailscale section in C:\Windows\System32\drivers\etc\hosts. If no legacy
// section exists, the file is never written.
func (m *windowsManager) cleanupLegacyHostsFile(ctx context.Context, cancel context.CancelFunc) {
	defer cancel()
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		m.logf("legacy hosts cleanup: GetSystemDirectory: %v", err)
		return
	}
	driversDir := filepath.Join(systemDir, "drivers")
	hostsFile := filepath.Join(driversDir, "etc", "hosts")
	tmpFile := filepath.Join(driversDir, "tailscale-hosts.tmp")

	bo := backoff.NewBackoff("legacy-hosts-cleanup", m.logf, hostsRetryMaxWait,
		backoff.WithInitialBackoff(hostsRetryInitialWait))
	for ctx.Err() == nil {
		cleaned, err := cleanupLegacyHostsFileAt(hostsFile, tmpFile)
		if err == nil {
			if cleaned {
				m.logf("removed legacy Tailscale section from hosts file")
			}
			return
		}
		m.logf("legacy hosts cleanup failed: %v", err)
		bo.BackOff(ctx, err)
	}
}

func cleanupLegacyHostsFileAt(hostsFile, tmpFile string) (cleaned bool, err error) {
	b, err := os.ReadFile(hostsFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	outB := removeLegacyTailscaleHostsSection(b)
	if outB == nil {
		return false, nil
	}

	// Stage the new file outside of the etc directory, where creating
	// and removing a temporary file would make the DNS Client service
	// (Dnscache) reload the hosts file. It must be on the same volume
	// as the hosts file to replace it.
	defer os.Remove(tmpFile) // no-op if the file is renamed
	f, err := os.Create(tmpFile)
	if err != nil {
		return false, err
	}
	_, err = f.Write(outB)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return false, err
	}
	if err := atomicfile.Rename(tmpFile, hostsFile); err != nil {
		return false, err
	}
	return true, nil
}

// setInterfaceDNS sets the given resolvers on the Tailscale interface, disables
// LLMNR, and clears any per-interface SearchList and Domain values (search
// domains are managed globally by searchListManager).
func (m *windowsManager) setInterfaceDNS(resolvers []netip.Addr) error {
	var ipsv4 []string
	var ipsv6 []string

	for _, ip := range resolvers {
		if ip.Is4() {
			ipsv4 = append(ipsv4, ip.String())
		} else {
			ipsv6 = append(ipsv6, ip.String())
		}
	}

	if hasInterfaceDnsSettingsAPI() {
		return m.setInterfaceDNSAPI(ipsv4, ipsv6)
	}
	if err := m.setInterfaceDNSRegistry(ipsv4, ipsv6); err != nil {
		return err
	}
	registerDNS()
	return nil
}

// setInterfaceDNSAPI configures interface DNS settings via iphlpapi!SetInterfaceDnsSettings
// (available on Windows 10 2004 / build 19041 and later).
func (m *windowsManager) setInterfaceDNSAPI(ipsv4, ipsv6 []string) error {
	empty16, err := windows.UTF16PtrFromString("")
	if err != nil {
		return err
	}

	if m.doV4 {
		ns4, err := windows.UTF16PtrFromString(strings.Join(ipsv4, ","))
		if err != nil {
			return err
		}
		settings := &dnsInterfaceSettings{
			Version:     dnsInterfaceSettingsVersion1,
			Flags:       dnsSettingNameServer | dnsSettingSearchList | dnsSettingDomain | dnsSettingEnableLLMNR,
			Domain:      empty16,
			NameServer:  ns4,
			SearchList:  empty16,
			EnableLLMNR: 0,
		}
		if err := setInterfaceDNSSettings(m.ifGUID, settings); err != nil {
			return m.muteKeyNotFoundIfClosing(fmt.Errorf("SetInterfaceDnsSettings(IPv4): %w", err))
		}
	}

	if m.doV6 {
		ns6, err := windows.UTF16PtrFromString(strings.Join(ipsv6, ","))
		if err != nil {
			return err
		}
		settings := &dnsInterfaceSettings{
			Version:     dnsInterfaceSettingsVersion1,
			Flags:       dnsSettingIPv6 | dnsSettingNameServer | dnsSettingSearchList | dnsSettingDomain | dnsSettingEnableLLMNR,
			Domain:      empty16,
			NameServer:  ns6,
			SearchList:  empty16,
			EnableLLMNR: 0,
		}
		if err := setInterfaceDNSSettings(m.ifGUID, settings); err != nil {
			return m.muteKeyNotFoundIfClosing(fmt.Errorf("SetInterfaceDnsSettings(IPv6): %w", err))
		}
	}

	return nil
}

// setInterfaceDNSRegistry configures interface DNS settings via legacy Tcpip/Tcpip6
// registry keys for Windows versions prior to Windows 10 2004 (e.g. Server 2019).
func (m *windowsManager) setInterfaceDNSRegistry(ipsv4, ipsv6 []string) error {
	if m.doV4 {
		key4, err := m.openInterfaceKey(winutil.IPv4TCPIPInterfacePrefix)
		if err != nil {
			return m.muteKeyNotFoundIfClosing(err)
		}
		defer key4.Close()

		if len(ipsv4) == 0 {
			if err := delValue(key4, "NameServer"); err != nil {
				return err
			}
		} else if err := key4.SetStringValue("NameServer", strings.Join(ipsv4, ",")); err != nil {
			return err
		}

		if err := delValue(key4, "SearchList"); err != nil {
			return err
		}
		if err := delValue(key4, "Domain"); err != nil {
			return err
		}

		// Disable LLMNR on the Tailscale interface. We don't do multicast, and we
		// certainly don't do LLMNR, so it's pointless to make Windows try it.
		if err := key4.SetDWordValue("EnableMulticast", 0); err != nil {
			return err
		}
	}

	if m.doV6 {
		key6, err := m.openInterfaceKey(winutil.IPv6TCPIPInterfacePrefix)
		if err != nil {
			return m.muteKeyNotFoundIfClosing(err)
		}
		defer key6.Close()

		if len(ipsv6) == 0 {
			if err := delValue(key6, "NameServer"); err != nil {
				return err
			}
		} else if err := key6.SetStringValue("NameServer", strings.Join(ipsv6, ",")); err != nil {
			return err
		}

		if err := delValue(key6, "SearchList"); err != nil {
			return err
		}
		if err := delValue(key6, "Domain"); err != nil {
			return err
		}

		// Disable LLMNR on the Tailscale interface.
		if err := key6.SetDWordValue("EnableMulticast", 0); err != nil {
			return err
		}
	}

	return nil
}

func (m *windowsManager) disableLocalDNSOverrideViaNRPT() bool {
	return m.knobs != nil && m.knobs.DisableLocalDNSOverrideViaNRPT.Load()
}

func (m *windowsManager) SetDNS(cfg OSConfig) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	closing := m.closing
	m.mu.Unlock()
	if closing {
		return nil
	}

	// Strict transition ordering:
	//   - Teardown (zero/empty config):
	//       Global SearchList -> Interface DNS -> NRPT -> async Flush()
	//   - Bring-up / update:
	//       (if SearchDomains empty: clear Global SearchList first) ->
	//       NRPT -> Interface DNS + NetBT -> Global SearchList -> async Flush()
	//
	// Ordering ensures that queries expanded by Global SearchList always have
	// NRPT routing and interface DNS + NetBT disablement already in place on
	// bring-up, and that SearchList expansion is removed before NRPT/interface
	// routing is torn down.
	isTeardown := cfg.IsZero() || (len(cfg.Nameservers) == 0 && len(cfg.SearchDomains) == 0 && len(cfg.MatchDomains) == 0)
	if isTeardown {
		slErr := m.searchList.Set(nil)
		ifErr := m.setInterfaceDNS(nil)
		nrptErr := m.setSplitDNS(nil, nil)
		Flush()
		return errors.Join(slErr, ifErr, nrptErr)
	}

	// Reconfigure DNS registration according to the [syspolicy.DNSRegistration]
	// policy setting.
	m.reconfigureDNSRegistration()

	// If search domains are being cleared while DNS stays active (for example,
	// MagicDNS disabled while Split DNS routes remain), tear down Global
	// SearchList before updating/removing NRPT rules.
	if len(cfg.SearchDomains) == 0 {
		if err := m.searchList.Set(nil); err != nil {
			return err
		}
	}

	// Step 1: NRPT.
	if len(cfg.MatchDomains) == 0 {
		var resolvers []netip.Addr
		var domains []dnsname.FQDN
		if !m.disableLocalDNSOverrideViaNRPT() && len(cfg.Nameservers) > 0 {
			// Create a default catch-all rule to make ourselves the actual primary resolver.
			// Without this rule, Windows 8.1 and newer devices issue parallel DNS requests to DNS servers
			// associated with all network adapters, even when "Override local DNS" is enabled and/or
			// a Mullvad exit node is being used, resulting in DNS leaks.
			resolvers = cfg.Nameservers
			domains = []dnsname.FQDN{"."}
		}
		if err := m.setSplitDNS(resolvers, domains); err != nil {
			return err
		}
	} else {
		if err := m.setSplitDNS(cfg.Nameservers, cfg.MatchDomains); err != nil {
			return err
		}
	}

	// Step 2: Interface DNS + NetBT (clearing per-interface SearchList/Domain).
	if err := m.disableNetBIOS(); err != nil {
		m.logf("disableNetBIOS error: %v\n", err)
	}
	if len(cfg.MatchDomains) == 0 {
		if err := m.setInterfaceDNS(cfg.Nameservers); err != nil {
			return err
		}
	} else {
		// Unset the resolver on the interface so we do not become the primary
		// resolver in split DNS mode; NRPT routes split queries to quad-100.
		if err := m.setInterfaceDNS(nil); err != nil {
			return err
		}
	}

	// Step 3: Global SearchList (active only when len(cfg.SearchDomains) > 0;
	// clearing was already done before Step 1).
	if len(cfg.SearchDomains) > 0 {
		if err := m.searchList.Set(cfg.SearchDomains); err != nil {
			return err
		}
	}

	// Step 4: Async coalesced DNS cache flush.
	Flush()

	// On initial setup of WSL, the restart caused by --shutdown is slow,
	// so we do it out-of-line.
	if configureWSL() {
		go func() {
			if err := m.wslManager.SetDNS(cfg); err != nil {
				m.logf("WSL SetDNS: %v", err) // continue
			} else {
				m.logf("WSL SetDNS: success")
			}
		}()
	}

	return nil
}

func (m *windowsManager) SupportsSplitDNS() bool {
	return m.nrptDB != nil
}

func (m *windowsManager) Close() error {
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil
	}
	m.closing = true
	m.mu.Unlock()

	if m.hostsCleanupCancel != nil {
		m.hostsCleanupCancel()
	}
	if m.eventClient != nil {
		m.eventClient.Close()
		m.eventClient = nil
	}
	if m.gpWatcher != nil {
		m.gpWatcher.Close()
		m.gpWatcher = nil
	}
	if m.unregisterPolicyChangeCb != nil {
		m.unregisterPolicyChangeCb()
	}

	// Serialize teardown with any in-flight SetDNS call so bring-up and
	// teardown steps cannot interleave. Keep m.nrptDB non-nil so concurrent
	// SupportsSplitDNS / setSplitDNS checks never race on the pointer field.
	m.opMu.Lock()
	defer m.opMu.Unlock()

	// Strict teardown ordering: Global SearchList -> Interface DNS -> NRPT -> Flush().
	slErr := m.searchList.Close()
	ifErr := m.setInterfaceDNS(nil)
	nrptErr := m.setSplitDNS(nil, nil)
	Flush()

	if m.nrptDB != nil {
		m.nrptDB.Close()
	}
	return errors.Join(slErr, ifErr, nrptErr)
}

// sysPolicyChanged is a callback triggered by [syspolicy] when it detects
// a change in one or more syspolicy settings.
func (m *windowsManager) sysPolicyChanged(policy policyclient.PolicyChange) {
	if policy.HasChanged(pkey.EnableDNSRegistration) {
		m.reconfigureDNSRegistration()
	}
}

// reconfigureDNSRegistration configures the DNS registration settings
// using the [syspolicy.DNSRegistration] policy setting, if it is set.
// If the policy is not configured, it disables DNS registration.
func (m *windowsManager) reconfigureDNSRegistration() {
	// Disable DNS registration by default (if the policy setting is not configured).
	// This is primarily for historical reasons and to avoid breaking existing
	// setups that rely on this behavior.
	enableDNSRegistration, err := m.polc.GetPreferenceOption(pkey.EnableDNSRegistration, ptype.NeverByPolicy)
	if err != nil {
		m.logf("error getting DNSRegistration policy setting: %v", err) // non-fatal; we'll use the default
	}

	if enableDNSRegistration.Show() {
		// "Show" reports whether the policy setting is configured as "user-decides".
		// The name is a bit unfortunate in this context, as we don't actually "show" anything.
		// Still, if the admin configured the policy as "user-decides", we shouldn't modify
		// the adapter's settings and should leave them up to the user (admin rights required)
		// or the system defaults.
		return
	}

	// Otherwise, if the policy setting is configured as "always" or "never",
	// we should configure the adapter accordingly.
	if err := m.configureDNSRegistration(enableDNSRegistration.IsAlways()); err != nil {
		m.logf("error configuring DNS registration: %v", err)
	}
}

// configureDNSRegistration sets the appropriate registry values to allow or prevent
// the Windows DHCP client from registering Tailscale IP addresses with DNS
// and sending dynamic updates for our interface to AD domain controllers.
func (m *windowsManager) configureDNSRegistration(enabled bool) error {
	prefixen := make([]winutil.RegistryPathPrefix, 0, 2)
	if m.doV4 {
		prefixen = append(prefixen, winutil.IPv4TCPIPInterfacePrefix)
	}
	if m.doV6 {
		prefixen = append(prefixen, winutil.IPv6TCPIPInterfacePrefix)
	}

	var (
		registrationEnabled            = uint32(0)
		disableDynamicUpdate           = uint32(1)
		maxNumberOfAddressesToRegister = uint32(0)
	)
	if enabled {
		registrationEnabled = 1
		disableDynamicUpdate = 0
		maxNumberOfAddressesToRegister = 1
	}

	for _, prefix := range prefixen {
		k, err := m.openInterfaceKey(prefix)
		if err != nil {
			return m.muteKeyNotFoundIfClosing(err)
		}
		defer k.Close()

		if err := k.SetDWordValue("RegistrationEnabled", registrationEnabled); err != nil {
			return err
		}
		if err := k.SetDWordValue("DisableDynamicUpdate", disableDynamicUpdate); err != nil {
			return err
		}
		if err := k.SetDWordValue("MaxNumberOfAddressesToRegister", maxNumberOfAddressesToRegister); err != nil {
			return err
		}
	}
	return nil
}

// getSingleDWORD opens the Registry Key in HKLM for the interface associated
// with the windowsManager and reads the DWORD value.
func (m *windowsManager) getSingleDWORD(prefix winutil.RegistryPathPrefix, value string) (uint64, error) {
	path := prefix.WithSuffix(m.guid)
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, string(path), registry.QUERY_VALUE)
	if err != nil {
		return 0, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(value)
	return v, err
}

// setSingleDWORD opens the Registry Key in HKLM for the interface associated
// with the windowsManager and sets the "keyPrefix\value" to data.
func (m *windowsManager) setSingleDWORD(prefix winutil.RegistryPathPrefix, value string, data uint32) error {
	k, err := m.openInterfaceKey(prefix)
	if err != nil {
		return m.muteKeyNotFoundIfClosing(err)
	}
	defer k.Close()
	return k.SetDWordValue(value, data)
}

// disableNetBIOS disables NetBIOS over TCP/IP on our interface both in the
// registry and live in netbt.sys to prevent Windows from sending NetBIOS name
// resolution requests on our TUN adapter (#1659). Writing NetbiosOptions=2 to
// the registry alone does not take effect for an already-bound adapter; calling
// disableNetBIOSLive triggers an immediate netbt.sys reload so short-name
// lookups do not hit the 2.3s NetBIOS timeout race.
//
// Further, LLMNR and NetBIOS are being deprecated anyway in favor of MDNS.
// https://techcommunity.microsoft.com/t5/networking-blog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/ba-p/3290816
func (m *windowsManager) disableNetBIOS() error {
	if !m.doNetBIOS {
		return nil
	}

	m.mu.Lock()
	closing := m.closing
	alreadyDisabled := m.netBIOSDisabled
	m.mu.Unlock()
	if closing {
		return nil
	}
	if alreadyDisabled {
		if v, err := m.getSingleDWORD(winutil.NetBTInterfacePrefix, "NetbiosOptions"); err == nil && v == 2 {
			return nil
		}
	}

	if err := m.setSingleDWORD(winutil.NetBTInterfacePrefix, "NetbiosOptions", 2); err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			// NetBT is not bound/installed for this adapter.
			return nil
		}
		return err
	}

	if err := disableNetBIOSLive(m.ifGUID); err != nil {
		// Non-fatal: the registry write succeeded as fallback; retry live
		// disablement on the next SetDNS call (e.g. if WMI is still starting).
		m.logf("disableNetBIOSLive(%s): %v", m.guid, err)
		return nil
	}

	m.mu.Lock()
	m.netBIOSDisabled = true
	m.mu.Unlock()
	return nil
}

func (m *windowsManager) GetBaseConfig() (OSConfig, error) {
	resolvers, err := m.getBasePrimaryResolver()
	if err != nil {
		return OSConfig{}, err
	}
	return OSConfig{
		Nameservers: resolvers,
		// Don't return any search domains here, because even Windows
		// 7 correctly handles blending search domains from multiple
		// sources, and any search domains we add here will get tacked
		// onto the Tailscale config unnecessarily.
	}, nil
}

// getBasePrimaryResolver returns a guess of the non-Tailscale primary
// resolver on the system.
// It's used on Windows 7 to emulate split DNS by trying to figure out
// what the "previous" primary resolver was. It might be wrong, or
// incomplete.
func (m *windowsManager) getBasePrimaryResolver() (resolvers []netip.Addr, err error) {
	tsGUID, err := windows.GUIDFromString(m.guid)
	if err != nil {
		return nil, err
	}
	tsLUID, err := winipcfg.LUIDFromGUID(&tsGUID)
	if err != nil {
		return nil, err
	}
	ifrows, err := winipcfg.GetIPInterfaceTable(windows.AF_INET)
	if err == windows.ERROR_NOT_FOUND {
		// IPv4 seems disabled, try to get interface metrics from IPv6 instead.
		ifrows, err = winipcfg.GetIPInterfaceTable(windows.AF_INET6)
	}
	if err != nil {
		return nil, err
	}

	type candidate struct {
		id     winipcfg.LUID
		metric uint32
	}
	var candidates []candidate
	for _, row := range ifrows {
		if !row.Connected {
			continue
		}
		if row.InterfaceLUID == tsLUID {
			continue
		}
		candidates = append(candidates, candidate{row.InterfaceLUID, row.Metric})
	}
	if len(candidates) == 0 {
		// No resolvers set outside of Tailscale.
		return nil, nil
	}

	sort.Slice(candidates, func(i, j int) bool { return candidates[i].metric < candidates[j].metric })

	for _, candidate := range candidates {
		ips, err := candidate.id.DNS()
		if err != nil {
			return nil, err
		}

	ipLoop:
		for _, ip := range ips {
			ip = ip.Unmap()
			// Skip IPv6 site-local resolvers. These are an ancient
			// and obsolete IPv6 RFC, which Windows still faithfully
			// implements. The net result is that some low-metric
			// interfaces can "have" DNS resolvers, but they're just
			// site-local resolver IPs that don't go anywhere. So, we
			// skip the site-local resolvers in order to find the
			// first interface that has real DNS servers configured.
			for _, sl := range siteLocalResolvers {
				if ip.WithZone("") == sl {
					continue ipLoop
				}
			}
			resolvers = append(resolvers, ip)
		}

		if len(resolvers) > 0 {
			// Found some resolvers, we're done.
			break
		}
	}

	return resolvers, nil
}

var siteLocalResolvers = []netip.Addr{
	netip.MustParseAddr("fec0:0:0:ffff::1"),
	netip.MustParseAddr("fec0:0:0:ffff::2"),
	netip.MustParseAddr("fec0:0:0:ffff::3"),
}

func isWindows10OrBetter() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, versionKey, registry.READ)
	if err != nil {
		// Fail safe, assume old Windows.
		return false
	}
	defer key.Close()
	// This key above only exists in Windows 10 and above. Its mere
	// presence is good enough.
	if _, _, err := key.GetIntegerValue("CurrentMajorVersionNumber"); err != nil {
		return false
	}
	return true
}

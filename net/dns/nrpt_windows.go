// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"tailscale.com/types/logger"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/set"
	"tailscale.com/util/winutil"
	"tailscale.com/util/winutil/gp"
)

const (
	nrptBaseLocal = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptBaseGP    = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

	// nrptTailscaleRegBase must match regBase in tailscale.com/util/winutil.
	nrptTailscaleRegBase = `SOFTWARE\Tailscale IPN`

	nrptOverrideDNS = 0x8 // bitmask value for "use the provided override DNS resolvers"

	// Apparently NRPT rules cannot handle > 50 domains.
	nrptMaxDomainsPerRule = 50

	// This is the legacy rule ID that previous versions used when we supported
	// only a single rule. Now that we support multiple rules are required, we
	// generate their GUIDs and store them under the Tailscale registry key.
	nrptSingleRuleID = `{5abe529b-675b-4486-8459-25a634dacc23}`

	// This is the name of the registry value we use to save Rule IDs under
	// the Tailscale registry key.
	nrptRuleIDValueName = `NRPTRuleIDs`

	// This is the name of the registry value the NRPT uses for storing a rule's version number.
	nrptRuleVersionName = `Version`

	// This is the name of the registry value the NRPT uses for storing a rule's list of domains.
	nrptRuleDomsName = `Name`

	// This is the name of the registry value the NRPT uses for storing a rule's list of DNS servers.
	nrptRuleServersName = `GenericDNSServers`

	// This is the name of the registry value the NRPT uses for storing a rule's flags.
	nrptRuleFlagsName = `ConfigOptions`
)

// nrptRuleDatabase encapsulates access to the Windows Name Resolution Policy
// Table (NRPT).
type nrptRuleDatabase struct {
	logf      logger.Logf
	watcher   *gp.ChangeWatcher
	closeOnce sync.Once
	mu        sync.Mutex // protects the fields below
	ruleIDs   []string
	isGPDirty bool
	writeAsGP bool
}

func newNRPTRuleDatabase(logf logger.Logf) *nrptRuleDatabase {
	ret := &nrptRuleDatabase{logf: logf}
	ret.loadRuleSubkeyNames()
	ret.detectWriteAsGP()
	ret.watchForGPChanges()
	// Best-effort: if our NRPT rule exists, try to delete it. Unlike
	// per-interface configuration, NRPT rules survive the unclean
	// termination of the Tailscale process, and depending on the
	// rule, it may prevent us from reaching login.tailscale.com to
	// boot up. The bootstrap resolver logic will save us, but it
	// slows down start-up a bunch.
	ret.DelAllRuleKeys()
	return ret
}

func (db *nrptRuleDatabase) loadRuleSubkeyNames() {
	// Use the legacy rule ID if none are specified in our registry key
	db.ruleIDs = winutil.GetRegStrings(nrptRuleIDValueName, []string{nrptSingleRuleID})
}

// detectWriteAsGP determines which registry path should be used for writing
// NRPT rules. If there are rules in the GP path that don't belong to us, then
// we should use the GP path. When detectWriteAsGP determines that the desired
// path has changed, it moves the NRPT policies as appropriate.
func (db *nrptRuleDatabase) detectWriteAsGP() {
	db.mu.Lock()
	defer db.mu.Unlock()

	writeAsGP := false
	var err error

	defer func() {
		if err != nil {
			return
		}
		prev := db.writeAsGP
		db.writeAsGP = writeAsGP
		db.logf("nrptRuleDatabase using group policy: %v, was %v\n", writeAsGP, prev)
		// When db.watcher == nil, prev != writeAsGP because we're initializing, not
		// because anything has changed. We do not invoke
		// db.updateGroupPoliciesLocked in that case.
		if db.watcher != nil && prev != writeAsGP {
			db.updateGroupPoliciesLocked(writeAsGP)
		}
	}()

	// Get a list of all the NRPT rules under the GP subkey.
	nrptKey, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptBaseGP, registry.READ)
	if err != nil {
		if err != registry.ErrNotExist {
			db.logf("Failed to open key %q with error: %v\n", nrptBaseGP, err)
		}
		// If this subkey does not exist then we definitely don't need to use the GP key.
		return
	}
	defer nrptKey.Close()

	gpSubkeyNames, err := nrptKey.ReadSubKeyNames(0)
	if err != nil {
		db.logf("Failed to list subkeys under %q with error: %v\n", nrptBaseGP, err)
		return
	}

	// Add *all* rules from the GP subkey into a set.
	gpSubkeyMap := make(set.Set[string], len(gpSubkeyNames))
	for _, gpSubkey := range gpSubkeyNames {
		gpSubkeyMap.Add(strings.ToUpper(gpSubkey))
	}

	// Remove *our* rules from the set.
	for _, ourRuleID := range db.ruleIDs {
		gpSubkeyMap.Delete(strings.ToUpper(ourRuleID))
	}

	// Any leftover rules do not belong to us. When group policy is being used
	// by something else, we must also use the GP path.
	writeAsGP = len(gpSubkeyMap) > 0
}

func regKeyHasNoValues(ki *registry.KeyInfo) bool {
	// Either the key has no values, or there is one value: an empty default value.
	return ki.ValueCount == 0 ||
		ki.ValueCount == 1 && ki.MaxValueNameLen == 0 && ki.MaxValueLen == 0
}

func isRegNotExist(err error) bool {
	return errors.Is(err, registry.ErrNotExist) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

// withRegTx runs fn inside a single KTM registry transaction so Dnscache never
// observes half-written NRPT rule keys (which triggers System Event 1023,
// "Name resolution policy table has been corrupted"; see #21874).
// If KTM is unavailable or CreateTransaction fails, fn is invoked with tx == 0
// to fall back to non-transacted registry operations.
func (db *nrptRuleDatabase) withRegTx(fn func(tx windows.Handle) error) error {
	if !hasRegTransactedAPI() {
		return fn(0)
	}
	tx, err := createRegTransaction()
	if err != nil {
		db.logf("KTM CreateTransaction failed (%v); falling back to non-transacted NRPT writes", err)
		return fn(0)
	}
	committed := false
	defer func() {
		if !committed {
			_ = rollbackRegTransaction(tx)
		}
		_ = windows.CloseHandle(tx)
	}()

	if err := fn(tx); err != nil {
		return err
	}
	if err := commitRegTransaction(tx); err != nil {
		return fmt.Errorf("committing NRPT registry transaction: %w", err)
	}
	committed = true
	return nil
}

func createRegKeyTx(root registry.Key, subKey string, access uint32, tx windows.Handle) (registry.Key, error) {
	if tx != 0 {
		return regCreateKeyTransacted(root, subKey, access, tx)
	}
	key, _, err := registry.CreateKey(root, subKey, access)
	return key, err
}

func openRegKeyTx(root registry.Key, subKey string, access uint32, tx windows.Handle) (registry.Key, error) {
	if tx != 0 {
		return regOpenKeyTransacted(root, subKey, access, tx)
	}
	return registry.OpenKey(root, subKey, access)
}

func deleteRegKeyTx(root registry.Key, subKey string, tx windows.Handle) error {
	if tx != 0 {
		return regDeleteKeyTransacted(root, subKey, tx)
	}
	return registry.DeleteKey(root, subKey)
}

func setNRPTRuleIDsRegTx(ruleIDs []string, tx windows.Handle) error {
	if tx == 0 {
		return winutil.SetRegStrings(nrptRuleIDValueName, ruleIDs)
	}
	key, err := regCreateKeyTransacted(registry.LOCAL_MACHINE, nrptTailscaleRegBase, registry.SET_VALUE, tx)
	if err != nil {
		return err
	}
	err = key.SetStringsValue(nrptRuleIDValueName, ruleIDs)
	key.Close()
	return err
}

func deleteNRPTRuleIDsRegTx(tx windows.Handle) error {
	if tx == 0 {
		return winutil.DeleteRegValue(nrptRuleIDValueName)
	}
	key, err := regOpenKeyTransacted(registry.LOCAL_MACHINE, nrptTailscaleRegBase, registry.SET_VALUE, tx)
	if isRegNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	err = key.DeleteValue(nrptRuleIDValueName)
	key.Close()
	if isRegNotExist(err) {
		return nil
	}
	return err
}

// DelAllRuleKeys removes any and all NRPT rules that are owned by Tailscale.
func (db *nrptRuleDatabase) DelAllRuleKeys() error {
	db.mu.Lock()
	defer db.mu.Unlock()

	var gpDirty bool
	err := db.withRegTx(func(tx windows.Handle) error {
		var err error
		gpDirty, err = db.delRuleKeysTx(db.ruleIDs, true, tx)
		if err != nil {
			return err
		}
		if err := deleteNRPTRuleIDsRegTx(tx); err != nil {
			db.logf("Error deleting registry value %q: %v", nrptRuleIDValueName, err)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if gpDirty {
		db.isGPDirty = true
	}
	db.ruleIDs = nil
	return nil
}

// delRuleKeysTx removes the NRPT rules specified by nrptRuleIDs from the
// Windows registry (using transaction tx when non-zero). It attempts to remove
// the rules from both possible registry keys: the local key and the group
// policy key. When cleanupEmptyGP is true and the GP DnsPolicyConfig key is
// now empty, it deletes that subkey as well.
func (db *nrptRuleDatabase) delRuleKeysTx(nrptRuleIDs []string, cleanupEmptyGP bool, tx windows.Handle) (gpDirty bool, err error) {
	for _, rid := range nrptRuleIDs {
		keyNameLocal := nrptBaseLocal + `\` + rid
		if err := deleteRegKeyTx(registry.LOCAL_MACHINE, keyNameLocal, tx); err != nil && !isRegNotExist(err) {
			db.logf("Error deleting NRPT rule key %q: %v", keyNameLocal, err)
			return gpDirty, err
		}

		keyNameGP := nrptBaseGP + `\` + rid
		err := deleteRegKeyTx(registry.LOCAL_MACHINE, keyNameGP, tx)
		if err == nil {
			// If this deleted subkey existed under the GP key, we will need to notify.
			gpDirty = true
		} else if !isRegNotExist(err) {
			db.logf("Error deleting NRPT rule key %q: %v", keyNameGP, err)
			return gpDirty, err
		}
	}

	if !cleanupEmptyGP || (!gpDirty && !db.isGPDirty) {
		return gpDirty, nil
	}

	// If we've removed keys from the Group Policy subkey, and the DNSPolicyConfig
	// subkey is now empty, we need to remove that subkey.
	isEmpty, err := isPolicyConfigSubkeyEmptyTx(tx)
	if err != nil || !isEmpty {
		return gpDirty, err
	}

	if err := deleteRegKeyTx(registry.LOCAL_MACHINE, nrptBaseGP, tx); err != nil && !isRegNotExist(err) {
		return gpDirty, err
	}
	return gpDirty, nil
}

// isPolicyConfigSubkeyEmpty returns whether nrptBaseGP exists and does not
// contain any values or subkeys.
func isPolicyConfigSubkeyEmpty() (bool, error) {
	return isPolicyConfigSubkeyEmptyTx(0)
}

// isPolicyConfigSubkeyEmptyTx returns whether nrptBaseGP exists and does not
// contain any values or subkeys (seeing uncommitted changes in tx when non-zero).
func isPolicyConfigSubkeyEmptyTx(tx windows.Handle) (bool, error) {
	subKey, err := openRegKeyTx(registry.LOCAL_MACHINE, nrptBaseGP, registry.READ, tx)
	if err != nil {
		if isRegNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer subKey.Close()

	ki, err := subKey.Stat()
	if err != nil {
		return false, err
	}

	return regKeyHasNoValues(ki) && ki.SubKeyCount == 0, nil
}

func (db *nrptRuleDatabase) WriteSplitDNSConfig(servers []string, domains []dnsname.FQDN) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	// NRPT has an undocumented restriction that each rule may only be associated
	// with a maximum of 50 domains. If we are setting rules for more domains
	// than that, we need to split domains into chunks and write out a rule per chunk.
	domainRulesLen := (len(domains) + nrptMaxDomainsPerRule - 1) / nrptMaxDomainsPerRule
	db.loadRuleSubkeyNames()

	allRuleIDs := slices.Clone(db.ruleIDs)
	for len(allRuleIDs) < domainRulesLen {
		guid, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		allRuleIDs = append(allRuleIDs, guid.String())
	}

	ruleIDsToWrite := allRuleIDs[:domainRulesLen]
	ruleIDsToRemove := allRuleIDs[domainRulesLen:]
	cleanupEmptyGP := len(ruleIDsToWrite) == 0 || !db.writeAsGP

	var gpDirty bool
	err := db.withRegTx(func(tx windows.Handle) error {
		// Remove any surplus rules that are no longer needed.
		dirty, err := db.delRuleKeysTx(ruleIDsToRemove, cleanupEmptyGP, tx)
		if err != nil {
			return err
		}
		gpDirty = dirty

		// Persist the list of rule IDs to our Tailscale registry key so that
		// we know which rules are ours during subsequent modifications.
		if len(ruleIDsToWrite) == 0 {
			return deleteNRPTRuleIDsRegTx(tx)
		}
		if err := setNRPTRuleIDsRegTx(ruleIDsToWrite, tx); err != nil {
			return err
		}

		curRuleID := 0
		doms := make([]string, 0, nrptMaxDomainsPerRule)

		for _, domain := range domains {
			if len(doms) == nrptMaxDomainsPerRule {
				if err := db.writeNRPTRuleTx(ruleIDsToWrite[curRuleID], servers, doms, tx); err != nil {
					return err
				}
				curRuleID++
				doms = doms[:0]
			}

			// NRPT rules must have a leading dot, which is not usual for
			// DNS search paths.
			doms = append(doms, "."+domain.WithoutTrailingDot())
		}

		if len(doms) > 0 {
			if err := db.writeNRPTRuleTx(ruleIDsToWrite[curRuleID], servers, doms, tx); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return err
	}

	if len(ruleIDsToWrite) == 0 {
		db.ruleIDs = nil
		if gpDirty {
			db.isGPDirty = true
		}
	} else {
		db.ruleIDs = ruleIDsToWrite
		if db.writeAsGP || gpDirty {
			db.isGPDirty = true
		}
	}

	return nil
}

// NotifyPolicyChanged notifies the Windows group policy engine when policies have changed.
func (db *nrptRuleDatabase) NotifyPolicyChanged() {
	db.mu.Lock()
	defer db.mu.Unlock()

	db.notifyPolicyChangedLocked()
}

func (db *nrptRuleDatabase) notifyPolicyChangedLocked() {
	if !db.isGPDirty {
		return
	}

	db.logf("Calling NotifyMachinePolicyChange")
	if err := gp.NotifyMachinePolicyChange(); err != nil {
		db.logf("NotifyMachinePolicyChange failed: %v", err)
		return
	}

	db.isGPDirty = false
}

func (db *nrptRuleDatabase) writeNRPTRuleTx(ruleID string, servers, doms []string, tx windows.Handle) error {
	subKeys := []string{nrptBaseLocal, nrptBaseGP}
	if !db.writeAsGP {
		// We don't want to write to the GP key, so chop nrptBaseGP off of subKeys.
		subKeys = subKeys[:1]
	}

	serversStr := strings.Join(servers, ";")
	for _, subKeyBase := range subKeys {
		subKey := strings.Join([]string{subKeyBase, ruleID}, `\`)
		key, err := createRegKeyTx(registry.LOCAL_MACHINE, subKey, registry.SET_VALUE, tx)
		if err != nil {
			return fmt.Errorf("opening %q: %w", subKey, err)
		}
		err = writeNRPTValues(key, serversStr, doms)
		key.Close()
		if err != nil {
			return err
		}
	}

	return nil
}

func readNRPTValues(key registry.Key) (servers string, doms []string, err error) {
	doms, _, err = key.GetStringsValue(nrptRuleDomsName)
	if err != nil {
		return servers, doms, err
	}

	servers, _, err = key.GetStringValue(nrptRuleServersName)
	return servers, doms, err
}

func writeNRPTValues(key registry.Key, servers string, doms []string) error {
	if err := key.SetDWordValue(nrptRuleVersionName, 1); err != nil {
		return err
	}

	if err := key.SetStringsValue(nrptRuleDomsName, doms); err != nil {
		return err
	}

	if err := key.SetStringValue(nrptRuleServersName, servers); err != nil {
		return err
	}

	return key.SetDWordValue(nrptRuleFlagsName, nrptOverrideDNS)
}

func (db *nrptRuleDatabase) watchForGPChanges() {
	watchHandler := func() {
		db.logf("Received machine group policy change notification. Reconfiguring NRPT rule database.")
		db.detectWriteAsGP()
	}

	watcher, err := gp.NewChangeWatcher(gp.MachinePolicy, watchHandler)
	if err != nil {
		return
	}

	db.watcher = watcher
}

// updateGroupPoliciesLocked updates the NRPT group policy table depending on
// the value of writeAsGP. When writeAsGP is true, each NRPT rule is copied from
// the local NRPT table to the group policy NRPT table. When writeAsGP is false,
// we remove any Tailscale NRPT rules from the group policy table and, if no
// non-Tailscale rules remain, we also delete the entire DnsPolicyConfig subkey.
// db.mu must already be locked.
func (db *nrptRuleDatabase) updateGroupPoliciesLocked(writeAsGP bool) {
	// Since we're updating the group policy NRPT table, we need
	// to notify once this updateGroupPoliciesLocked is done.
	defer db.notifyPolicyChangedLocked()

	var gpDirty bool
	err := db.withRegTx(func(tx windows.Handle) error {
		for _, id := range db.ruleIDs {
			if writeAsGP {
				if err := copyNRPTRuleTx(id, tx); err != nil {
					return fmt.Errorf("copyNRPTRule(%q): %w", id, err)
				}
			} else {
				subKeyFrom := strings.Join([]string{nrptBaseGP, id}, `\`)
				if err := deleteRegKeyTx(registry.LOCAL_MACHINE, subKeyFrom, tx); err != nil && !isRegNotExist(err) {
					return fmt.Errorf("DeleteKey for rule %q: %w", id, err)
				}
			}
			gpDirty = true
		}

		if writeAsGP {
			return nil
		}

		// Now that we have removed our rules from group policy subkey, it should
		// now be empty. Let's verify that.
		isEmpty, err := isPolicyConfigSubkeyEmptyTx(tx)
		if err != nil {
			return fmt.Errorf("isPolicyConfigSubkeyEmpty: %w", err)
		}
		if !isEmpty {
			db.logf("updateGroupPoliciesLocked: policy config subkey should be empty, but isn't!")
			return nil
		}

		// Delete the subkey itself. Group policy will continue to override local
		// settings unless we do so.
		if err := deleteRegKeyTx(registry.LOCAL_MACHINE, nrptBaseGP, tx); err != nil && !isRegNotExist(err) {
			return fmt.Errorf("DeleteKey(%q): %w", nrptBaseGP, err)
		}
		gpDirty = true
		return nil
	})
	if err != nil {
		db.logf("updateGroupPoliciesLocked: %v", err)
		return
	}
	if gpDirty {
		db.isGPDirty = true
	}
}

func copyNRPTRuleTx(ruleID string, tx windows.Handle) error {
	subKeyFrom := strings.Join([]string{nrptBaseLocal, ruleID}, `\`)
	subKeyTo := strings.Join([]string{nrptBaseGP, ruleID}, `\`)

	fromKey, err := openRegKeyTx(registry.LOCAL_MACHINE, subKeyFrom, registry.QUERY_VALUE, tx)
	if err != nil {
		return err
	}
	servers, doms, err := readNRPTValues(fromKey)
	fromKey.Close()
	if err != nil {
		return err
	}

	toKey, err := createRegKeyTx(registry.LOCAL_MACHINE, subKeyTo, registry.WRITE, tx)
	if err != nil {
		return err
	}
	err = writeNRPTValues(toKey, servers, doms)
	toKey.Close()
	return err
}

func (db *nrptRuleDatabase) Close() error {
	var err error
	db.closeOnce.Do(func() {
		if db.watcher != nil {
			err = db.watcher.Close()
		}
	})
	return err
}

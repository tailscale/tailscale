// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/peterbourgon/ff/v3/ffcli"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
)

var dnsRecordsCmd = &ffcli.Command{
	Name:       "records",
	ShortUsage: "tailscale dns records <list|add|remove>",
	ShortHelp:  "Manage local custom DNS records in MagicDNS",
	LongHelp: strings.TrimSpace(`
The 'tailscale dns records' subcommand manages local, user-configured DNS
records that are added to MagicDNS in addition to records provided by the
control plane.

Records are A or AAAA records mapping a fully qualified domain name to an IP
address. They require MagicDNS (Accept DNS) to be enabled to be resolvable.
The name may end with or without a trailing dot.

This addresses https://github.com/tailscale/tailscale/issues/1543.
`),
	UsageFunc: usageFuncNoDefaultValues,
	Subcommands: []*ffcli.Command{
		dnsRecordsListCmd,
		dnsRecordsAddCmd,
		dnsRecordsRemoveCmd,
	},
}

var dnsRecordsListArgs struct {
	json bool
}

var dnsRecordsListCmd = &ffcli.Command{
	Name:       "list",
	ShortUsage: "tailscale dns records list [--json]",
	ShortHelp:  "List local custom DNS records",
	FlagSet: (func() *flag.FlagSet {
		fs := newFlagSet("records-list")
		fs.BoolVar(&dnsRecordsListArgs.json, "json", false, "output in JSON format")
		return fs
	})(),
	Exec: func(ctx context.Context, args []string) error {
		prefs, err := localClient.GetPrefs(ctx)
		if err != nil {
			return err
		}
		recs := append([]tailcfg.DNSRecord(nil), prefs.ExtraDNSRecords...)
		sortDNSRecords(recs)
		if dnsRecordsListArgs.json {
			b, _ := json.MarshalIndent(recs, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		if len(recs) == 0 {
			fmt.Println("No local custom DNS records. Add one with 'tailscale dns records add'.")
			return nil
		}
		w := tabwriter.NewWriter(Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tTYPE\tVALUE")
		for _, r := range recs {
			fmt.Fprintf(w, "%s\t%s\t%s\n", strings.TrimSuffix(r.Name, "."), recordType(r), r.Value)
		}
		return w.Flush()
	},
}

var dnsRecordsAddCmd = &ffcli.Command{
	Name:       "add",
	ShortUsage: "tailscale dns records add <name> <ip>",
	ShortHelp:  "Add a local custom DNS record",
	LongHelp: strings.TrimSpace(`
Adds a local custom DNS record mapping <name> to <ip>.

The IP address family selects the record type: IPv4 becomes an A record and
IPv6 becomes an AAAA record. A name may map to multiple addresses by adding it
more than once.
`),
	Exec: func(ctx context.Context, args []string) error {
		if len(args) != 2 {
			return errors.New("usage: tailscale dns records add <name> <ip>")
		}
		name, err := normalizeRecordName(args[0])
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(args[1])
		if err != nil {
			return fmt.Errorf("invalid IP address %q: %w", args[1], err)
		}
		rec := tailcfg.DNSRecord{Name: name, Value: ip.String()}

		prefs, err := localClient.GetPrefs(ctx)
		if err != nil {
			return err
		}
		recs := append([]tailcfg.DNSRecord(nil), prefs.ExtraDNSRecords...)
		// De-duplicate identical records.
		if !slices.Contains(recs, rec) {
			recs = append(recs, rec)
		}
		sortDNSRecords(recs)
		return setExtraDNSRecords(ctx, recs)
	},
}

var dnsRecordsRemoveCmd = &ffcli.Command{
	Name:       "remove",
	ShortUsage: "tailscale dns records remove <name> [ip]",
	ShortHelp:  "Remove local custom DNS records by name (optionally only a specific IP)",
	Exec: func(ctx context.Context, args []string) error {
		if len(args) < 1 || len(args) > 2 {
			return errors.New("usage: tailscale dns records remove <name> [ip]")
		}
		name, err := normalizeRecordName(args[0])
		if err != nil {
			return err
		}
		var ipFilter string
		if len(args) == 2 {
			ip, err := netip.ParseAddr(args[1])
			if err != nil {
				return fmt.Errorf("invalid IP address %q: %w", args[1], err)
			}
			ipFilter = ip.String()
		}

		prefs, err := localClient.GetPrefs(ctx)
		if err != nil {
			return err
		}
		nameKey := canonicalName(name)
		var recs []tailcfg.DNSRecord
		removed := 0
		for _, r := range prefs.ExtraDNSRecords {
			if canonicalName(r.Name) == nameKey && (ipFilter == "" || r.Value == ipFilter) {
				removed++
				continue
			}
			recs = append(recs, r)
		}
		if removed == 0 {
			return fmt.Errorf("no matching record for %q", strings.TrimSuffix(name, "."))
		}
		sortDNSRecords(recs)
		return setExtraDNSRecords(ctx, recs)
	},
}

func setExtraDNSRecords(ctx context.Context, recs []tailcfg.DNSRecord) error {
	_, err := localClient.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{ExtraDNSRecords: recs},
		ExtraDNSRecordsSet: true,
	})
	return err
}

func normalizeRecordName(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", errors.New("empty record name")
	}
	fqdn, err := dnsname.ToFQDN(s)
	if err != nil {
		return "", fmt.Errorf("invalid DNS name %q: %w", s, err)
	}
	name := fqdn.WithTrailingDot()
	if name == "." {
		return "", fmt.Errorf("invalid DNS name %q: root zone is not a valid record name", s)
	}
	return name, nil
}

func canonicalName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func recordType(r tailcfg.DNSRecord) string {
	if r.Type != "" {
		return r.Type
	}
	if ip, err := netip.ParseAddr(r.Value); err == nil && ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func sortDNSRecords(recs []tailcfg.DNSRecord) {
	slices.SortFunc(recs, func(a, b tailcfg.DNSRecord) int {
		if c := strings.Compare(canonicalName(a.Name), canonicalName(b.Name)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Value, b.Value); c != 0 {
			return c
		}
		return cmp.Compare(a.Type, b.Type)
	})
}

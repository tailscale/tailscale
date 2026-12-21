// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package resolvconffile

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"tailscale.com/util/dnsname"
)

func TestParse(t *testing.T) {
	tests := []struct {
		in      string
		want    *Config
		wantErr bool
	}{
		{in: `nameserver 192.168.0.100`,
			want: &Config{
				Nameservers: []netip.Addr{
					netip.MustParseAddr("192.168.0.100"),
				},
			},
		},
		{in: `nameserver 192.168.0.100 # comment`,
			want: &Config{
				Nameservers: []netip.Addr{
					netip.MustParseAddr("192.168.0.100"),
				},
			},
		},
		{in: `nameserver 192.168.0.100#`,
			want: &Config{
				Nameservers: []netip.Addr{
					netip.MustParseAddr("192.168.0.100"),
				},
			},
		},
		{in: `nameserver #192.168.0.100`, wantErr: true},
		{in: `nameserver`, wantErr: true},
		{in: `# nameserver 192.168.0.100`, want: &Config{}},
		{in: `nameserver192.168.0.100`, wantErr: true},

		{in: `search tailscale.com`,
			want: &Config{
				SearchDomains: []dnsname.FQDN{"tailscale.com."},
			},
		},
		{in: `search tailscale.com # comment`,
			want: &Config{
				SearchDomains: []dnsname.FQDN{"tailscale.com."},
			},
		},
		{in: `searchtailscale.com`, wantErr: true},
		{in: `search`, wantErr: true},

		// "domain" is a one-element search list, and the last of any
		// "domain" and "search" lines wins.
		{in: "nameserver 192.168.0.100\ndomain corp.example\n",
			want: &Config{
				Nameservers: []netip.Addr{
					netip.MustParseAddr("192.168.0.100"),
				},
				SearchDomains: []dnsname.FQDN{"corp.example."},
			},
		},
		{in: "domain\tcorp.example # comment",
			want: &Config{
				SearchDomains: []dnsname.FQDN{"corp.example."},
			},
		},
		{in: "domain a.example\nsearch b.example c.example\n",
			want: &Config{
				SearchDomains: []dnsname.FQDN{"b.example.", "c.example."},
			},
		},
		{in: "search b.example c.example\ndomain a.example\n",
			want: &Config{
				SearchDomains: []dnsname.FQDN{"a.example."},
			},
		},
		{in: "search a.example\nsearch b.example\n",
			want: &Config{
				SearchDomains: []dnsname.FQDN{"b.example."},
			},
		},
		{in: `domain`, want: &Config{}},
		{in: `domainname corp.example`, want: &Config{}},
		{in: "search a.example\ndomain bad..example\n",
			want: &Config{
				SearchDomains: []dnsname.FQDN{"a.example."},
			},
		},

		// Issue 6875: there can be multiple search domains, and even if they're
		// over 253 bytes long total.
		{
			in: "search search-01.example search-02.example search-03.example search-04.example search-05.example search-06.example search-07.example search-08.example search-09.example search-10.example search-11.example search-12.example search-13.example search-14.example search-15.example\n",
			want: &Config{
				SearchDomains: []dnsname.FQDN{
					"search-01.example.",
					"search-02.example.",
					"search-03.example.",
					"search-04.example.",
					"search-05.example.",
					"search-06.example.",
					"search-07.example.",
					"search-08.example.",
					"search-09.example.",
					"search-10.example.",
					"search-11.example.",
					"search-12.example.",
					"search-13.example.",
					"search-14.example.",
					"search-15.example.",
				},
			},
		},
	}

	for _, tt := range tests {
		cfg, err := Parse(strings.NewReader(tt.in))
		if tt.wantErr {
			if err != nil {
				continue
			}
			t.Errorf("missing error for %q", tt.in)
			continue
		}
		if err != nil {
			t.Errorf("unexpected error for %q: %v", tt.in, err)
			continue
		}
		if !reflect.DeepEqual(cfg, tt.want) {
			t.Errorf("got: %v\nwant: %v\n", cfg, tt.want)
		}
	}
}

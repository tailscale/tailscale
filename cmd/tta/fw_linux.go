// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func init() {
	addFirewall = addFirewallLinux
	addFirewallV6 = addFirewallV6Linux
	blockInboundUDP = blockInboundUDPLinux
	blockOutboundUDPRaw = blockOutboundUDPRawLinux
}

func addFirewallLinux() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}

	// Create a new table
	table := &nftables.Table{
		Family: nftables.TableFamilyIPv4, // TableFamilyINet doesn't work (why?. oh well.)
		Name:   "filter",
	}
	c.AddTable(table)

	// Create a new chain for incoming traffic
	inputChain := &nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   new(nftables.ChainPolicyDrop),
	}
	c.AddChain(inputChain)

	// Allow traffic from the loopback interface
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte("lo"),
			},
			&expr.Verdict{
				Kind: expr.VerdictAccept,
			},
		},
	})

	// Accept established and related connections
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Ct{
				Register: 1,
				Key:      expr.CtKeySTATE,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binary.NativeEndian.AppendUint32(nil, 0x06), // CT_STATE_BIT_ESTABLISHED | CT_STATE_BIT_RELATED
				Xor:            binary.NativeEndian.AppendUint32(nil, 0),
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     binary.NativeEndian.AppendUint32(nil, 0x00),
			},
			&expr.Verdict{
				Kind: expr.VerdictAccept,
			},
		},
	})

	// Allow TCP packets in that don't have the SYN bit set, even if they're not
	// ESTABLISHED or RELATED. This is because the test suite gets TCP
	// connections up & idle (for HTTP) before it conditionally installs these
	// firewall rules. But because conntrack wasn't previously active, existing
	// TCP flows aren't ESTABLISHED and get dropped. So this rule allows
	// previously established TCP connections that predates the firewall rules
	// to continue working, as they don't have conntrack state.
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{0x06}, // TCP
			},
			&expr.Payload{ // get TCP flags
				DestRegister: 1,
				Base:         2,
				Offset:       13, // flags
				Len:          1,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            1,
				Mask:           []byte{2}, // TCP_SYN
				Xor:            []byte{0},
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     []byte{2}, // TCP_SYN
			},
			&expr.Verdict{
				Kind: expr.VerdictAccept,
			},
		},
	})

	return c.Flush()
}

// addFirewallV6Linux installs an IPv6 stateful host firewall (ct state
// established,related accept; drop unsolicited inbound) analogous to
// addFirewallLinux. ICMPv6 Neighbor Discovery / Router Advertisements are
// permitted so SLAAC and L2 resolution continue to function.
func addFirewallV6Linux() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}

	table := &nftables.Table{
		Family: nftables.TableFamilyIPv6,
		Name:   "filter6",
	}
	c.AddTable(table)

	inputChain := &nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   new(nftables.ChainPolicyDrop),
	}
	c.AddChain(inputChain)

	// Allow loopback.
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte("lo"),
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Allow ICMPv6 (for Router Advertisements and Neighbor Discovery).
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{unix.IPPROTO_ICMPV6},
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Accept established and related connections.
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Ct{
				Register: 1,
				Key:      expr.CtKeySTATE,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binary.NativeEndian.AppendUint32(nil, 0x06), // CT_STATE_BIT_ESTABLISHED | CT_STATE_BIT_RELATED
				Xor:            binary.NativeEndian.AppendUint32(nil, 0),
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     binary.NativeEndian.AppendUint32(nil, 0x00),
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Allow non-SYN TCP packets so already-open test-driver connections survive.
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{unix.IPPROTO_TCP},
			},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       13, // TCP flags
				Len:          1,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            1,
				Mask:           []byte{2}, // TCP_SYN
				Xor:            []byte{0},
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     []byte{2}, // TCP_SYN
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	return c.Flush()
}

// blockInboundUDPLinux installs an nftables input filter that engages
// nf_conntrack (via a ct state rule) and drops inbound UDP packets addressed to
// dropIP, while permitting inbound UDP to any other local address (e.g. a
// secondary IP on the same NIC) and permitting all outbound traffic.
func blockInboundUDPLinux(dropIP netip.Addr) error {
	if !dropIP.IsValid() {
		return fmt.Errorf("invalid IP")
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}

	var (
		fam       nftables.TableFamily
		tableName string
		dstOff    uint32
		dstLen    uint32
		dstBytes  []byte
	)
	if dropIP.Is4() {
		fam = nftables.TableFamilyIPv4
		tableName = "dropudp4"
		dstOff = 16 // IPv4 header dst offset
		dstLen = 4
		a := dropIP.As4()
		dstBytes = a[:]
	} else {
		fam = nftables.TableFamilyIPv6
		tableName = "dropudp6"
		dstOff = 24 // IPv6 header dst offset
		dstLen = 16
		a := dropIP.As16()
		dstBytes = a[:]
	}

	table := &nftables.Table{
		Family: fam,
		Name:   tableName,
	}
	c.AddTable(table)

	inputChain := &nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   new(nftables.ChainPolicyAccept),
	}
	c.AddChain(inputChain)

	// Reference ct state so Linux nf_conntrack is guaranteed active on this host.
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Ct{
				Register: 1,
				Key:      expr.CtKeySTATE,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binary.NativeEndian.AppendUint32(nil, 0x06), // CT_STATE_BIT_ESTABLISHED | CT_STATE_BIT_RELATED
				Xor:            binary.NativeEndian.AppendUint32(nil, 0),
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     binary.NativeEndian.AppendUint32(nil, 0x00),
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Drop inbound UDP addressed to dropIP.
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{unix.IPPROTO_UDP},
			},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       dstOff,
				Len:          dstLen,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     dstBytes,
			},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	return c.Flush()
}

// blockOutboundUDPRawLinux installs an nftables output chain at raw priority
// (before nf_conntrack) that drops outbound UDP packets addressed to dropIP so
// no conntrack pinhole is opened for dropIP.
func blockOutboundUDPRawLinux(dropIP netip.Addr) error {
	if !dropIP.IsValid() {
		return fmt.Errorf("invalid IP")
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}

	var (
		fam       nftables.TableFamily
		tableName string
		dstOff    uint32
		dstLen    uint32
		dstBytes  []byte
	)
	if dropIP.Is4() {
		fam = nftables.TableFamilyIPv4
		tableName = "dropudpout4"
		dstOff = 16 // IPv4 header dst offset
		dstLen = 4
		a := dropIP.As4()
		dstBytes = a[:]
	} else {
		fam = nftables.TableFamilyIPv6
		tableName = "dropudpout6"
		dstOff = 24 // IPv6 header dst offset
		dstLen = 16
		a := dropIP.As16()
		dstBytes = a[:]
	}

	table := &nftables.Table{
		Family: fam,
		Name:   tableName,
	}
	c.AddTable(table)

	outputChain := &nftables.Chain{
		Name:     "output",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRaw,
		Policy:   new(nftables.ChainPolicyAccept),
	}
	c.AddChain(outputChain)

	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: outputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{unix.IPPROTO_UDP},
			},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       dstOff,
				Len:          dstLen,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     dstBytes,
			},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	return c.Flush()
}

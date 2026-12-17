// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import (
	"log"
	"net/netip"
	"path"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"tailscale.com/envknob"
)

// avoidInterfaces is a comma-separated list of glob patterns matching
// interface names to exclude when gathering endpoints and monitoring
// interface changes.
var avoidInterfaces = envknob.RegisterString("TS_AVOID_INTERFACES")

// onlyInterfaces is a comma-separated list of glob patterns specifying
// the only interface names Tailscale is allowed to consider when
// gathering endpoints and monitoring interface changes.
var onlyInterfaces = envknob.RegisterString("TS_ONLY_INTERFACES")

// avoidPrefix is a comma-separated list of IP prefixes (or single IP
// addresses) to exclude from use as endpoints.
var avoidPrefix = envknob.RegisterString("TS_AVOID_PREFIX")

type parsedPatterns struct {
	raw      string
	hasToken bool     // true if raw contained at least one non-empty comma-separated entry
	patterns []string // validated glob patterns
}

type parsedPrefixes struct {
	raw      string
	prefixes []netip.Prefix
}

var (
	avoidInterfacesCache atomic.Pointer[parsedPatterns]
	onlyInterfacesCache  atomic.Pointer[parsedPatterns]
	avoidPrefixCache     atomic.Pointer[parsedPrefixes]
)

func loadPatterns(envName, raw string, cache *atomic.Pointer[parsedPatterns]) *parsedPatterns {
	if raw == "" {
		return nil
	}
	if cur := cache.Load(); cur != nil && cur.raw == raw {
		return cur
	}
	p := parsePatternList(envName, raw)
	cache.Store(p)
	return p
}

func parsePatternList(envName, raw string) *parsedPatterns {
	p := &parsedPatterns{raw: raw}
	for entry := range strings.SplitSeq(raw, ",") {
		pat := strings.TrimSpace(entry)
		if pat == "" {
			continue
		}
		p.hasToken = true
		if err := validateInterfacePattern(pat); err != nil {
			log.Printf("netmon: ignoring invalid pattern %q in %s: %v", pat, envName, err)
			continue
		}
		p.patterns = append(p.patterns, pat)
	}
	return p
}

func loadPrefixes(envName, raw string, cache *atomic.Pointer[parsedPrefixes]) *parsedPrefixes {
	if raw == "" {
		return nil
	}
	if cur := cache.Load(); cur != nil && cur.raw == raw {
		return cur
	}
	p := parsePrefixList(envName, raw)
	cache.Store(p)
	return p
}

func parsePrefixList(envName, raw string) *parsedPrefixes {
	p := &parsedPrefixes{raw: raw}
	for entry := range strings.SplitSeq(raw, ",") {
		arg := strings.TrimSpace(entry)
		if arg == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(arg); err == nil {
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
			}
			p.prefixes = append(p.prefixes, pfx)
			continue
		}
		if ip, err := netip.ParseAddr(arg); err == nil {
			ip = ip.Unmap().WithZone("")
			p.prefixes = append(p.prefixes, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		log.Printf("netmon: ignoring invalid prefix or IP %q in %s", arg, envName)
	}
	return p
}

// IsAllowedInterface reports whether the interface name is permitted by the
// TS_ONLY_INTERFACES and TS_AVOID_INTERFACES environment knobs.
func IsAllowedInterface(name string) bool {
	if only := loadPatterns("TS_ONLY_INTERFACES", onlyInterfaces(), &onlyInterfacesCache); only != nil && only.hasToken {
		if !matchAnyPattern(name, only.patterns) {
			return false
		}
	}
	if avoid := loadPatterns("TS_AVOID_INTERFACES", avoidInterfaces(), &avoidInterfacesCache); avoid != nil {
		if matchAnyPattern(name, avoid.patterns) {
			return false
		}
	}
	return true
}

// IsAllowedAddress reports whether ip is permitted by the TS_AVOID_PREFIX
// environment knob.
func IsAllowedAddress(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	avoid := loadPrefixes("TS_AVOID_PREFIX", avoidPrefix(), &avoidPrefixCache)
	if avoid == nil || len(avoid.prefixes) == 0 {
		return true
	}
	ip = ip.Unmap().WithZone("")
	for _, pfx := range avoid.prefixes {
		if pfx.Contains(ip) {
			return false
		}
	}
	return true
}

func matchAnyPattern(name string, patterns []string) bool {
	for _, pat := range patterns {
		if matched, err := matchInterfacePattern(pat, name); err == nil && matched {
			return true
		}
	}
	return false
}

// validateInterfacePattern checks whether pattern has valid glob syntax.
func validateInterfacePattern(pattern string) error {
	_, err := matchInterfacePattern(pattern, "")
	return err
}

// matchInterfacePattern reports whether name matches the glob pattern.
// It supports '*', '?', character classes '[...]' (with '^' or '!' negation
// and 'a-z' ranges), and '\' escaping. Unlike path.Match, '/' is treated as
// an ordinary character so patterns match Windows friendly names and Plan 9
// interface names containing '/'.
func matchInterfacePattern(pattern, name string) (bool, error) {
	// Validate full pattern syntax first so malformed patterns always return
	// path.ErrBadPattern even when matching terminates early.
	if err := checkPatternSyntax(pattern); err != nil {
		return false, err
	}
	pi, ni := 0, 0
	starPI, starNI := -1, -1

	for ni < len(name) {
		if pi < len(pattern) {
			switch pattern[pi] {
			case '*':
				starPI = pi
				starNI = ni
				pi++
				continue
			case '?':
				_, w := utf8.DecodeRuneInString(name[ni:])
				pi++
				ni += w
				continue
			case '[':
				r, w := utf8.DecodeRuneInString(name[ni:])
				nextPI, matched, err := matchCharClass(pattern, pi, r)
				if err != nil {
					return false, err
				}
				if matched {
					pi = nextPI
					ni += w
					continue
				}
			case '\\':
				if pi+1 >= len(pattern) {
					return false, path.ErrBadPattern
				}
				pr, pw := utf8.DecodeRuneInString(pattern[pi+1:])
				nr, nw := utf8.DecodeRuneInString(name[ni:])
				if pr == nr {
					pi += 1 + pw
					ni += nw
					continue
				}
			default:
				pr, pw := utf8.DecodeRuneInString(pattern[pi:])
				nr, nw := utf8.DecodeRuneInString(name[ni:])
				if pr == nr {
					pi += pw
					ni += nw
					continue
				}
			}
		}
		if starPI != -1 {
			pi = starPI + 1
			_, w := utf8.DecodeRuneInString(name[starNI:])
			starNI += w
			ni = starNI
			continue
		}
		return false, nil
	}

	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern), nil
}

func checkPatternSyntax(pattern string) error {
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '\\':
			if i+1 >= len(pattern) {
				return path.ErrBadPattern
			}
			_, w := utf8.DecodeRuneInString(pattern[i+1:])
			i += 1 + w
		case '[':
			next, _, err := matchCharClass(pattern, i, 0)
			if err != nil {
				return err
			}
			i = next
		default:
			_, w := utf8.DecodeRuneInString(pattern[i:])
			i += w
		}
	}
	return nil
}

// matchCharClass parses a [...] class starting at pattern[start] == '[' and
// reports the index after the closing ']' and whether r matches the class.
func matchCharClass(pattern string, start int, r rune) (next int, matched bool, err error) {
	i := start + 1
	if i >= len(pattern) {
		return 0, false, path.ErrBadPattern
	}
	negated := false
	if pattern[i] == '^' || pattern[i] == '!' {
		negated = true
		i++
	}
	nrange := 0
	for {
		if i >= len(pattern) {
			return 0, false, path.ErrBadPattern
		}
		if pattern[i] == ']' && nrange > 0 {
			if negated {
				matched = !matched
			}
			return i + 1, matched, nil
		}
		lo, nextI, err := getEsc(pattern, i)
		if err != nil {
			return 0, false, err
		}
		hi := lo
		i = nextI
		if i < len(pattern) && pattern[i] == '-' {
			hi, nextI, err = getEsc(pattern, i+1)
			if err != nil {
				return 0, false, err
			}
			if hi < lo {
				return 0, false, path.ErrBadPattern
			}
			i = nextI
		}
		if lo <= r && r <= hi {
			matched = true
		}
		nrange++
	}
}

func getEsc(pattern string, i int) (r rune, next int, err error) {
	if i >= len(pattern) || pattern[i] == ']' {
		return 0, 0, path.ErrBadPattern
	}
	if pattern[i] == '\\' {
		i++
		if i >= len(pattern) {
			return 0, 0, path.ErrBadPattern
		}
	}
	r, w := utf8.DecodeRuneInString(pattern[i:])
	if r == utf8.RuneError && w == 1 {
		return 0, 0, path.ErrBadPattern
	}
	return r, i + w, nil
}

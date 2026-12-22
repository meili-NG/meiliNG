// Package egress checks destinations users register for Meiling to call,
// such as back-channel logout URIs, against the operator's egress rules.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// Rules are the allow or deny entries of an egress check: CIDRs, IP
// addresses, and host names, where *.example.com matches any subdomain.
type Rules struct {
	prefixes []netip.Prefix
	hosts    []string
}

// ParseRules parses entries, rejecting any that is neither a CIDR, an IP
// address, nor a host name.
func ParseRules(entries []string) (Rules, error) {
	var rules Rules
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			rules.prefixes = append(rules.prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			rules.prefixes = append(rules.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		host := normalizeHost(entry)
		if !validHostPattern(host) {
			return Rules{}, fmt.Errorf("%q is not a CIDR, IP address or host name", entry)
		}
		rules.hosts = append(rules.hosts, host)
	}
	return rules, nil
}

func validHostPattern(host string) bool {
	host = strings.TrimPrefix(host, "*.")
	if host == "" || strings.ContainsAny(host, "/:*@ ") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return false
		}
	}
	return true
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func (r Rules) matchesHost(host string) bool {
	for _, pattern := range r.hosts {
		if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
			if strings.HasSuffix(host, suffix) {
				return true
			}
		} else if host == pattern {
			return true
		}
	}
	return false
}

func (r Rules) matchesAddr(addr netip.Addr) bool {
	for _, prefix := range r.prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Checker decides whether Meiling may call a destination.
type Checker struct {
	// BlockPrivate rejects loopback, private, link-local, CGNAT and
	// unspecified addresses unless Allow lists them.
	BlockPrivate bool
	Allow        Rules
	Deny         Rules
	// LookupNetIP resolves host names; nil uses net.DefaultResolver.
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ErrDenied is wrapped by the errors Check returns for a destination the
// rules reject.
var ErrDenied = errors.New("destination not allowed")

// Check reports whether rawURL's host may be called. Deny wins over Allow;
// a host Allow names passes without resolving; otherwise each address the
// host resolves to must be allowed, or not private when BlockPrivate is set.
func (c *Checker) Check(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%w: %q has no host", ErrDenied, rawURL)
	}
	host := normalizeHost(u.Hostname())

	if c.Deny.matchesHost(host) {
		return fmt.Errorf("%w: %s is denied", ErrDenied, host)
	}

	addrs, err := c.resolve(ctx, host)
	if err != nil {
		if c.Allow.matchesHost(host) {
			return nil
		}
		return fmt.Errorf("%w: cannot resolve %s: %v", ErrDenied, host, err)
	}
	for _, addr := range addrs {
		if c.Deny.matchesAddr(addr) {
			return fmt.Errorf("%w: %s resolves to denied address %s", ErrDenied, host, addr)
		}
	}

	if c.Allow.matchesHost(host) {
		return nil
	}
	for _, addr := range addrs {
		if c.BlockPrivate && !c.Allow.matchesAddr(addr) && IsPrivate(addr) {
			return fmt.Errorf("%w: %s resolves to private address %s", ErrDenied, host, addr)
		}
	}
	return nil
}

func (c *Checker) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	lookup := c.LookupNetIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	addrs, err := lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no addresses")
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, nil
}

var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	sharedCGNAT = netip.MustParsePrefix("100.64.0.0/10")
)

// IsPrivate reports whether addr is not on the public internet: loopback,
// private (RFC 1918, IPv6 ULA), link-local (cloud metadata included), CGNAT,
// or unspecified.
func IsPrivate(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() ||
		thisNetwork.Contains(addr) || sharedCGNAT.Contains(addr)
}

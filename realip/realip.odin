/*
Client IP resolution behind reverse proxies.

Headers such as `X-Forwarded-For` are only consulted when the direct peer is a trusted proxy.
`X-Forwarded-For` is walked right to left, skipping trusted proxies; the first untrusted hop is
the client. Entries to the left of it are client-controlled and never used.

This package does not depend on `core:http/server`; see `pkgs:http/middleware.real_ip` for the
middleware wrapper.
*/
#+vet explicit-allocators
package realip

import "base:runtime"
import "core:net"
import "core:strings"

/*
Set of trusted proxy networks.

An empty set (the zero value) trusts loopback and private peers only (RFC 1918, RFC 6598 shared
space, IPv6 ULA, link-local). That default is safe only if clients can never connect directly
from a private network.
*/
Trusted :: struct {
	prefixes:  []net.Prefix,
	allocator: runtime.Allocator,
}

/*
Parses `entries` (IP addresses or CIDR prefixes, IPv4 or IPv6) into a `Trusted` set.

On failure returns the first invalid entry in `bad` and allocates nothing.
*/
@(require_results)
trusted_make :: proc(entries: []string, allocator := context.allocator) -> (t: Trusted, bad: string, ok: bool) {
	t.allocator = allocator
	if len(entries) == 0 {
		return t, "", true
	}

	prefixes, err := make([]net.Prefix, len(entries), allocator)
	if err != nil {
		return t, "", false
	}
	for entry, i in entries {
		p, p_ok := parse_prefix(entry)
		if !p_ok {
			delete(prefixes, allocator)
			return t, entry, false
		}
		prefixes[i] = p
	}
	t.prefixes = prefixes
	return t, "", true
}

trusted_destroy :: proc(t: ^Trusted) {
	delete(t.prefixes, t.allocator)
	t.prefixes = nil
}

/* Parses a CIDR prefix or a bare IP address (treated as /32 or /128). */
@(require_results)
parse_prefix :: proc(s: string) -> (p: net.Prefix, ok: bool) {
	trimmed := strings.trim_space(s)
	if strings.contains_rune(trimmed, '/') {
		return net.parse_prefix(trimmed)
	}
	addr := parse_ip(trimmed) or_return
	switch a in addr {
	case net.IP4_Address: return net.IP4_Prefix{address = a, length = 32}, true
	case net.IP6_Address: return net.IP6_Prefix{address = a, length = 128}, true
	}
	return
}

/*
Parses an IP address as it appears in proxy headers: surrounding whitespace, an optional port,
and optional brackets around IPv6 are accepted. IPv4-mapped IPv6 addresses are returned as IPv4.
*/
@(require_results)
parse_ip :: proc(s: string) -> (addr: net.Address, ok: bool) {
	trimmed := strings.trim_space(s)
	if len(trimmed) > 2 && trimmed[0] == '[' && trimmed[len(trimmed) - 1] == ']' {
		trimmed = trimmed[1:len(trimmed) - 1]
	}
	addr = net.parse_address(trimmed)
	if addr == nil {
		return nil, false
	}
	return unmap(addr), true
}

/* Converts an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to IPv4; other addresses are returned unchanged. */
@(require_results)
unmap :: proc(addr: net.Address) -> net.Address {
	a6, is_v6 := addr.(net.IP6_Address)
	if !is_v6 {
		return addr
	}
	for i in 0 ..< 5 {
		if a6[i] != 0 {
			return addr
		}
	}
	if a6[5] != 0xffff {
		return addr
	}
	hi, lo := u16(a6[6]), u16(a6[7])
	return net.IP4_Address{u8(hi >> 8), u8(hi), u8(lo >> 8), u8(lo)}
}

/* Reports whether `addr` is loopback, private, shared (CGNAT), unique-local, or link-local. */
@(require_results)
is_private :: proc(addr: net.Address) -> bool {
	a := unmap(addr)
	if a == nil {
		return false
	}
	return net.is_loopback(a) ||
		net.is_private_use(a) ||
		net.is_unique_local(a) ||
		net.is_shared_address(a) ||
		net.is_link_local(a)
}

/* Reports whether `addr` belongs to `t` (or is private, when `t` is empty). */
@(require_results)
is_trusted :: proc(t: Trusted, addr: net.Address) -> bool {
	a := unmap(addr)
	if a == nil {
		return false
	}
	if len(t.prefixes) == 0 {
		return is_private(a)
	}
	for p in t.prefixes {
		if net.prefix_contains(p, a) {
			return true
		}
	}
	return false
}

/*
Resolves the client address from the direct `peer` and the raw `X-Forwarded-For` and
`X-Real-IP` header values (pass `""` when absent).

- Untrusted peer: returns `peer`; headers are ignored.
- `X-Forwarded-For` present: returns the rightmost entry that is not a trusted proxy. If an
  unparsable entry is reached first, returns the last valid hop seen. If every entry is trusted,
  returns the leftmost.
- Otherwise a valid `X-Real-IP`, else `peer`.
*/
@(require_results)
from_headers :: proc(t: Trusted, peer: net.Address, x_forwarded_for, x_real_ip: string) -> net.Address {
	direct := unmap(peer)
	if !is_trusted(t, direct) {
		return direct
	}

	xff := x_forwarded_for
	last_valid: net.Address
	for len(strings.trim_space(xff)) > 0 {
		entry: string
		if comma := strings.last_index_byte(xff, ','); comma >= 0 {
			entry, xff = xff[comma + 1:], xff[:comma]
		} else {
			entry, xff = xff, ""
		}
		if len(strings.trim_space(entry)) == 0 {
			continue
		}

		addr, ok := parse_ip(entry)
		if !ok {
			break
		}
		if !is_trusted(t, addr) {
			return addr
		}
		last_valid = addr
	}
	if last_valid != nil {
		return last_valid
	}

	if addr, ok := parse_ip(x_real_ip); ok {
		return addr
	}
	return direct
}

package realip

import "core:net"
import "core:testing"

@(test)
test_trusted_make_empty :: proc(t: ^testing.T) {
	tr, bad, ok := trusted_make({}, context.allocator)
	defer trusted_destroy(&tr)
	testing.expect(t, ok)
	testing.expect_value(t, bad, "")
	testing.expect_value(t, len(tr.prefixes), 0)
	testing.expect(t, is_trusted(tr, net.IP4_Loopback), "empty set falls back to private ranges")
}

@(test)
test_parse_prefix_forms :: proc(t: ^testing.T) {
	p, ok := parse_prefix("2001:db8::1")
	testing.expect(t, ok)
	testing.expect_value(t, p.(net.IP6_Prefix).length, 128)

	p, ok = parse_prefix(" 192.168.0.0/16 ")
	testing.expect(t, ok)
	testing.expect_value(t, p.(net.IP4_Prefix).length, 16)

	_, ok = parse_prefix("10.0.0.0/33")
	testing.expect(t, !ok)
	_, ok = parse_prefix("")
	testing.expect(t, !ok)
}

@(test)
test_unmap :: proc(t: ^testing.T) {
	v4 := net.Address(net.IP4_Address{1, 2, 3, 4})
	testing.expect_value(t, unmap(v4), v4)

	v6 := net.Address(net.IP6_Address{0x2001, 0xdb8, 0, 0, 0, 0, 0, 1})
	testing.expect_value(t, unmap(v6), v6)

	mapped := net.Address(net.IP6_Address{0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001})
	testing.expect_value(t, unmap(mapped), net.Address(net.IP4_Address{10, 0, 0, 1}))

	not_mapped := net.Address(net.IP6_Address{0, 0, 0, 0, 0, 0xfffe, 0x0a00, 0x0001})
	testing.expect_value(t, unmap(not_mapped), not_mapped)
}

@(test)
test_nil_address_never_trusted :: proc(t: ^testing.T) {
	testing.expect(t, !is_private(nil))
	testing.expect(t, !is_trusted({}, nil))
}

@(test)
test_ipv6_proxies :: proc(t: ^testing.T) {
	tr, _, ok := trusted_make({"2001:db8:aaaa::/48"}, context.allocator)
	defer trusted_destroy(&tr)
	testing.expect(t, ok)

	peer, _ := parse_ip("2001:db8:aaaa::10")
	got := from_headers(tr, peer, "2a00:1450::1, 2001:db8:aaaa::20", "")
	want, _ := parse_ip("2a00:1450::1")
	testing.expect_value(t, got, want)

	outside, _ := parse_ip("2001:db8:bbbb::1")
	testing.expect_value(t, from_headers(tr, outside, "1.1.1.1", ""), outside)
}

@(test)
test_xff_only_whitespace :: proc(t: ^testing.T) {
	peer := net.Address(net.IP4_Address{10, 0, 0, 1})
	real, _ := parse_ip("4.4.4.4")
	testing.expect_value(t, from_headers({}, peer, "  ,  , ", "4.4.4.4"), real)
}

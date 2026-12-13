package realip

import "core:net"
import "core:testing"

@(private="file")
ip :: proc(s: string) -> net.Address {
	addr, ok := parse_ip(s)
	assert(ok, s)
	return addr
}

@(test)
test_parse_ip :: proc(t: ^testing.T) {
	cases := []struct{ input: string, ok: bool, out: string }{
		{"1.2.3.4", true, "1.2.3.4"},
		{" 1.2.3.4 ", true, "1.2.3.4"},
		{"1.2.3.4:8080", true, "1.2.3.4"},
		{"::1", true, "::1"},
		{"[::1]", true, "::1"},
		{"[2001:db8::1]:443", true, "2001:db8::1"},
		{"::ffff:10.0.0.1", true, "10.0.0.1"},
		{"garbage", false, ""},
		{"", false, ""},
	}
	for c in cases {
		addr, ok := parse_ip(c.input)
		testing.expectf(t, ok == c.ok, "parse_ip(%q) ok = %v", c.input, ok)
		if ok && c.ok {
			testing.expectf(t, addr == ip(c.out), "parse_ip(%q) = %v, want %v", c.input, addr, c.out)
		}
	}
}

@(test)
test_is_private :: proc(t: ^testing.T) {
	private := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1", "::ffff:192.168.0.1"}
	public  := []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "172.32.0.1"}
	for s in private { testing.expectf(t, is_private(ip(s)), "%s should be private", s) }
	for s in public  { testing.expectf(t, !is_private(ip(s)), "%s should be public", s) }
}

@(test)
test_trusted_make :: proc(t: ^testing.T) {
	tr, bad, ok := trusted_make({"10.0.0.0/8", "203.0.113.7", "2001:db8::/32"}, context.allocator)
	defer trusted_destroy(&tr)
	testing.expect(t, ok)
	testing.expect_value(t, bad, "")
	testing.expect(t, is_trusted(tr, ip("10.9.9.9")))
	testing.expect(t, is_trusted(tr, ip("203.0.113.7")))
	testing.expect(t, !is_trusted(tr, ip("203.0.113.8")))
	testing.expect(t, is_trusted(tr, ip("2001:db8:1::5")))
	testing.expect(t, !is_trusted(tr, ip("192.168.1.1")), "explicit list must not fall back to private ranges")

	_, bad2, ok2 := trusted_make({"10.0.0.0/8", "nope"}, context.allocator)
	testing.expect(t, !ok2)
	testing.expect_value(t, bad2, "nope")
}

@(test)
test_from_headers :: proc(t: ^testing.T) {
	proxies, _, _ := trusted_make({"10.0.0.0/8"}, context.allocator)
	defer trusted_destroy(&proxies)

	Case :: struct { name: string, tr: Trusted, peer, xff, xri, want: string }
	cases := []Case{
		{"untrusted peer ignores headers", proxies, "8.8.8.8", "1.1.1.1", "2.2.2.2", "8.8.8.8"},
		{"no headers uses peer", proxies, "10.0.0.1", "", "", "10.0.0.1"},
		{"single hop", proxies, "10.0.0.1", "1.1.1.1", "", "1.1.1.1"},
		{"spoofed leftmost ignored", proxies, "10.0.0.1", "6.6.6.6, 1.1.1.1", "", "1.1.1.1"},
		{"skips trusted hops", proxies, "10.0.0.1", "1.1.1.1, 10.0.0.2, 10.0.0.3", "", "1.1.1.1"},
		{"all trusted returns leftmost", proxies, "10.0.0.1", "10.0.0.5, 10.0.0.2", "", "10.0.0.5"},
		{"garbage stops walk", proxies, "10.0.0.1", "1.1.1.1, junk, 10.0.0.2", "", "10.0.0.2"},
		{"ports and spaces", proxies, "10.0.0.1", " 1.1.1.1:5555 ,10.0.0.2", "", "1.1.1.1"},
		{"ipv6 bracketed", proxies, "10.0.0.1", "[2001:db8::1]:80", "", "2001:db8::1"},
		{"x-real-ip fallback", proxies, "10.0.0.1", "", "3.3.3.3", "3.3.3.3"},
		{"invalid x-real-ip uses peer", proxies, "10.0.0.1", "", "bad", "10.0.0.1"},
		{"empty set trusts private peer", {}, "192.168.1.10", "1.1.1.1", "", "1.1.1.1"},
		{"empty set rejects public peer", {}, "8.8.4.4", "1.1.1.1", "", "8.8.4.4"},
		{"mapped peer", proxies, "::ffff:10.0.0.1", "1.1.1.1", "", "1.1.1.1"},
		{"trailing commas", proxies, "10.0.0.1", "1.1.1.1,,", "", "1.1.1.1"},
	}
	for c in cases {
		got := from_headers(c.tr, ip(c.peer), c.xff, c.xri)
		testing.expectf(t, got == ip(c.want), "%s: got %v, want %v", c.name, got, c.want)
	}
}

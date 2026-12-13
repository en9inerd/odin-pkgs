package middleware

import "core:strings"

import http "core:http/server"
import "pkgs:realip"

/*
Resolves the client address from proxy headers (see `pkgs:realip`) and stores it for
`client_ip`. `trusted` is the set of proxies whose headers are believed; the zero value trusts
loopback and private peers only.
*/
Real_IP :: struct {
	trusted: realip.Trusted,
}

@(require_results)
real_ip :: proc(r: ^Real_IP) -> http.Handler {
	return http.middleware_with_data(r, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		r := (^Real_IP)(data)
		peer := http.remote_endpoint(ctx).address

		addr := peer
		if realip.is_trusted(r.trusted, peer) {
			xff  := _joined_header(ctx, .X_Forwarded_For)
			xri, _ := http.get_header(ctx, "X-Real-IP")
			addr = realip.from_headers(r.trusted, peer, xff, xri)
		}
		http.context_add(ctx, Client_IP{addr})
		http.handle(next, ctx)
	})
}

// Multiple header lines are equivalent to one comma-joined line, in order (RFC 9110 5.3).
@(private)
_joined_header :: proc(ctx: ^http.Ctx, key: http.Common_Header) -> string {
	iter := http.headers_get_all_iterator(&ctx.req.headers, key)
	first, ok := http.headers_get_all_iter(&iter)
	if !ok {
		return ""
	}
	second, more := http.headers_get_all_iter(&iter)
	if !more {
		return first
	}
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, first)
	strings.write_byte(&b, ',')
	strings.write_string(&b, second)
	for v in http.headers_get_all_iter(&iter) {
		strings.write_byte(&b, ',')
		strings.write_string(&b, v)
	}
	return strings.to_string(b)
}

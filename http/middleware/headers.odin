package middleware

import "base:runtime"
import "core:strings"

import http "core:http/server"

/*
Common security response headers. Empty fields are omitted. The strings are referenced, not
copied, so the struct must outlive the server.
*/
Secure_Headers :: struct {
	content_type_options: string,
	frame_options:        string,
	referrer_policy:      string,
	// HSTS; only meaningful when served over HTTPS (for example behind a TLS-terminating proxy).
	hsts:                 string,
	csp:                  string,
	permissions_policy:   string,
	cross_origin_opener:  string,
}

DEFAULT_SECURE_HEADERS := Secure_Headers{
	content_type_options = "nosniff",
	frame_options        = "DENY",
	referrer_policy      = "strict-origin-when-cross-origin",
	cross_origin_opener  = "same-origin",
}

@(require_results)
secure_headers :: proc(h: ^Secure_Headers) -> http.Handler {
	return http.middleware_with_data(h, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		h := (^Secure_Headers)(data)
		if h.content_type_options != "" { _ = http.set_header(ctx, .X_Content_Type_Options, h.content_type_options) }
		if h.frame_options != ""        { _ = http.set_header(ctx, .X_Frame_Options, h.frame_options) }
		if h.referrer_policy != ""      { _ = http.set_header(ctx, .Referrer_Policy, h.referrer_policy) }
		if h.hsts != ""                 { _ = http.set_header(ctx, .Strict_Transport_Security, h.hsts) }
		if h.csp != ""                  { _ = http.set_header(ctx, .Content_Security_Policy, h.csp) }
		if h.permissions_policy != ""   { _ = http.set_header(ctx, "Permissions-Policy", h.permissions_policy) }
		if h.cross_origin_opener != ""  { _ = http.set_header(ctx, "Cross-Origin-Opener-Policy", h.cross_origin_opener) }
		http.handle(next, ctx)
	})
}

Header :: struct {
	name, value: string,
}

/* A fixed list of response headers, validated once by `static_headers_make`. */
Static_Headers :: struct {
	headers:   []Header,
	allocator: runtime.Allocator,
}

/*
Parses `"Name: value"` lines. Fails on a missing colon, an invalid header name, or CR/LF in a
value (header injection), returning the offending line in `bad`.
*/
@(require_results)
static_headers_make :: proc(lines: []string, allocator := context.allocator) -> (h: Static_Headers, bad: string, ok: bool) {
	h.allocator = allocator
	headers := make([dynamic]Header, 0, len(lines), allocator)
	for line in lines {
		name, sep, value := strings.partition(line, ":")
		name  = strings.trim_space(name)
		value = strings.trim_space(value)
		if sep == "" || !http.headers_valid_key(name) || strings.contains_any(value, "\r\n") {
			h.headers = headers[:]
			static_headers_destroy(&h)
			return {}, line, false
		}
		owned_name, _  := strings.clone(name, allocator)
		owned_value, _ := strings.clone(value, allocator)
		append(&headers, Header{owned_name, owned_value})
	}
	h.headers = headers[:]
	return h, "", true
}

static_headers_destroy :: proc(h: ^Static_Headers) {
	for hdr in h.headers {
		delete(hdr.name, h.allocator)
		delete(hdr.value, h.allocator)
	}
	delete(h.headers, h.allocator)
}

@(require_results)
static_headers :: proc(h: ^Static_Headers) -> http.Handler {
	return http.middleware_with_data(h, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		h := (^Static_Headers)(data)
		for hdr in h.headers {
			_ = http.set_header(ctx, hdr.name, hdr.value)
		}
		http.handle(next, ctx)
	})
}

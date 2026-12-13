package auth

import "core:crypto"
import "core:crypto/hash"
import "core:fmt"
import "core:strings"

import http "core:http/server"

Cookie_Options :: struct {
	// Cookie name; empty means "session".
	name:      string,
	// Set when served over HTTPS (directly or behind a TLS-terminating proxy).
	secure:    bool,
	// Lifetime in seconds; nil makes a browser-session cookie.
	max_age:   Maybe(int),
	// Unspecified means Lax: sent on top-level navigations from other sites (so login links
	// work) but not on cross-site subrequests.
	same_site: http.Cookie_Same_Site,
	// Empty means "/".
	path:      string,
	domain:    string,
}

@(require_results)
cookie_name :: proc(o: Cookie_Options) -> string {
	return o.name if o.name != "" else "session"
}

/* Sets an `HttpOnly` session cookie holding `id`. */
set_session_cookie :: proc(ctx: ^http.Ctx, id: string, o: Cookie_Options) -> http.Set_Cookie_Error {
	return http.set_cookie(ctx, _cookie(o, id, o.max_age))
}

/* Expires the session cookie so the browser deletes it. */
clear_session_cookie :: proc(ctx: ^http.Ctx, o: Cookie_Options) -> http.Set_Cookie_Error {
	return http.set_cookie(ctx, _cookie(o, "", 0))
}

@(private)
_cookie :: proc(o: Cookie_Options, value: string, max_age: Maybe(int)) -> http.Cookie {
	return http.Cookie{
		name         = cookie_name(o),
		value        = value,
		path         = o.path if o.path != "" else "/",
		domain       = o.domain,
		max_age_secs = max_age,
		same_site    = o.same_site if o.same_site != .Unspecified else .Lax,
		http_only    = true,
		secure       = o.secure,
	}
}

/* Request-scoped session set by `require_session`. */
Session_Info :: struct {
	id:    string,
	value: string,
}

@(require_results)
current_session :: proc(ctx: ^http.Ctx) -> (info: Session_Info, ok: bool) {
	if s := http.context_get(ctx, Session_Info); s != nil {
		return s^, true
	}
	return
}

Require_Session :: struct {
	store:           ^Session_Store,
	cookie:          Cookie_Options,
	// Called instead of the next handler when there is no valid session; nil responds `401`.
	on_unauthorized: http.Handle_Proc,
}

/* Continues only with a valid session cookie, making it available through `current_session`. */
@(require_results)
require_session :: proc(r: ^Require_Session) -> http.Handler {
	return http.middleware_with_data(r, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		r := (^Require_Session)(data)
		id, has_cookie := http.get_cookie(ctx, cookie_name(r.cookie))
		value: string
		valid := false
		if has_cookie && id != "" {
			value, valid = store_get(r.store, id)
		}
		if !valid {
			_unauthorized(ctx, r.on_unauthorized, "")
			return
		}
		http.context_add(ctx, Session_Info{id = id, value = value})
		http.handle(next, ctx)
	})
}

/* Request-scoped identity set by `require_bearer`. */
Bearer_Subject :: struct {
	subject: string,
}

@(require_results)
bearer_subject :: proc(ctx: ^http.Ctx) -> (subject: string, ok: bool) {
	if s := http.context_get(ctx, Bearer_Subject); s != nil {
		return s.subject, true
	}
	return
}

Require_Bearer :: struct {
	// Accepted static tokens, compared in constant time. Each token's subject is the token's index as a string.
	tokens:          []string,
	// Custom check, used when no static token matches (for example a database or signature lookup).
	verify:          proc(token: string) -> (subject: string, ok: bool),
	// Realm for `WWW-Authenticate`; empty means "api".
	realm:           string,
	on_unauthorized: http.Handle_Proc,
}

/* Requires `Authorization: Bearer <token>`. Failures get `401` with `WWW-Authenticate: Bearer realm="..."`. */
@(require_results)
require_bearer :: proc(r: ^Require_Bearer) -> http.Handler {
	return http.middleware_with_data(r, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		r := (^Require_Bearer)(data)
		token, has_token := bearer_token(ctx)
		subject: string
		ok := false
		if has_token {
			subject, ok = check_bearer(r, token)
		}
		if !ok {
			realm := r.realm if r.realm != "" else "api"
			_unauthorized(ctx, r.on_unauthorized, fmt.tprintf(`Bearer realm="%s"`, realm))
			return
		}
		http.context_add(ctx, Bearer_Subject{subject})
		http.handle(next, ctx)
	})
}

/* The token from `Authorization: Bearer <token>` (scheme is case-insensitive). */
@(require_results)
bearer_token :: proc(ctx: ^http.Ctx) -> (token: string, ok: bool) {
	h := http.get_header(ctx, .Authorization) or_return
	PREFIX :: "bearer "
	if len(h) <= len(PREFIX) || !strings.equal_fold(h[:len(PREFIX)], PREFIX) {
		return
	}
	token = strings.trim_space(h[len(PREFIX):])
	return token, token != ""
}

/*
Checks `token` against the static tokens (by SHA-256 digest in constant time, so neither
content nor length leaks through timing, and every token is compared), then `verify`.
*/
@(require_results)
check_bearer :: proc(r: ^Require_Bearer, token: string) -> (subject: string, ok: bool) {
	got: [32]byte
	hash.hash_string_to_buffer(.SHA256, token, got[:])
	match := -1
	for t, i in r.tokens {
		want: [32]byte
		hash.hash_string_to_buffer(.SHA256, t, want[:])
		if crypto.compare_constant_time(got[:], want[:]) == 1 {
			match = i
		}
	}
	if match >= 0 {
		return fmt.tprint(match), true
	}
	if r.verify != nil {
		return r.verify(token)
	}
	return
}

@(private)
_unauthorized :: proc(ctx: ^http.Ctx, custom: http.Handle_Proc, www_authenticate: string) {
	if custom != nil {
		custom(ctx)
		return
	}
	if www_authenticate != "" {
		_ = http.set_header(ctx, .WWW_Authenticate, www_authenticate)
	}
	ctx.res.status = .Unauthorized
	http.respond_plain(ctx, "unauthorized\n")
}

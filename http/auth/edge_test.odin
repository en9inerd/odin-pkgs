package auth

import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"

@(private="file")
SIGN_KEY := [32]byte{0 ..< 32 = 9}

@(test)
test_store_sliding :: proc(t: ^testing.T) {
	s: Session_Store
	store_init(&s, 100 * time.Millisecond, sliding = true, allocator = context.allocator)
	defer store_destroy(&s)

	id, _ := store_create(&s, "", context.allocator)
	defer delete(id)
	for _ in 0 ..< 4 {
		time.sleep(60 * time.Millisecond)
		testing.expect(t, store_valid(&s, id), "each access extends a sliding session")
	}
	time.sleep(150 * time.Millisecond)
	testing.expect(t, !store_valid(&s, id))
}

@(test)
test_store_fixed_expiry_ignores_access :: proc(t: ^testing.T) {
	s: Session_Store
	store_init(&s, 100 * time.Millisecond, allocator = context.allocator)
	defer store_destroy(&s)

	id, _ := store_create(&s, "", context.allocator)
	defer delete(id)
	time.sleep(60 * time.Millisecond)
	testing.expect(t, store_valid(&s, id))
	time.sleep(60 * time.Millisecond)
	testing.expect(t, !store_valid(&s, id), "access does not extend a fixed session")
}

@(test)
test_store_unknown_ids :: proc(t: ^testing.T) {
	s: Session_Store
	store_init(&s, time.Hour, allocator = context.allocator)
	defer store_destroy(&s)

	store_delete(&s, "never-created")
	_, ok := store_get(&s, "", context.allocator)
	testing.expect(t, !ok)
	testing.expect_value(t, store_len(&s), 0)
}

@(test)
test_store_ids_unique :: proc(t: ^testing.T) {
	s: Session_Store
	store_init(&s, time.Hour, allocator = context.allocator)
	defer store_destroy(&s)

	seen := make(map[string]struct{}, context.allocator)
	defer {
		for id in seen {
			delete(id, context.allocator)
		}
		delete(seen)
	}
	for _ in 0 ..< 200 {
		id, ok := store_create(&s, "", context.allocator)
		testing.expect(t, ok)
		testing.expect(t, id not_in seen)
		seen[id] = {}
	}
	testing.expect_value(t, store_len(&s), 200)
}

@(test)
test_store_concurrent :: proc(t: ^testing.T) {
	s: Session_Store
	store_init(&s, time.Hour, allocator = context.allocator)
	defer store_destroy(&s)

	State :: struct { s: ^Session_Store, failures: int }
	state := State{s = &s}
	threads: [4]^thread.Thread
	for &th in threads {
		th = thread.create_and_start_with_poly_data(&state, proc(st: ^State) {
			for i in 0 ..< 100 {
				id, ok := store_create(st.s, "v", context.allocator)
				value, found := store_get(st.s, id, context.allocator)
				if !ok || !found || value != "v" {
					sync.atomic_add(&st.failures, 1)
				}
				if i % 2 == 0 {
					store_delete(st.s, id)
				}
				delete(value)
				delete(id)
			}
		}, context)
	}
	for th in threads {
		thread.join(th)
		thread.destroy(th)
	}
	testing.expect_value(t, state.failures, 0)
	testing.expect_value(t, store_len(&s), 200)
}

@(test)
test_cookie_options :: proc(t: ^testing.T) {
	handlers := []http.Handler{proc(ctx: ^http.Ctx) {
		o := Cookie_Options{
			secure    = true,
			max_age   = 3600,
			same_site = .Strict,
			path      = "/app",
			domain    = "example.com",
		}
		_ = set_session_cookie(ctx, "abc", o)
		http.respond_plain(ctx, "ok")
	}}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	c := httptest.header(res, "Set-Cookie")
	testing.expectf(t, strings.has_prefix(c, "session=abc"), "default name: %q", c)
	for part in ([]string{"Secure", "HttpOnly", "Max-Age=3600", "SameSite=Strict", "Path=/app", "Domain=example.com"}) {
		testing.expectf(t, strings.contains(c, part), "%q missing %q", c, part)
	}
}

@(private="file")
redirect_store: Session_Store

@(test)
test_session_custom_unauthorized :: proc(t: ^testing.T) {
	store_init(&redirect_store, time.Hour, allocator = context.allocator)
	defer store_destroy(&redirect_store)

	req := Require_Session{
		store           = &redirect_store,
		on_unauthorized = proc(ctx: ^http.Ctx) {
			_ = http.set_header(ctx, .Location, "/login")
			ctx.res.status = .See_Other
			http.respond(ctx)
		},
	}
	handlers := []http.Handler{require_session(&req), proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, "secret")
	}}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, res.status, 303)
	testing.expect_value(t, httptest.header(res, "Location"), "/login")

	res, _ = httptest.get(&ts, "/", {{"Cookie", "session="}})
	testing.expect_value(t, res.status, 303)

	res, _ = httptest.get(&ts, "/", {{"Cookie", "session=forged"}})
	testing.expect_value(t, res.status, 303)
}

@(test)
test_bearer_realm_and_malformed :: proc(t: ^testing.T) {
	rb := Require_Bearer{tokens = {"tok"}, realm = "admin"}
	handlers := []http.Handler{require_bearer(&rb), proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, "in")
	}}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)

	for h in ([]string{"Bearer", "Bearer ", "Bearer    ", "Bearertok", "tok"}) {
		res, _ := httptest.get(&ts, "/", {{"Authorization", h}})
		testing.expectf(t, res.status == 401, "%q got %d", h, res.status)
		testing.expect_value(t, httptest.header(res, "WWW-Authenticate"), `Bearer realm="admin"`)
	}

	res, _ := httptest.get(&ts, "/", {{"Authorization", "BEARER   tok  "}})
	testing.expect_value(t, res.status, 200)
}

@(test)
test_check_bearer_direct :: proc(t: ^testing.T) {
	empty := Require_Bearer{}
	_, ok := check_bearer(&empty, "anything")
	testing.expect(t, !ok)

	rb := Require_Bearer{tokens = {"a", "ab"}}
	sub, ok2 := check_bearer(&rb, "ab")
	testing.expect(t, ok2)
	testing.expect_value(t, sub, "1")
	_, ok = check_bearer(&rb, "a ")
	testing.expect(t, !ok, "near-miss tokens do not match")
}

@(test)
test_verify_expiring_rejects_plain_signature :: proc(t: ^testing.T) {
	plain := sign(SIGN_KEY[:], "no-expiry", context.allocator)
	defer delete(plain)
	_, ok := verify_expiring(SIGN_KEY[:], plain)
	testing.expect(t, !ok)

	empty := sign(SIGN_KEY[:], "", context.allocator)
	defer delete(empty)
	value, ok2 := verify(SIGN_KEY[:], empty)
	testing.expect(t, ok2)
	testing.expect_value(t, value, "")

	past := sign_expiring(SIGN_KEY[:], "late", time.time_add(time.now(), -time.Second), context.allocator)
	defer delete(past)
	_, ok = verify_expiring(SIGN_KEY[:], past)
	testing.expect(t, !ok, "already-expired values never verify")
}

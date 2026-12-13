package auth

import "core:strings"
import "core:testing"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"

@(private="file")
KEY := [32]byte{0 ..< 32 = 7}

@(test)
test_store :: proc(t: ^testing.T) {
	s: Session_Store
	store_init(&s, time.Hour, allocator = context.allocator)
	defer store_destroy(&s)

	id, ok := store_create(&s, "user-42", context.allocator)
	defer delete(id)
	testing.expect(t, ok)
	testing.expect_value(t, len(id), 43)
	testing.expect(t, !strings.contains_any(id, "+/="), "id must be base64url without padding")

	value, found := store_get(&s, id, context.allocator)
	defer delete(value)
	testing.expect(t, found)
	testing.expect_value(t, value, "user-42")
	testing.expect(t, store_valid(&s, id))
	testing.expect(t, !store_valid(&s, "nope"))

	store_delete(&s, id)
	testing.expect(t, !store_valid(&s, id))
	testing.expect_value(t, store_len(&s), 0)
}

@(test)
test_store_expiry :: proc(t: ^testing.T) {
	s: Session_Store
	store_init(&s, 20 * time.Millisecond, allocator = context.allocator)
	defer store_destroy(&s)

	id, _ := store_create(&s)
	testing.expect(t, store_valid(&s, id))
	time.sleep(40 * time.Millisecond)
	testing.expect(t, !store_valid(&s, id))
	testing.expect_value(t, store_len(&s), 0)
}

@(test)
test_sign_verify :: proc(t: ^testing.T) {
	signed := sign(KEY[:], "user.42", context.allocator)
	defer delete(signed)

	value, ok := verify(KEY[:], signed)
	testing.expect(t, ok)
	testing.expect_value(t, value, "user.42")

	tampered := strings.clone(signed, context.allocator)
	defer delete(tampered)
	(transmute([]byte)tampered)[0] = 'X'
	_, ok = verify(KEY[:], tampered)
	testing.expect(t, !ok)

	other := KEY
	other[0] = 1
	_, ok = verify(other[:], signed)
	testing.expect(t, !ok)

	for bad in ([]string{"", "no-dot", "a.short", "a.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}) {
		_, ok = verify(KEY[:], bad)
		testing.expectf(t, !ok, "%q should not verify", bad)
	}
}

@(test)
test_sign_expiring :: proc(t: ^testing.T) {
	now := time.now()
	signed := sign_expiring(KEY[:], "alice", time.time_add(now, time.Minute), context.allocator)
	defer delete(signed)

	value, ok := verify_expiring(KEY[:], signed, now)
	testing.expect(t, ok)
	testing.expect_value(t, value, "alice")

	_, ok = verify_expiring(KEY[:], signed, time.time_add(now, 2 * time.Minute))
	testing.expect(t, !ok)
}

@(private="file")
store: Session_Store

@(private="file")
COOKIE :: Cookie_Options{name = "sid"}

@(test)
test_session_flow :: proc(t: ^testing.T) {
	store_init(&store, time.Hour, allocator = context.allocator)
	defer store_destroy(&store)

	req := Require_Session{store = &store, cookie = COOKIE}

	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_post(&r, "/login", proc(ctx: ^http.Ctx) {
		id, _ := store_create(&store, "bob")
		_ = set_session_cookie(ctx, id, COOKIE)
		http.respond_plain(ctx, "ok")
	})
	http.route_post(&r, "/logout", proc(ctx: ^http.Ctx) {
		if id, ok := http.get_cookie(ctx, "sid"); ok {
			store_delete(&store, id)
		}
		_ = clear_session_cookie(ctx, COOKIE)
		http.respond_plain(ctx, "bye")
	})
	http.route_get(&r, "/me", require_session(&req), proc(ctx: ^http.Ctx) {
		info, _ := current_session(ctx)
		http.respond_plain(ctx, info.value)
	})

	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/me")
	testing.expect_value(t, res.status, 401)

	res, _ = httptest.post(&ts, "/login", "")
	set_cookie := httptest.header(res, "Set-Cookie")
	testing.expect(t, strings.has_prefix(set_cookie, "sid="))
	testing.expect(t, strings.contains(set_cookie, "HttpOnly"))
	testing.expect(t, strings.contains(set_cookie, "SameSite=Lax"))
	testing.expect(t, strings.contains(set_cookie, "Path=/"))
	cookie, _, _ := strings.partition(set_cookie, ";")

	res, _ = httptest.get(&ts, "/me", {{"Cookie", cookie}})
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, res.body, "bob")

	res, _ = httptest.post(&ts, "/logout", "", {{"Cookie", cookie}})
	testing.expect(t, strings.contains(httptest.header(res, "Set-Cookie"), "Max-Age=0"))

	res, _ = httptest.get(&ts, "/me", {{"Cookie", cookie}})
	testing.expect_value(t, res.status, 401)
}

@(test)
test_bearer :: proc(t: ^testing.T) {
	rb := Require_Bearer{
		tokens = {"alpha-token", "beta-token"},
		verify = proc(token: string) -> (string, bool) {
			return "dynamic", token == "dyn"
		},
	}

	handlers := []http.Handler{require_bearer(&rb), proc(ctx: ^http.Ctx) {
		subject, _ := bearer_subject(ctx)
		http.respond_plain(ctx, subject)
	}}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, res.status, 401)
	testing.expect_value(t, httptest.header(res, "WWW-Authenticate"), `Bearer realm="api"`)

	res, _ = httptest.get(&ts, "/", {{"Authorization", "Bearer beta-token"}})
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, res.body, "1")

	res, _ = httptest.get(&ts, "/", {{"Authorization", "bearer dyn"}})
	testing.expect_value(t, res.body, "dynamic")

	res, _ = httptest.get(&ts, "/", {{"Authorization", "Bearer wrong"}})
	testing.expect_value(t, res.status, 401)

	res, _ = httptest.get(&ts, "/", {{"Authorization", "Basic YTpi"}})
	testing.expect_value(t, res.status, 401)
}

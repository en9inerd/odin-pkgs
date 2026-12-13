package middleware

import "core:log"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"
import "pkgs:realip"

@(private="file")
ok_handler :: proc(ctx: ^http.Ctx) {
	http.respond_plain(ctx, "ok")
}

@(private="file")
echo_ip :: proc(ctx: ^http.Ctx) {
	http.respond_plain(ctx, net.address_to_string(client_ip(ctx), context.temp_allocator))
}

@(private="file")
echo_request_id :: proc(ctx: ^http.Ctx) {
	http.respond_plain(ctx, get_request_id(ctx))
}

@(private="file")
serve :: proc(t: ^testing.T, ts: ^httptest.Server, handlers: []http.Handler) {
	testing.expect(t, httptest.start(ts, handlers), "server must start")
}

@(test)
test_cors :: proc(t: ^testing.T) {
	c: Cors
	cors_init(&c, {origins = {"https://app.example"}, exposed_headers = {"X-Total"}, credentials = true}, context.allocator)
	defer cors_destroy(&c)

	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_get(&r, "/data", ok_handler)

	handlers := []http.Handler{cors(&c), http.router(&r)}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, ok := httptest.request(&ts, "OPTIONS", "/data", {
		{"Origin", "https://app.example"},
		{"Access-Control-Request-Method", "PUT"},
	})
	testing.expect(t, ok)
	testing.expect_value(t, res.status, 204)
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Origin"), "https://app.example")
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Credentials"), "true")
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Methods"), "GET, HEAD, POST, PUT, PATCH, DELETE")
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Headers"), "Content-Type")
	testing.expect_value(t, httptest.header(res, "Access-Control-Max-Age"), "86400")
	testing.expect_value(t, httptest.header(res, "Vary"), "Origin")

	res, ok = httptest.get(&ts, "/data", {{"Origin", "https://app.example"}})
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, httptest.header(res, "Access-Control-Expose-Headers"), "X-Total")

	res, ok = httptest.get(&ts, "/data", {{"Origin", "https://evil.example"}})
	testing.expect_value(t, res.status, 200)
	_, has := httptest.header(res, "Access-Control-Allow-Origin")
	testing.expect(t, !has, "disallowed origin gets no CORS headers")

	res, ok = httptest.request(&ts, "OPTIONS", "/data", {{"Origin", "https://evil.example"}, {"Access-Control-Request-Method", "GET"}})
	testing.expect_value(t, res.status, 204)
	_, has = httptest.header(res, "Access-Control-Allow-Origin")
	testing.expect(t, !has)

	res, ok = httptest.get(&ts, "/data")
	testing.expect_value(t, res.status, 200)
}

@(test)
test_cors_wildcard :: proc(t: ^testing.T) {
	c: Cors
	cors_init(&c, {origins = {"*"}, max_age = -1}, context.allocator)
	defer cors_destroy(&c)

	handlers := []http.Handler{cors(&c), ok_handler}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.request(&ts, "OPTIONS", "/", {{"Origin", "https://any.example"}, {"Access-Control-Request-Method", "GET"}})
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Origin"), "*")
	_, has_vary := httptest.header(res, "Vary")
	testing.expect(t, !has_vary)
	_, has_age := httptest.header(res, "Access-Control-Max-Age")
	testing.expect(t, !has_age, "negative max_age omits the header")
}

@(test)
test_secure_and_static_headers :: proc(t: ^testing.T) {
	sh, bad, ok := static_headers_make({"X-Powered-By: odin", "Cache-Control: no-cache"}, context.allocator)
	testing.expect(t, ok)
	testing.expect_value(t, bad, "")
	defer static_headers_destroy(&sh)

	_, bad2, ok2 := static_headers_make({"X-Evil: a\r\nSet-Cookie: x=1"}, context.allocator)
	testing.expect(t, !ok2)
	testing.expect(t, strings.has_prefix(bad2, "X-Evil"))
	_, _, ok3 := static_headers_make({"no colon"}, context.allocator)
	testing.expect(t, !ok3)

	handlers := []http.Handler{secure_headers(&DEFAULT_SECURE_HEADERS), static_headers(&sh), ok_handler}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, httptest.header(res, "X-Content-Type-Options"), "nosniff")
	testing.expect_value(t, httptest.header(res, "X-Frame-Options"), "DENY")
	testing.expect_value(t, httptest.header(res, "Referrer-Policy"), "strict-origin-when-cross-origin")
	testing.expect_value(t, httptest.header(res, "X-Powered-By"), "odin")
	testing.expect_value(t, httptest.header(res, "Cache-Control"), "no-cache")
	_, has_hsts := httptest.header(res, "Strict-Transport-Security")
	testing.expect(t, !has_hsts)
}

@(test)
test_request_id :: proc(t: ^testing.T) {
	handlers := []http.Handler{request_id, echo_request_id}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, len(res.body), 32)
	testing.expect_value(t, httptest.header(res, REQUEST_ID_HEADER), res.body)

	res, _ = httptest.get(&ts, "/", {{REQUEST_ID_HEADER, "abc-123"}})
	testing.expect_value(t, res.body, "abc-123")

	res, _ = httptest.get(&ts, "/", {{REQUEST_ID_HEADER, "bad id with spaces"}})
	testing.expect_value(t, len(res.body), 32)
}

@(test)
test_real_ip :: proc(t: ^testing.T) {
	rip := Real_IP{} // loopback peer is trusted by the default set
	handlers := []http.Handler{real_ip(&rip), echo_ip}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, res.body, "127.0.0.1")

	res, _ = httptest.get(&ts, "/", {{"X-Forwarded-For", "6.6.6.6, 1.2.3.4"}})
	testing.expect_value(t, res.body, "1.2.3.4")

	res, _ = httptest.get(&ts, "/", {{"X-Forwarded-For", "6.6.6.6"}, {"X-Forwarded-For", "1.2.3.4, 10.0.0.1"}})
	testing.expect_value(t, res.body, "1.2.3.4")

	res, _ = httptest.get(&ts, "/", {{"X-Real-IP", "5.5.5.5"}})
	testing.expect_value(t, res.body, "5.5.5.5")
}

@(test)
test_real_ip_untrusted_peer :: proc(t: ^testing.T) {
	trusted, _, _ := realip.trusted_make({"203.0.113.0/24"}, context.allocator)
	defer realip.trusted_destroy(&trusted)
	rip := Real_IP{trusted}
	handlers := []http.Handler{real_ip(&rip), echo_ip}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/", {{"X-Forwarded-For", "1.2.3.4"}})
	testing.expect_value(t, res.body, "127.0.0.1")
}

@(test)
test_rate_limit :: proc(t: ^testing.T) {
	rl: Rate_Limit
	rate_limit_init(&rl, {rate = 0.01, burst = 2}, context.allocator)
	defer rate_limit_destroy(&rl)

	rip := Real_IP{}
	handlers := []http.Handler{real_ip(&rip), rate_limit(&rl), ok_handler}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	for _ in 0 ..< 2 {
		res, _ := httptest.get(&ts, "/")
		testing.expect_value(t, res.status, 200)
	}
	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, res.status, 429)
	testing.expect_value(t, httptest.header(res, "Retry-After"), "100")

	res, _ = httptest.get(&ts, "/", {{"X-Forwarded-For", "9.9.9.9"}})
	testing.expect_value(t, res.status, 200)
}

@(private="file")
Slow_Req :: struct {
	ctx:   ^http.Ctx,
	timer: ^nbio.Operation,
}

// Responds after 300ms without blocking the event loop.
@(private="file")
slow_or_fast :: proc(ctx: ^http.Ctx) {
	if request_path(ctx) != "/slow" {
		http.respond_plain(ctx, "fast")
		return
	}
	req := new_clone(Slow_Req{ctx = ctx}, http.transaction_allocator(ctx))
	_ = http.response_defer(ctx, req, proc(_: ^http.Ctx, req: ^Slow_Req) {
		nbio.remove(req.timer)
	})
	req.timer = nbio.timeout_poly(300 * time.Millisecond, req, proc(_: ^nbio.Operation, req: ^Slow_Req) {
		context.temp_allocator = http.temp_allocator(req.ctx)
		req.timer = nil
		http.respond_plain(req.ctx, "slow")
	})
}

@(test)
test_throttle :: proc(t: ^testing.T) {
	th := Throttle{limit = 1}
	handlers := []http.Handler{throttle(&th), slow_or_fast}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	Bg :: struct { ts: ^httptest.Server, status: int }
	bg := Bg{ts = &ts}
	slow := thread.create_and_start_with_poly_data(&bg, proc(bg: ^Bg) {
		res, _ := httptest.get(bg.ts, "/slow")
		bg.status = res.status
	}, context)

	deadline := time.tick_now()
	for sync.atomic_load(&th.in_flight) == 0 && time.tick_since(deadline) < 2 * time.Second {
		time.sleep(time.Millisecond)
	}

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, res.status, 503)
	testing.expect_value(t, httptest.header(res, "Retry-After"), "1")

	thread.join(slow)
	thread.destroy(slow)
	testing.expect_value(t, bg.status, 200)
	deadline = time.tick_now()
	for sync.atomic_load(&th.in_flight) != 0 && time.tick_since(deadline) < 2 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect_value(t, sync.atomic_load(&th.in_flight), 0)

	res, _ = httptest.get(&ts, "/")
	testing.expect_value(t, res.status, 200)
}

@(test)
test_strip_slash :: proc(t: ^testing.T) {
	handlers := []http.Handler{strip_slash, ok_handler}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/a/b/?x=1")
	testing.expect_value(t, res.status, 308)
	testing.expect_value(t, httptest.header(res, "Location"), "/a/b?x=1")

	res, _ = httptest.get(&ts, "/a//")
	testing.expect_value(t, httptest.header(res, "Location"), "/a")

	res, _ = httptest.get(&ts, "/")
	testing.expect_value(t, res.status, 200)
	res, _ = httptest.get(&ts, "/a")
	testing.expect_value(t, res.status, 200)
}

@(private="file")
db_up: bool

@(test)
test_health :: proc(t: ^testing.T) {
	checks := []Health_Check{{
		name  = "db",
		data  = &db_up,
		check = proc(data: rawptr) -> (bool, string) {
			up := sync.atomic_load((^bool)(data))
			return up, "" if up else "unreachable"
		},
	}}
	h := Health{checks = checks}

	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_get(&r, "/healthz", health(&h))
	http.route_get(&r, "/livez", health_ok)

	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	sync.atomic_store(&db_up, false)
	res, _ := httptest.get(&ts, "/healthz")
	testing.expect_value(t, res.status, 503)
	testing.expect_value(t, res.body, `{"status":"fail","checks":{"db":"unreachable"}}`)

	sync.atomic_store(&db_up, true)
	res, _ = httptest.get(&ts, "/healthz")
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, res.body, `{"status":"ok","checks":{"db":"ok"}}`)

	res, _ = httptest.get(&ts, "/livez")
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, res.body, `{"status":"ok"}`)
	testing.expect(t, strings.has_prefix(httptest.header(res, "Content-Type"), "application/json"))
}

@(test)
test_access_log_runs :: proc(t: ^testing.T) {
	logged_lines: int
	logger := log.Logger{
		procedure = proc(data: rawptr, level: log.Level, text: string, options: log.Options, location := #caller_location) {
			if strings.contains(text, "GET /x 200") && strings.contains(text, "rid=fixed-id") {
				sync.atomic_add((^int)(data), 1)
			}
		},
		data = &logged_lines,
		lowest_level = .Debug,
	}

	al := Access_Log{format = .Text}
	handlers := []http.Handler{request_id, access_log(&al), ok_handler}
	ts: httptest.Server
	context.logger = logger
	serve(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/x", {{REQUEST_ID_HEADER, "fixed-id"}})
	testing.expect_value(t, res.status, 200)
	deadline := time.tick_now()
	for sync.atomic_load(&logged_lines) == 0 && time.tick_since(deadline) < time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect_value(t, sync.atomic_load(&logged_lines), 1)
}

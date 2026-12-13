package middleware

import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"
import "pkgs:ratelimit"

@(private="file")
ok_handler :: proc(ctx: ^http.Ctx) {
	http.respond_plain(ctx, "ok")
}

@(private="file")
start :: proc(t: ^testing.T, ts: ^httptest.Server, handlers: []http.Handler) {
	testing.expect(t, httptest.start(ts, handlers), "server must start")
}

@(test)
test_cors_dynamic_origin :: proc(t: ^testing.T) {
	c: Cors
	cors_init(&c, {
		allow_origin = proc(origin: string) -> bool { return strings.has_suffix(origin, ".example.com") },
		methods      = {"GET", "POST"},
		headers      = {"Content-Type", "Authorization"},
		max_age      = 600,
	}, context.allocator)
	defer cors_destroy(&c)

	handlers := []http.Handler{cors(&c), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.request(&ts, "OPTIONS", "/", {{"Origin", "https://app.example.com"}, {"Access-Control-Request-Method", "POST"}})
	testing.expect_value(t, res.status, 204)
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Origin"), "https://app.example.com")
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Methods"), "GET, POST")
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Headers"), "Content-Type, Authorization")
	testing.expect_value(t, httptest.header(res, "Access-Control-Max-Age"), "600")
	_, has_creds := httptest.header(res, "Access-Control-Allow-Credentials")
	testing.expect(t, !has_creds)

	res, _ = httptest.get(&ts, "/", {{"Origin", "https://example.org"}})
	_, has := httptest.header(res, "Access-Control-Allow-Origin")
	testing.expect(t, !has)
}

@(test)
test_cors_options_without_preflight_header :: proc(t: ^testing.T) {
	c: Cors
	cors_init(&c, {origins = {"https://a.example"}}, context.allocator)
	defer cors_destroy(&c)

	handlers := []http.Handler{cors(&c), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.request(&ts, "OPTIONS", "/", {{"Origin", "https://a.example"}})
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, res.body, "ok")
	testing.expect_value(t, httptest.header(res, "Access-Control-Allow-Origin"), "https://a.example")
}

@(test)
test_cors_unconfigured_is_passthrough :: proc(t: ^testing.T) {
	c: Cors
	cors_init(&c, {}, context.allocator)
	defer cors_destroy(&c)

	handlers := []http.Handler{cors(&c), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.request(&ts, "OPTIONS", "/", {{"Origin", "https://a.example"}, {"Access-Control-Request-Method", "GET"}})
	testing.expect_value(t, res.status, 200)
	_, has := httptest.header(res, "Access-Control-Allow-Origin")
	testing.expect(t, !has)
}

@(test)
test_vary_is_appended :: proc(t: ^testing.T) {
	c: Cors
	cors_init(&c, {origins = {"https://a.example"}}, context.allocator)
	defer cors_destroy(&c)

	vary_encoding :: proc(ctx: ^http.Ctx) {
		_ = http.headers_add(&ctx.res.headers, .Vary, "Accept-Encoding")
		http.respond_plain(ctx, "ok")
	}
	handlers := []http.Handler{cors(&c), vary_encoding}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/", {{"Origin", "https://a.example"}})
	vary := httptest.header_all(res, "Vary")
	testing.expect_value(t, len(vary), 2)
	if len(vary) == 2 {
		testing.expect(t, (vary[0] == "Origin") != (vary[1] == "Origin"), "Origin appears exactly once")
		testing.expect(t, vary[0] == "Accept-Encoding" || vary[1] == "Accept-Encoding", "handler's Vary is kept")
	}
}

@(test)
test_custom_secure_headers :: proc(t: ^testing.T) {
	sh := Secure_Headers{
		hsts                = "max-age=63072000; includeSubDomains",
		csp                 = "default-src 'self'",
		permissions_policy  = "camera=()",
		cross_origin_opener = "same-origin",
	}
	handlers := []http.Handler{secure_headers(&sh), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, httptest.header(res, "Strict-Transport-Security"), "max-age=63072000; includeSubDomains")
	testing.expect_value(t, httptest.header(res, "Content-Security-Policy"), "default-src 'self'")
	testing.expect_value(t, httptest.header(res, "Permissions-Policy"), "camera=()")
	testing.expect_value(t, httptest.header(res, "Cross-Origin-Opener-Policy"), "same-origin")
	_, has_nosniff := httptest.header(res, "X-Content-Type-Options")
	testing.expect(t, !has_nosniff, "zero-value fields are omitted")
}

@(test)
test_static_headers_make :: proc(t: ^testing.T) {
	h, bad, ok := static_headers_make({}, context.allocator)
	testing.expect(t, ok)
	testing.expect_value(t, bad, "")
	static_headers_destroy(&h)

	h, bad, ok = static_headers_make({"  X-Trim  :   value with spaces  "}, context.allocator)
	testing.expect(t, ok)
	if len(h.headers) == 1 {
		testing.expect_value(t, h.headers[0].name, "X-Trim")
		testing.expect_value(t, h.headers[0].value, "value with spaces")
	}
	static_headers_destroy(&h)

	_, bad, ok = static_headers_make({"X-Ok: 1", "Bad Name: 2"}, context.allocator)
	testing.expect(t, !ok)
	testing.expect_value(t, bad, "Bad Name: 2")

	_, _, ok = static_headers_make({": empty name"}, context.allocator)
	testing.expect(t, !ok)
}

@(test)
test_valid_request_id :: proc(t: ^testing.T) {
	testing.expect(t, valid_request_id("a.b_c:d-E9"))
	testing.expect(t, !valid_request_id(""))
	testing.expect(t, !valid_request_id("a/b"))
	testing.expect(t, valid_request_id(strings.repeat("a", MAX_REQUEST_ID_LEN, context.temp_allocator)))
	testing.expect(t, !valid_request_id(strings.repeat("a", MAX_REQUEST_ID_LEN + 1, context.temp_allocator)))

	id := new_request_id(context.temp_allocator)
	testing.expect_value(t, len(id), 32)
	testing.expect(t, valid_request_id(id))
	testing.expect(t, id != new_request_id(context.temp_allocator))
}

@(test)
test_request_id_unset_without_middleware :: proc(t: ^testing.T) {
	echo :: proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, get_request_id(ctx))
	}
	handlers := []http.Handler{echo}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/", {{REQUEST_ID_HEADER, "ignored"}})
	testing.expect_value(t, res.body, "")
	_, has := httptest.header(res, REQUEST_ID_HEADER)
	testing.expect(t, !has)
}

@(test)
test_client_ip_without_real_ip :: proc(t: ^testing.T) {
	echo :: proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, net.address_to_string(client_ip(ctx), context.temp_allocator))
	}
	handlers := []http.Handler{echo}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/", {{"X-Forwarded-For", "1.2.3.4"}})
	testing.expect_value(t, res.body, "127.0.0.1")
}

@(test)
test_rate_limit_max_keys :: proc(t: ^testing.T) {
	rl: Rate_Limit
	rate_limit_init(&rl, {rate = 100, max_keys = 1}, context.allocator)
	defer rate_limit_destroy(&rl)

	rip := Real_IP{}
	handlers := []http.Handler{real_ip(&rip), rate_limit(&rl), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/", {{"X-Forwarded-For", "1.1.1.1"}})
	testing.expect_value(t, res.status, 200)

	// One key per shard at most, so some new IP among SHARD_COUNT + 1 must be rejected.
	rejected := false
	for i in 0 ..= 32 {
		ip := fmt.tprintf("2.2.%d.%d", i / 256, i % 256)
		res, _ = httptest.get(&ts, "/", {{"X-Forwarded-For", ip}})
		if res.status == 429 {
			rejected = true
			break
		}
	}
	testing.expect(t, rejected, "new clients are rejected once their shard is full")
	testing.expect(t, ratelimit.keyed_len(&rl.keyed) <= ratelimit.SHARD_COUNT)

	res, _ = httptest.get(&ts, "/", {{"X-Forwarded-For", "1.1.1.1"}})
	testing.expect(t, res.status == 200, "known clients keep working")
}

@(test)
test_throttle_disabled :: proc(t: ^testing.T) {
	th := Throttle{limit = 0}
	handlers := []http.Handler{throttle(&th), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	for _ in 0 ..< 3 {
		res, _ := httptest.get(&ts, "/")
		testing.expect_value(t, res.status, 200)
	}
	testing.expect_value(t, sync.atomic_load(&th.in_flight), 0)
}

@(test)
test_strip_slash_preserves_method :: proc(t: ^testing.T) {
	handlers := []http.Handler{strip_slash, ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.post(&ts, "/items/", `{"a":1}`)
	testing.expect_value(t, res.status, 308)
	testing.expect_value(t, httptest.header(res, "Location"), "/items")

	res, _ = httptest.get(&ts, "/?q=1")
	testing.expect_value(t, res.status, 200)
}

@(test)
test_health_without_checks :: proc(t: ^testing.T) {
	h := Health{}
	handlers := []http.Handler{health(&h)}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/")
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, res.body, `{"status":"ok"}`)
	testing.expect_value(t, httptest.header(res, "Cache-Control"), "no-store")
}

@(private="file")
Captured :: struct {
	mu:    sync.Mutex,
	line:  [512]byte,
	len:   int,
	level: log.Level,
}

@(private="file")
captured_level :: proc(t: ^testing.T, al: ^Access_Log) -> (level: log.Level, logged: bool) {
	cap: Captured
	context.logger = log.Logger{
		procedure = proc(data: rawptr, level: log.Level, text: string, options: log.Options, location := #caller_location) {
			c := (^Captured)(data)
			sync.guard(&c.mu)
			c.len = copy(c.line[:], text)
			c.level = level
		},
		data = &cap,
		lowest_level = .Debug,
	}
	handlers := []http.Handler{access_log(al), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	_, _ = httptest.get(&ts, "/")
	httptest.stop(&ts)

	sync.guard(&cap.mu)
	return cap.level, cap.len > 0
}

@(test)
test_access_log_levels :: proc(t: ^testing.T) {
	unset := Access_Log{}
	level, logged := captured_level(t, &unset)
	testing.expect(t, logged)
	testing.expect_value(t, level, log.Level.Info)

	debug := Access_Log{level = .Debug}
	level, logged = captured_level(t, &debug)
	testing.expect(t, logged)
	testing.expect_value(t, level, log.Level.Debug)
}

@(test)
test_access_log_json :: proc(t: ^testing.T) {
	cap: Captured
	logger := log.Logger{
		procedure = proc(data: rawptr, level: log.Level, text: string, options: log.Options, location := #caller_location) {
			c := (^Captured)(data)
			sync.guard(&c.mu)
			c.len = copy(c.line[:], text)
			c.level = level
		},
		data = &cap,
		lowest_level = .Debug,
	}

	al := Access_Log{format = .JSON, level = .Warning}
	handlers := []http.Handler{request_id, access_log(&al), ok_handler}
	ts: httptest.Server
	context.logger = logger
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/j?x=1", {{REQUEST_ID_HEADER, "json-id"}})
	testing.expect_value(t, res.status, 200)

	got: string
	level: log.Level
	deadline := time.tick_now()
	for time.tick_since(deadline) < time.Second {
		sync.lock(&cap.mu)
		got = strings.clone(string(cap.line[:cap.len]), context.temp_allocator)
		level = cap.level
		sync.unlock(&cap.mu)
		if got != "" {
			break
		}
		time.sleep(time.Millisecond)
	}

	Entry :: struct {
		method:      string,
		path:        string,
		status:      int,
		bytes:       int,
		duration_ms: f64,
		ip:          string,
		request_id:  string,
	}
	entry: Entry
	err := json.unmarshal_string(got, &entry, allocator = context.temp_allocator)
	testing.expectf(t, err == nil, "unmarshal %q: %v", got, err)
	testing.expect_value(t, level, log.Level.Warning)
	testing.expect_value(t, entry.method, "GET")
	testing.expect_value(t, entry.path, "/j")
	testing.expect_value(t, entry.status, 200)
	testing.expect_value(t, entry.ip, "127.0.0.1")
	testing.expect_value(t, entry.request_id, "json-id")
	testing.expect(t, entry.bytes > 0)
	testing.expect(t, entry.duration_ms >= 0)
}

@(test)
test_rate_limit_ipv6_by_prefix :: proc(t: ^testing.T) {
	rl: Rate_Limit
	rate_limit_init(&rl, {rate = 0.01, burst = 1}, context.allocator)
	defer rate_limit_destroy(&rl)

	rip := Real_IP{}
	handlers := []http.Handler{real_ip(&rip), rate_limit(&rl), ok_handler}
	ts: httptest.Server
	start(t, &ts, handlers)
	defer httptest.stop(&ts)

	res, _ := httptest.get(&ts, "/", {{"X-Forwarded-For", "2001:db8:1:2::1"}})
	testing.expect_value(t, res.status, 200)
	res, _ = httptest.get(&ts, "/", {{"X-Forwarded-For", "2001:db8:1:2:ffff:ffff:ffff:ffff"}})
	testing.expect_value(t, res.status, 429)
	res, _ = httptest.get(&ts, "/", {{"X-Forwarded-For", "2001:db8:1:3::1"}})
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, ratelimit.keyed_len(&rl.keyed), 2)
}

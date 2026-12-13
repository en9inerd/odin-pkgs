package httptest

import "core:testing"

import http "core:http/server"

@(test)
test_roundtrip :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_get(&r, "/hello/:name", proc(ctx: ^http.Ctx) {
		http.set_header(ctx, "X-Test", "yes")
		http.respond_plain(ctx, http.route_param(ctx, "name"))
	})
	http.route_post(&r, "/echo", http.body_parser, proc(ctx: ^http.Ctx) {
		body, _ := http.body_parser_collect(ctx)
		http.respond_bytes(ctx, body)
	})
	http.route_get(&r, "/chunked", proc(ctx: ^http.Ctx) {
		http.send_chunk(ctx, {transmute([]byte)string("hello, ")})
		http.send_chunk(ctx, {transmute([]byte)string("world")})
		http.respond(ctx)
	})

	handlers := []http.Handler{http.router(&r)}
	ts: Server
	testing.expect(t, start(&ts, handlers))
	defer stop(&ts)

	res, ok := get(&ts, "/hello/odin")
	testing.expect(t, ok)
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, res.body, "odin")
	testing.expect_value(t, header(res, "x-test"), "yes")

	res, ok = post(&ts, "/echo", "payload")
	testing.expect(t, ok)
	testing.expect_value(t, res.body, "payload")

	res, ok = get(&ts, "/chunked")
	testing.expect(t, ok)
	testing.expect_value(t, res.body, "hello, world")

	res, ok = get(&ts, "/missing")
	testing.expect(t, ok)
	testing.expect_value(t, res.status, 404)
}

@(test)
test_parse_response :: proc(t: ^testing.T) {
	res, ok := parse_response("HTTP/1.1 201 Created\r\nA: 1\r\na: 2\r\nContent-Length: 2\r\n\r\nokEXTRA")
	testing.expect(t, ok)
	testing.expect_value(t, res.status, 201)
	testing.expect_value(t, res.reason, "Created")
	testing.expect_value(t, res.body, "ok")
	testing.expect_value(t, len(header_all(res, "A")), 2)

	_, ok = parse_response("garbage")
	testing.expect(t, !ok)
}

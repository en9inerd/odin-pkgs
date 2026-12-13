package httptest

import "core:fmt"
import "core:strings"
import "core:testing"

import http "core:http/server"

@(test)
test_parse_chunked :: proc(t: ^testing.T) {
	res, ok := parse_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\n")
	testing.expect(t, ok)
	testing.expect_value(t, res.body, "hello0123456789")

	_, ok = parse_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel")
	testing.expect(t, !ok, "truncated chunk")
	_, ok = parse_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
	testing.expect(t, !ok, "bad chunk size")
}

@(test)
test_parse_edge_cases :: proc(t: ^testing.T) {
	res, ok := parse_response("HTTP/1.0 204 No Content\r\n\r\n")
	testing.expect(t, ok)
	testing.expect_value(t, res.status, 204)
	testing.expect_value(t, res.body, "")
	testing.expect_value(t, len(res.headers), 0)

	res, ok = parse_response("HTTP/1.1 200 OK\r\nX: y\r\n\r\nuntil close")
	testing.expect(t, ok)
	testing.expect_value(t, res.body, "until close")

	res, ok = parse_response("HTTP/1.1 200\r\nno-colon-line\r\nA:b\r\n\r\n")
	testing.expect(t, ok)
	testing.expect_value(t, res.reason, "")
	testing.expect_value(t, header(res, "a"), "b")
	testing.expect_value(t, len(res.headers), 1)

	_, ok = parse_response("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort")
	testing.expect(t, !ok, "body shorter than Content-Length")
	_, ok = parse_response("HTTP/1.1 200 OK\r\nContent-Length: nan\r\n\r\n")
	testing.expect(t, !ok)
	_, ok = parse_response("HTTP/2 200\r\n\r\n")
	testing.expect(t, !ok)
	_, ok = parse_response("HTTP/1.1 abc OK\r\n\r\n")
	testing.expect(t, !ok)
	_, ok = parse_response("")
	testing.expect(t, !ok)

	testing.expect_value(t, len(header_all(res, "missing")), 0)
	_, has := header(res, "missing")
	testing.expect(t, !has)
}

@(test)
test_independent_servers :: proc(t: ^testing.T) {
	a_handlers := []http.Handler{proc(ctx: ^http.Ctx) { http.respond_plain(ctx, "a") }}
	b_handlers := []http.Handler{proc(ctx: ^http.Ctx) { http.respond_plain(ctx, "b") }}
	a, b: Server
	testing.expect(t, start(&a, a_handlers))
	defer stop(&a)
	testing.expect(t, start(&b, b_handlers))
	defer stop(&b)

	testing.expect(t, a.port != b.port)
	testing.expect_value(t, url(&a, "/x"), fmt.tprintf("http://127.0.0.1:%d/x", a.port))
	testing.expect_value(t, url(&b), fmt.tprintf("http://127.0.0.1:%d/", b.port))

	res, _ := get(&a, "/")
	testing.expect_value(t, res.body, "a")
	res, _ = get(&b, "/")
	testing.expect_value(t, res.body, "b")
}

@(test)
test_request_framing :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_all(&r, "/echo", http.body_parser, proc(ctx: ^http.Ctx) {
		body, _ := http.body_parser_collect(ctx)
		clen, _, _ := http.get_content_length_header(&ctx.req)
		host := http.get_header(ctx, .Host) or_else ""
		conn := http.get_header(ctx, .Connection) or_else ""
		http.respond_plain(ctx, fmt.tprintf("%s|%d|%s|%s|%s", http.method_string(ctx.req.line.method), clen, host, conn, string(body)))
	})
	handlers := []http.Handler{http.router(&r)}
	ts: Server
	testing.expect(t, start(&ts, handlers))
	defer stop(&ts)

	res, _ := request(&ts, "PUT", "/echo", body = "abc")
	testing.expect_value(t, res.body, fmt.tprintf("PUT|3|127.0.0.1:%d|close|abc", ts.port))

	res, _ = request(&ts, "POST", "/echo", {{"Transfer-Encoding", "chunked"}}, "3\r\nxyz\r\n0\r\n\r\n")
	testing.expect(t, strings.has_suffix(res.body, "|xyz"), "explicit framing is not overridden")

	res, _ = raw(&ts, "NOT A REQUEST\r\n\r\n")
	testing.expect(t, res.status < 200 || res.status >= 400, "malformed requests are not served")
	res, _ = request(&ts, "GET", "/echo")
	testing.expect(t, strings.has_prefix(res.body, "GET|"), "server keeps serving after a malformed request")
}

@(test)
test_start_after_stop :: proc(t: ^testing.T) {
	handlers := []http.Handler{proc(ctx: ^http.Ctx) { http.respond_plain(ctx, "up") }}
	for _ in 0 ..< 2 {
		ts: Server
		testing.expect(t, start(&ts, handlers))
		res, ok := get(&ts, "/")
		testing.expect(t, ok)
		testing.expect_value(t, res.body, "up")
		stop(&ts)
	}
}

package client

import "core:fmt"
import "core:nbio"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"
import curl "vendor:curl"

@(private="file")
Slow :: struct {
	ctx:   ^http.Ctx,
	timer: ^nbio.Operation,
}

@(private="file")
SLOW_DELAY :: 3 * time.Second

@(private="file")
count_hits: int

@(private="file")
edge_router :: proc(r: ^http.Router) {
	http.route_all(r, "/echo", http.body_parser, proc(ctx: ^http.Ctx) {
		body, _ := http.body_parser_collect(ctx)
		method := http.method_string(ctx.req.line.method)
		_ = http.set_header(ctx, "X-Method", method)
		_ = http.set_header(ctx, "X-UA", http.get_header(ctx, .User_Agent) or_else "")
		_ = http.set_header(ctx, "X-Trace", http.get_header(ctx, "X-Trace") or_else "")
		http.respond_plain(ctx, fmt.tprintf("%s %s", method, string(body)))
	})
	http.route_get(r, "/cookies", proc(ctx: ^http.Ctx) {
		_ = http.set_cookie(ctx, http.Cookie{name = "a", value = "1"})
		_ = http.set_cookie(ctx, http.Cookie{name = "b", value = "2"})
		http.respond_plain(ctx, "ok")
	})
	http.route_get(r, "/hop", proc(ctx: ^http.Ctx) {
		_ = http.set_header(ctx, .Location, "/echo")
		_ = http.set_header(ctx, "X-Hop", "yes")
		ctx.res.status = .Moved_Permanently
		http.respond(ctx)
	})
	http.route_get(r, "/loop", proc(ctx: ^http.Ctx) {
		_ = http.set_header(ctx, .Location, "/loop")
		ctx.res.status = .Found
		http.respond(ctx)
	})
	http.route_get(r, "/to-file", proc(ctx: ^http.Ctx) {
		_ = http.set_header(ctx, .Location, "file:///etc/hosts")
		ctx.res.status = .Found
		http.respond(ctx)
	})
	http.route_get(r, "/count", proc(ctx: ^http.Ctx) {
		sync.atomic_add(&count_hits, 1)
		http.respond_plain(ctx, "counted")
	})
	http.route_get(r, "/bad", proc(ctx: ^http.Ctx) {
		ctx.res.status = .Bad_Request
		http.respond_plain(ctx, strings.repeat("e", 2000, context.temp_allocator))
	})
	http.route_get(r, "/slow", proc(ctx: ^http.Ctx) {
		s := new_clone(Slow{ctx = ctx}, http.transaction_allocator(ctx))
		_ = http.response_defer(ctx, s, proc(_: ^http.Ctx, s: ^Slow) {
			nbio.remove(s.timer)
		})
		s.timer = nbio.timeout_poly(SLOW_DELAY, s, proc(_: ^nbio.Operation, s: ^Slow) {
			context.temp_allocator = http.temp_allocator(s.ctx)
			s.timer = nil
			http.respond_plain(s.ctx, "finally")
		})
	})
}

@(private="file")
with_server :: proc(t: ^testing.T, body: proc(t: ^testing.T, cl: ^Client)) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	edge_router(&r)
	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)
	defer thread_cleanup()

	cl := Client{base_url = httptest.url(&ts, "")}
	body(t, &cl)
}

@(test)
test_methods :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		res, _ := put(cl, "/echo", transmute([]byte)string("p"), "text/plain")
		testing.expect_value(t, string(res.body), "PUT p")

		res, _ = patch(cl, "/echo", transmute([]byte)string("q"), "text/plain")
		testing.expect_value(t, string(res.body), "PATCH q")

		res, _ = post(cl, "/echo", nil, "")
		testing.expect_value(t, string(res.body), "POST ")

		res, _ = request(cl, {method = "OPTIONS", url = "/echo"})
		testing.expect_value(t, header(res, "X-Method"), "OPTIONS")

		res, _ = request(cl, {url = "/echo"})
		testing.expect_value(t, string(res.body), "GET ")

		res, _ = request(cl, {method = "HEAD", url = "/echo"})
		testing.expect_value(t, res.status, 200)
		testing.expect_value(t, header(res, "X-Method"), "HEAD")
		testing.expect_value(t, len(res.body), 0)
	})
}

@(private="file")
Doc :: struct {
	v: int,
}

@(test)
test_json_methods :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		// /echo answers in plain text: fine with a nil `out`, a decode error otherwise.
		err := put_json(cl, "/echo", Doc{1}, nil)
		testing.expect_value(t, err.kind, Error_Kind.None)
		testing.expect_value(t, err.status, 200)
		err = patch_json(cl, "/echo", Doc{2}, nil)
		testing.expect_value(t, err.kind, Error_Kind.None)

		out: Doc
		err = put_json(cl, "/echo", Doc{3}, &out)
		testing.expect_value(t, err.kind, Error_Kind.Decode)

		p: rawptr
		err = post_json(cl, "/echo", p, nil)
		testing.expect_value(t, err.kind, Error_Kind.Encode)

		err = get_json(cl, "/bad", &out)
		testing.expect_value(t, err.kind, Error_Kind.Status)
		testing.expect_value(t, err.status, 400)
		testing.expect_value(t, len(err.message), 1024)
	})
}

@(test)
test_headers :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		cl.user_agent = "odin-pkgs-test/1"
		base := []Header{{"X-Trace", "base"}}
		cl.headers = base
		defer cl.headers = nil
		res, _ := get(cl, "/echo")
		testing.expect_value(t, header(res, "X-UA"), "odin-pkgs-test/1")
		testing.expect_value(t, header(res, "X-Trace"), "base")

		res, _ = get(cl, "/cookies")
		cookies := 0
		for h in res.headers {
			if strings.equal_fold(h.name, "Set-Cookie") {
				cookies += 1
			}
		}
		testing.expect_value(t, cookies, 2)
		_, missing := header(res, "X-Not-There")
		testing.expect(t, !missing)
	})
}

@(test)
test_redirect_headers_and_limit :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		cl.follow_redirects = true
		res, err := get(cl, "/hop")
		testing.expect_value(t, err.kind, Error_Kind.None)
		testing.expect_value(t, res.status, 200)
		_, has_hop := header(res, "X-Hop")
		testing.expect(t, !has_hop, "only the final response's headers are kept")

		cl.max_redirects = 2
		_, err = get(cl, "/loop")
		testing.expect_value(t, err.kind, Error_Kind.Transport)
		testing.expect(t, err.message != "")
	})
}

@(test)
test_timeout :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		cl.timeout = 200 * time.Millisecond
		start := time.tick_now()
		_, err := get(cl, "/slow")
		testing.expect_value(t, err.kind, Error_Kind.Timeout)
		testing.expect(t, time.tick_since(start) < SLOW_DELAY)
	})
}

@(test)
test_cancel_in_flight :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		cancel := false
		canceller := thread.create_and_start_with_poly_data(&cancel, proc(c: ^bool) {
			time.sleep(100 * time.Millisecond)
			sync.atomic_store(c, true)
		})
		defer {
			thread.join(canceller)
			thread.destroy(canceller)
		}

		start := time.tick_now()
		_, err := request(cl, {url = "/slow", cancel = &cancel})
		testing.expect_value(t, err.kind, Error_Kind.Canceled)
		testing.expect(t, time.tick_since(start) < SLOW_DELAY)
	})
}

@(test)
test_only_http_protocols :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		res, err := get(cl, "file:///etc/hosts")
		testing.expect_value(t, err.kind, Error_Kind.Transport)
		testing.expect_value(t, err.curl_code, curl.code.E_UNSUPPORTED_PROTOCOL)
		testing.expect_value(t, len(res.body), 0)

		cl.follow_redirects = true
		res, err = get(cl, "/to-file")
		testing.expect(t, err.kind != .None, "redirects to file:// are refused")
		testing.expect_value(t, len(res.body), 0)
	})
}

@(test)
test_rejects_malformed_headers :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, cl: ^Client) {
		bad := [][]Header{
			{{"X-A", "1\r\nX-Injected: yes"}},
			{{"X-A", "1\nX-Injected: yes"}},
			{{"X-A", "nul\x00byte"}},
			{{"Bad Name", "v"}},
			{{"X-A:B", "v"}},
			{{"", "v"}},
		}
		for headers in bad {
			_, err := get(cl, "/count", headers)
			testing.expectf(t, err.kind == .Invalid_Request, "%v: got %v", headers, err.kind)
		}

		base := []Header{{"X-Base", "ok\r\nX-Injected: yes"}}
		cl.headers = base
		_, err := get(cl, "/count")
		testing.expect_value(t, err.kind, Error_Kind.Invalid_Request)
		cl.headers = nil

		testing.expect_value(t, sync.atomic_load(&count_hits), 0)

		res, ok_err := get(cl, "/count", {{"X-Fine", "tabs\tand spaces are allowed"}})
		testing.expect_value(t, ok_err.kind, Error_Kind.None)
		testing.expect_value(t, string(res.body), "counted")
	})
}

package httpjson

import "core:fmt"
import "core:testing"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"
import "pkgs:validator"

@(private="file")
Echo :: struct {
	title: string,
}

@(private="file")
routes :: proc(r: ^http.Router) {
	http.route_get(r, "/unmarshalable", proc(ctx: ^http.Ctx) {
		p: rawptr
		_ = respond(ctx, .OK, p)
	})
	http.route_get(r, "/not-found", proc(ctx: ^http.Ctx) {
		respond_error(ctx, .Not_Found, details = "no such note")
	})
	http.route_post(r, "/no-body-parser", proc(ctx: ^http.Ctx) {
		e: Echo
		if decode_or_respond(ctx, &e) {
			respond(ctx, .OK, e)
		}
	})
	http.route_post(r, "/lenient", http.body_parser, proc(ctx: ^http.Ctx) {
		e: Echo
		if decode_or_respond(ctx, &e, require_content_type = false) {
			respond(ctx, .OK, e)
		}
	})
	http.route_post(r, "/guarded", require_json, proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, "passed")
	})
	http.route_get(r, "/guarded", require_json, proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, "passed")
	})
	http.route_get(r, "/invalid", proc(ctx: ^http.Ctx) {
		v: validator.Validator
		validator.init(&v)
		validator.add_error(&v, "token expired")
		respond_invalid(ctx, &v, .Unprocessable_Content, "cannot process")
	})
	http.route_get(r, "/range", proc(ctx: ^http.Ctx) {
		from, to, bad, ok := query_time_range(ctx)
		if !ok {
			respond_error(ctx, .Bad_Request, details = bad)
			return
		}
		http.respond_plain(ctx, fmt.tprint(time.to_unix_seconds(from), time.to_unix_seconds(to)))
	})
	http.route_get(r, "/custom-range", proc(ctx: ^http.Ctx) {
		_, _, bad, ok := query_time_range(ctx, "since", "until")
		http.respond_plain(ctx, "ok" if ok else bad)
	})
}

@(private="file")
with_server :: proc(t: ^testing.T, body: proc(t: ^testing.T, ts: ^httptest.Server)) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	routes(&r)
	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers), "server must start")
	defer httptest.stop(&ts)
	body(t, &ts)
}

@(test)
test_respond_marshal_failure :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, ts: ^httptest.Server) {
		res, _ := httptest.get(ts, "/unmarshalable")
		testing.expect_value(t, res.status, 500)
		testing.expect_value(t, res.body, `{"code":500,"message":"internal server error"}`)
		testing.expect_value(t, httptest.header(res, "Content-Type"), "application/json")
	})
}

@(test)
test_respond_error_defaults :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, ts: ^httptest.Server) {
		res, _ := httptest.get(ts, "/not-found")
		testing.expect_value(t, res.status, 404)
		testing.expect_value(t, res.body, `{"code":404,"message":"not found","details":"no such note"}`)
	})
}

@(test)
test_decode_without_body_parser :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, ts: ^httptest.Server) {
		res, _ := httptest.post(ts, "/no-body-parser", `{"title":"x"}`, {{"Content-Type", "application/json"}})
		testing.expect_value(t, res.status, 500)
		testing.expect_value(t, res.body, `{"code":500,"message":"internal server error","details":"request body unavailable"}`)
	})
}

@(test)
test_decode_lenient_content_type :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, ts: ^httptest.Server) {
		res, _ := httptest.post(ts, "/lenient", `{"title":"plain"}`, {{"Content-Type", "text/plain"}})
		testing.expect_value(t, res.status, 200)
		testing.expect_value(t, res.body, `{"title":"plain"}`)

		res, _ = httptest.post(ts, "/lenient", `{"title":"none"}`)
		testing.expect_value(t, res.status, 200)

		res, _ = httptest.post(ts, "/lenient", ``)
		testing.expect_value(t, res.status, 400)
		testing.expect_value(t, res.body, `{"code":400,"message":"request body is empty"}`)

		res, _ = httptest.post(ts, "/lenient", `{"title":`)
		testing.expect_value(t, res.status, 400)
		testing.expect_value(t, res.body, `{"code":400,"message":"invalid json"}`)

		res, _ = httptest.post(ts, "/lenient", `{"title":42}`)
		testing.expect_value(t, res.status, 400)
	})
}

@(test)
test_require_json_bodyless :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, ts: ^httptest.Server) {
		res, _ := httptest.get(ts, "/guarded")
		testing.expect_value(t, res.body, "passed")

		res, _ = httptest.post(ts, "/guarded", "")
		testing.expect_value(t, res.body, "passed")

		res, _ = httptest.post(ts, "/guarded", "x=1", {{"Content-Type", "application/x-www-form-urlencoded"}})
		testing.expect_value(t, res.status, 415)

		res, _ = httptest.post(ts, "/guarded", "{}", {{"Content-Type", "application/+json"}})
		testing.expect_value(t, res.status, 415)

		res, _ = httptest.raw(ts,
			"POST /guarded HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n1\r\na\r\n0\r\n\r\n")
		testing.expect_value(t, res.status, 415)
	})
}

@(test)
test_respond_invalid_custom :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, ts: ^httptest.Server) {
		res, _ := httptest.get(ts, "/invalid")
		testing.expect_value(t, res.status, 422)
		testing.expect_value(t, res.body, `{"code":422,"message":"cannot process","fieldErrors":{},"nonFieldErrors":["token expired"]}`)
	})
}

@(test)
test_query_time_range :: proc(t: ^testing.T) {
	with_server(t, proc(t: ^testing.T, ts: ^httptest.Server) {
		res, _ := httptest.get(ts, "/range?from=20240101&to=2024-01-02T00:00:00Z")
		testing.expect_value(t, res.status, 200)
		testing.expect_value(t, res.body, "1704067200 1704153600")

		res, _ = httptest.get(ts, "/range?to=20240101")
		testing.expect_value(t, res.status, 400)
		testing.expect_value(t, res.body, `{"code":400,"message":"bad request","details":"from"}`)

		res, _ = httptest.get(ts, "/range?from=20240101&to=yesterday")
		testing.expect_value(t, res.body, `{"code":400,"message":"bad request","details":"to"}`)

		res, _ = httptest.get(ts, "/range?from=20241301&to=20240101")
		testing.expect_value(t, res.body, `{"code":400,"message":"bad request","details":"from"}`)

		res, _ = httptest.get(ts, "/custom-range?since=20240101")
		testing.expect_value(t, res.body, "until")
		res, _ = httptest.get(ts, "/custom-range?since=20240101&until=20240102")
		testing.expect_value(t, res.body, "ok")
	})
}

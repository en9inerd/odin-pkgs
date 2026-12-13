package httpjson

import "core:strings"
import "core:testing"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"
import "pkgs:validator"

@(private="file")
Input :: struct {
	title: string,
	count: int,
}

@(private="file")
create :: proc(ctx: ^http.Ctx) {
	in_: Input
	strict, _, _ := http.query_get_bool(ctx, "strict")
	if !decode_or_respond(ctx, &in_, strict = strict) {
		return
	}

	v: validator.Validator
	validator.init(&v)
	validator.check(&v, validator.not_blank(in_.title), "title", "must not be blank")
	validator.check(&v, validator.between(in_.count, 1, 10), "count", "must be between 1 and 10")
	if !validator.valid(v) {
		respond_invalid(ctx, &v)
		return
	}
	respond(ctx, .Created, in_)
}

@(test)
test_decode_and_respond :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_post(&r, "/items", require_json, http.body_parser, create)
	http.route_get(&r, "/missing", proc(ctx: ^http.Ctx) { respond_error(ctx, .Not_Found) })
	http.route_get(&r, "/teapot", proc(ctx: ^http.Ctx) { respond_error(ctx, .Im_A_Teapot, "short and stout", "tip me over") })

	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)

	JSON :: httptest.Header{"Content-Type", "application/json; charset=utf-8"}

	res, _ := httptest.post(&ts, "/items", `{"title":"hi","count":3}`, {JSON})
	testing.expect_value(t, res.status, 201)
	testing.expect_value(t, res.body, `{"title":"hi","count":3}`)
	testing.expect(t, strings.has_prefix(httptest.header(res, "Content-Type"), "application/json"))

	res, _ = httptest.post(&ts, "/items", `{"title":"hi","count":3}`, {{"Content-Type", "text/plain"}})
	testing.expect_value(t, res.status, 415)
	testing.expect_value(t, res.body, `{"code":415,"message":"expected application/json"}`)

	res, _ = httptest.post(&ts, "/items", `{"title":`, {JSON})
	testing.expect_value(t, res.status, 400)
	testing.expect_value(t, res.body, `{"code":400,"message":"invalid json"}`)

	res, _ = httptest.post(&ts, "/items", `{"title":"","count":99}`, {JSON})
	testing.expect_value(t, res.status, 400)
	testing.expect(t, strings.contains(res.body, `"fieldErrors":{`))
	testing.expect(t, strings.contains(res.body, `"title":["must not be blank"]`))
	testing.expect(t, strings.contains(res.body, `"count":["must be between 1 and 10"]`))

	res, _ = httptest.post(&ts, "/items?strict=true", `{"title":"a","count":1,"extra":1}`, {JSON})
	testing.expect_value(t, res.status, 400)
	res, _ = httptest.post(&ts, "/items", `{"title":"a","count":1,"extra":1}`, {JSON})
	testing.expect_value(t, res.status, 201)

	res, _ = httptest.request(&ts, "POST", "/items", {JSON, {"Content-Length", "0"}})
	testing.expect_value(t, res.status, 400)
	testing.expect_value(t, res.body, `{"code":400,"message":"request body is empty"}`)

	res, _ = httptest.get(&ts, "/missing")
	testing.expect_value(t, res.status, 404)
	testing.expect_value(t, res.body, `{"code":404,"message":"not found"}`)

	res, _ = httptest.get(&ts, "/teapot")
	testing.expect_value(t, res.body, `{"code":418,"message":"short and stout","details":"tip me over"}`)
}

@(test)
test_json_content_types :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_post(&r, "/ct", proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, "yes" if is_json_request(ctx) else "no")
	})
	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)

	cases := []struct{ ct, want: string }{
		{"application/json", "yes"},
		{"Application/JSON; charset=utf-8", "yes"},
		{"application/problem+json", "yes"},
		{"application/+json", "no"},
		{"text/json", "no"},
		{"application/jsonp", "no"},
	}
	for c in cases {
		res, _ := httptest.post(&ts, "/ct", "{}", {{"Content-Type", c.ct}})
		testing.expectf(t, res.body == c.want, "%q: got %q", c.ct, res.body)
	}
}

@(test)
test_parse_time :: proc(t: ^testing.T) {
	want := time.datetime_to_time(2024, 3, 9, 14, 30, 5) or_else time.Time{}
	cases := []string{"2024-03-09T14:30:05Z", "2024-03-09T16:30:05+02:00", "2024-03-09T14:30:05"}
	for s in cases {
		got, ok := parse_time(s)
		testing.expectf(t, ok && got == want, "%q -> %v %v", s, got, ok)
	}

	frac, ok := parse_time("2024-03-09T14:30:05.5")
	testing.expect(t, ok)
	testing.expect_value(t, time.diff(want, frac), 500 * time.Millisecond)

	minute, _ := parse_time("2024-03-09T14:30")
	testing.expect_value(t, time.diff(minute, want), 5 * time.Second)

	day, _ := parse_time("20240309")
	testing.expect_value(t, time.diff(day, want), 14 * time.Hour + 30 * time.Minute + 5 * time.Second)

	for s in ([]string{"", "2024", "2024-03-09", "2024-03-09T14:30:5", "2024-13-09T00:00", "2024030x", "2024-03-09T14:30:05.", "2024-03-09T14:30:05Zjunk"}) {
		_, bad_ok := parse_time(s)
		testing.expectf(t, !bad_ok, "%q should fail", s)
	}
}

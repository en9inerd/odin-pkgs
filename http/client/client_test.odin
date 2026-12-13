package client

import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import http "core:http/server"
import "pkgs:http/httptest"
import "pkgs:retry"

@(private="file")
Item :: struct {
	id:   int,
	name: string,
}

@(private="file")
api_router :: proc(r: ^http.Router) {
	http.route_get(r, "/items/:id", proc(ctx: ^http.Ctx) {
		id, _ := http.route_param_int(ctx, "id")
		if id == 404 {
			ctx.res.status = .Not_Found
			http.respond_plain(ctx, "no such item")
			return
		}
		_ = http.set_header(ctx, "X-Echo-Auth", http.get_header(ctx, .Authorization) or_else "")
		_ = http.respond_json(ctx, Item{id = id, name = "widget"})
	})
	http.route_post(r, "/items", http.body_parser, proc(ctx: ^http.Ctx) {
		body, _ := http.body_parser_collect(ctx)
		ctx.res.status = .Created
		_ = http.set_header(ctx, .Content_Type, http.get_header(ctx, .Content_Type) or_else "")
		http.respond_bytes(ctx, body)
	})
	http.route_delete(r, "/items/:id", proc(ctx: ^http.Ctx) {
		ctx.res.status = .No_Content
		http.respond(ctx)
	})
	http.route_get(r, "/big", proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, strings.repeat("x", 10_000, context.temp_allocator))
	})
	http.route_get(r, "/redirect", proc(ctx: ^http.Ctx) {
		_ = http.set_header(ctx, .Location, "/items/7")
		ctx.res.status = .Found
		http.respond(ctx)
	})
	http.route_get(r, "/health", proc(ctx: ^http.Ctx) { http.respond_plain(ctx, "ok") })
	http.route_get(r, "/sick", proc(ctx: ^http.Ctx) {
		ctx.res.status = .Service_Unavailable
		http.respond(ctx)
	})
}

@(test)
test_build_url :: proc(t: ^testing.T) {
	testing.expect_value(t, build_url("", "/x"), "/x")
	testing.expect_value(t, build_url("http://h", ""), "http://h")
	testing.expect_value(t, build_url("http://h/", "/x"), "http://h/x")
	testing.expect_value(t, build_url("http://h", "x"), "http://h/x")
	testing.expect_value(t, build_url("http://h/api", "/x"), "http://h/api/x")
	testing.expect_value(t, build_url("http://h", "https://other/y"), "https://other/y")
}

@(test)
test_requests :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	api_router(&r)
	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)
	defer thread_cleanup()

	cl := Client{base_url = httptest.url(&ts, ""), headers = {{"Authorization", "Bearer t0k"}}}

	res, err := get(&cl, "/items/3")
	testing.expect_value(t, err.kind, Error_Kind.None)
	testing.expect_value(t, res.status, 200)
	testing.expect_value(t, string(res.body), `{"id":3,"name":"widget"}`)
	testing.expect_value(t, header(res, "x-echo-auth"), "Bearer t0k")

	res, err = post(&cl, "/items", transmute([]byte)string("raw"), "text/plain")
	testing.expect_value(t, res.status, 201)
	testing.expect_value(t, string(res.body), "raw")
	testing.expect_value(t, header(res, "Content-Type"), "text/plain")

	res, err = delete_(&cl, "/items/3")
	testing.expect_value(t, res.status, 204)

	res, err = get(&cl, "/redirect")
	testing.expect_value(t, res.status, 302)
	follow := cl
	follow.follow_redirects = true
	res, err = get(&follow, "/redirect")
	testing.expect_value(t, res.status, 200)
	testing.expect(t, strings.contains(string(res.body), `"id":7`))

	small := cl
	small.max_body_size = 1000
	_, err = get(&small, "/big")
	testing.expect_value(t, err.kind, Error_Kind.Too_Large)

	_, err = get(&cl, "http://127.0.0.1:1/unreachable")
	testing.expect_value(t, err.kind, Error_Kind.Transport)
	testing.expect(t, err.message != "")
}

@(test)
test_json :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	api_router(&r)
	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)
	defer thread_cleanup()

	cl := Client{base_url = httptest.url(&ts, "")}

	item: Item
	err := get_json(&cl, "/items/5", &item)
	testing.expect_value(t, err.kind, Error_Kind.None)
	testing.expect_value(t, item.id, 5)
	testing.expect_value(t, item.name, "widget")

	echoed: Item
	err = post_json(&cl, "/items", Item{id = 9, name = "gadget"}, &echoed)
	testing.expect_value(t, err.kind, Error_Kind.None)
	testing.expect_value(t, err.status, 201)
	testing.expect_value(t, echoed.name, "gadget")

	err = get_json(&cl, "/items/404", &item)
	testing.expect_value(t, err.kind, Error_Kind.Status)
	testing.expect_value(t, err.status, 404)
	testing.expect_value(t, err.message, "no such item")

	err = get_json(&cl, "/big", &item)
	testing.expect_value(t, err.kind, Error_Kind.Decode)

	err = delete_json(&cl, "/items/1", nil)
	testing.expect_value(t, err.kind, Error_Kind.None)
}

@(test)
test_health_check :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	api_router(&r)
	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)
	defer thread_cleanup()

	testing.expect_value(t, health_check(httptest.url(&ts, "/health")).kind, Error_Kind.None)
	err := health_check(httptest.url(&ts, "/sick"))
	testing.expect_value(t, err.kind, Error_Kind.Status)
	testing.expect_value(t, err.status, 503)
}

@(private="file")
Poll_State :: struct {
	offsets: [dynamic]string,
	hits:    int,
}

@(private="file")
poll_hits: int

@(test)
test_poll :: proc(t: ^testing.T) {
	r := http.router_make(context.allocator)
	defer http.router_destroy(r)
	http.route_get(&r, "/updates", proc(ctx: ^http.Ctx) {
		n := sync.atomic_add(&poll_hits, 1)
		if n == 1 { // second request fails once to exercise the retry path
			ctx.res.status = .Service_Unavailable
			http.respond(ctx)
			return
		}
		offset, _ := http.query_get(ctx, "offset")
		http.respond_plain(ctx, offset if offset != "" else "start")
	})
	handlers := []http.Handler{http.router(&r)}
	ts: httptest.Server
	testing.expect(t, httptest.start(&ts, handlers))
	defer httptest.stop(&ts)
	defer thread_cleanup()

	state: Poll_State
	defer {
		for s in state.offsets { delete(s) }
		delete(state.offsets)
	}

	cl := Client{base_url = httptest.url(&ts, "")}
	cfg := Poll_Config{
		max_retries = 3,
		retry = retry.Strategy{initial_delay = time.Millisecond, multiplier = 1},
	}
	err := poll(&cl, "/updates", &state, proc(data: rawptr, res: Response, next_url: ^string) -> Poll_Action {
		s := (^Poll_State)(data)
		append(&s.offsets, strings.clone(string(res.body)))
		s.hits += 1
		if s.hits == 3 {
			return .Stop
		}
		next_url^ = strings.concatenate({"/updates?offset=", string(res.body), "x"}, context.temp_allocator)
		return .Continue
	}, cfg)

	testing.expect_value(t, err.kind, Error_Kind.None)
	testing.expect_value(t, len(state.offsets), 3)
	if len(state.offsets) == 3 {
		testing.expect_value(t, state.offsets[0], "start")
		testing.expect_value(t, state.offsets[1], "startx")
		testing.expect_value(t, state.offsets[2], "startxx")
	}
}

@(test)
test_poll_gives_up_and_cancel :: proc(t: ^testing.T) {
	cl := Client{}
	defer thread_cleanup()
	cfg := Poll_Config{max_retries = 2, retry = retry.Strategy{initial_delay = time.Millisecond, multiplier = 1}}
	err := poll(&cl, "http://127.0.0.1:1/never", nil, proc(_: rawptr, _: Response, _: ^string) -> Poll_Action { return .Stop }, cfg)
	defer delete(err.message)
	testing.expect_value(t, err.kind, Error_Kind.Transport)

	cancel: bool
	canceller := thread.create_and_start_with_poly_data(&cancel, proc(c: ^bool) {
		time.sleep(50 * time.Millisecond)
		sync.atomic_store(c, true)
	})
	defer thread.destroy(canceller)
	slow := Poll_Config{max_retries = -1, retry = retry.Strategy{initial_delay = 10 * time.Second}}
	start := time.tick_now()
	err2 := poll(&cl, "http://127.0.0.1:1/never", nil, proc(_: rawptr, _: Response, _: ^string) -> Poll_Action { return .Stop }, slow, &cancel)
	thread.join(canceller)
	testing.expect_value(t, err2.kind, Error_Kind.None)
	testing.expect(t, time.tick_since(start) < 3 * time.Second)
}

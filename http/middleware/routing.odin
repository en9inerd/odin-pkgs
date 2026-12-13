package middleware

import "core:encoding/json"
import "core:fmt"
import "core:strings"

import http "core:http/server"

/*
Redirects `/path/` to `/path` with `308 Permanent Redirect` (method and body preserved), keeping
the query string. `/` itself is left alone.
*/
strip_slash :: proc(ctx: ^http.Ctx, next: []http.Handler) {
	path, sep, query := strings.partition(ctx.req.line.target, "?")
	if len(path) <= 1 || path[len(path) - 1] != '/' {
		http.handle(next, ctx)
		return
	}
	trimmed := strings.trim_right(path, "/")
	if trimmed == "" {
		trimmed = "/"
	}
	location := fmt.tprintf("%s%s%s", trimmed, sep, query) if sep != "" else trimmed
	_ = http.set_header(ctx, .Location, location)
	ctx.res.status = .Permanent_Redirect
	http.respond(ctx)
}

/*
A named health probe. It runs on the server's event loop, so it must not block: check cached
state (such as a flag updated by a background thread), not a live database round trip.
*/
Health_Check :: struct {
	name:  string,
	data:  rawptr,
	check: proc(data: rawptr) -> (ok: bool, msg: string),
}

Health :: struct {
	checks: []Health_Check,
}

@(private)
_Health_Result :: struct {
	status: string            `json:"status"`,
	checks: map[string]string `json:"checks,omitempty"`,
}

/*
A terminal handler for a health route, for example `http.route_get(&r, "/healthz", middleware.health(&h))`.
Responds `200 {"status":"ok"}`, or `503` with `"status":"fail"` and per-check messages.
*/
@(require_results)
health :: proc(h: ^Health) -> http.Handler {
	return http.handler_with_data(h, proc(data: rawptr, ctx: ^http.Ctx) {
		h := (^Health)(data)
		res := _Health_Result{status = "ok"}
		if len(h.checks) > 0 {
			res.checks = make(map[string]string, context.temp_allocator)
		}
		for c in h.checks {
			ok, msg := c.check(c.data)
			if !ok {
				res.status = "fail"
			}
			res.checks[c.name] = msg if msg != "" else ("ok" if ok else "fail")
		}
		if res.status != "ok" {
			ctx.res.status = .Service_Unavailable
		}
		_ = http.set_header(ctx, .Cache_Control, "no-store")
		if http.respond_json(ctx, res, json.Marshal_Options{}) != nil {
			_respond_status(ctx, .Internal_Server_Error, "internal server error\n")
		}
	})
}

/* A health handler with no checks: always `200 {"status":"ok"}`. */
health_ok :: proc(ctx: ^http.Ctx) {
	_ = http.set_header(ctx, .Cache_Control, "no-store")
	_ = http.set_header(ctx, .Content_Type, "application/json")
	http.respond_plain(ctx, `{"status":"ok"}`)
}

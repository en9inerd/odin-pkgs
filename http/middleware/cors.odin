package middleware

import "base:runtime"
import "core:strconv"
import "core:strings"

import http "core:http/server"

Cors_Config :: struct {
	// Allowed origins, compared exactly (scheme, host, and port). `{"*"}` allows any origin.
	// Empty disables the middleware unless `allow_origin` is set.
	origins:         []string,
	// Optional dynamic check, consulted when an origin is not in `origins`.
	allow_origin:    proc(origin: string) -> bool,
	// Methods allowed in preflight responses. Empty means GET, HEAD, POST, PUT, PATCH, DELETE.
	methods:         []string,
	// Request headers allowed in preflight responses. Empty means `Content-Type`, because a JSON
	// `Content-Type` is not CORS-safelisted and would otherwise block most API calls.
	headers:         []string,
	// Response headers the browser may read.
	exposed_headers: []string,
	// Preflight cache duration in seconds. Zero means 86400; negative omits the header.
	max_age:         int,
	// Sends `Access-Control-Allow-Credentials: true`. Not allowed together with origin `"*"`.
	credentials:     bool,
}

/* Precomputed CORS policy. Initialize with `cors_init`; must outlive the server. */
Cors :: struct {
	cfg:        Cors_Config,
	any_origin: bool,
	methods:    string,
	headers:    string,
	exposed:    string,
	max_age:    string,
	allocator:  runtime.Allocator,
}

/* Panics if `credentials` is combined with origin `"*"` (forbidden by the Fetch standard). */
cors_init :: proc(c: ^Cors, cfg: Cors_Config, allocator := context.allocator) {
	c.cfg       = cfg
	c.allocator = allocator
	for o in cfg.origins {
		if o == "*" {
			c.any_origin = true
		}
	}
	assert(!(c.any_origin && cfg.credentials), "cors: credentials cannot be used with origin \"*\"")

	DEFAULT_METHODS :: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
	c.methods, _ = strings.join(cfg.methods if len(cfg.methods) > 0 else DEFAULT_METHODS, ", ", allocator)
	c.headers, _ = strings.join(cfg.headers if len(cfg.headers) > 0 else {"Content-Type"}, ", ", allocator)
	c.exposed, _ = strings.join(cfg.exposed_headers, ", ", allocator)

	if cfg.max_age >= 0 {
		buf: [32]byte
		c.max_age, _ = strings.clone(strconv.write_int(buf[:], i64(cfg.max_age if cfg.max_age > 0 else 86400), 10), allocator)
	}
}

cors_destroy :: proc(c: ^Cors) {
	delete(c.methods, c.allocator)
	delete(c.headers, c.allocator)
	delete(c.exposed, c.allocator)
	delete(c.max_age, c.allocator)
}

@(require_results)
cors_origin_allowed :: proc(c: ^Cors, origin: string) -> bool {
	if c.any_origin {
		return true
	}
	for o in c.cfg.origins {
		if o == origin {
			return true
		}
	}
	return c.cfg.allow_origin != nil && c.cfg.allow_origin(origin)
}

/* CORS middleware. Answers preflight requests itself with `204 No Content`. */
@(require_results)
cors :: proc(c: ^Cors) -> http.Handler {
	return http.middleware_with_data(c, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		c := (^Cors)(data)

		origin, has_origin := http.get_header(ctx, .Origin)
		if !has_origin || (len(c.cfg.origins) == 0 && c.cfg.allow_origin == nil) {
			http.handle(next, ctx)
			return
		}

		_, has_preflight_method := http.get_header(ctx, .Access_Control_Request_Method)
		preflight := ctx.req.line.method == .Options && has_preflight_method

		if !cors_origin_allowed(c, origin) {
			if preflight {
				ctx.res.status = .No_Content
				http.respond(ctx)
				return
			}
			http.handle(next, ctx)
			return
		}

		if c.any_origin && !c.cfg.credentials {
			_ = http.set_header(ctx, .Access_Control_Allow_Origin, "*")
		} else {
			_ = http.set_header(ctx, .Access_Control_Allow_Origin, origin)
			_ = http.headers_add(&ctx.res.headers, .Vary, "Origin")
		}
		if c.cfg.credentials {
			_ = http.set_header(ctx, .Access_Control_Allow_Credentials, "true")
		}

		if preflight {
			_ = http.set_header(ctx, .Access_Control_Allow_Methods, c.methods)
			_ = http.set_header(ctx, .Access_Control_Allow_Headers, c.headers)
			if c.max_age != "" {
				_ = http.set_header(ctx, .Access_Control_Max_Age, c.max_age)
			}
			ctx.res.status = .No_Content
			http.respond(ctx)
			return
		}

		if c.exposed != "" {
			_ = http.set_header(ctx, .Access_Control_Expose_Headers, c.exposed)
		}
		http.handle(next, ctx)
	})
}

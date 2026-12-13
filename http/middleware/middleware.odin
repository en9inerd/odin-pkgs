/*
Middleware for `core:http/server`.

Stateless middleware are plain procs (`request_id`, `strip_slash`). Configurable ones take a
pointer to a config or state struct and return an `http.Handler`; that struct must outlive the
server (a global, or a local in `main` that lives until `listen_and_serve` returns):

	cors_cfg: middleware.Cors
	middleware.cors_init(&cors_cfg, {origins = {"https://app.example.com"}})
	defer middleware.cors_destroy(&cors_cfg)

	s := http.server_make({handlers = {
		middleware.request_id,
		middleware.real_ip(&proxies),
		middleware.access_log(&access),
		middleware.throttle(&throttle),
		middleware.rate_limit(&limiter),
		middleware.cors(&cors_cfg),
		middleware.secure_headers(&middleware.DEFAULT_SECURE_HEADERS),
		http.router(&r),
	}})

Order matters. `request_id` and `real_ip` come first so later middleware can read
`get_request_id` and `client_ip`. `cors` must run before the router, because the router answers
an unregistered `OPTIONS` with `405`.
*/
#+vet explicit-allocators
package middleware

import "core:net"
import "core:strings"

import http "core:http/server"

/* Request-scoped client address set by `real_ip`. */
Client_IP :: struct {
	address: net.Address,
}

/* The client address resolved by `real_ip`, or the direct peer address when `real_ip` did not run. */
@(require_results)
client_ip :: proc(ctx: ^http.Ctx) -> net.Address {
	if c := http.context_get(ctx, Client_IP); c != nil {
		return c.address
	}
	return http.remote_endpoint(ctx).address
}

/* Request path without the query string (raw, not percent-decoded). */
@(require_results)
request_path :: proc(ctx: ^http.Ctx) -> string {
	path, _, _ := strings.partition(ctx.req.line.target, "?")
	return path
}

@(private)
_respond_status :: proc(ctx: ^http.Ctx, status: http.Status, body: string) {
	ctx.res.status = status
	http.respond_plain(ctx, body)
}

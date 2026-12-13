package middleware

import "core:fmt"
import "core:net"
import "core:sync"
import "core:time"

import http "core:http/server"
import "pkgs:ratelimit"
import "pkgs:realip"

Rate_Limit_Config :: struct {
	// Sustained requests per second per client IP.
	rate:     f64,
	// Burst size. Zero means `max(1, int(rate))`.
	burst:    int,
	// Approximate cap on tracked IPs; zero means unlimited. See `ratelimit.Keyed_Config`.
	max_keys: int,
	idle_ttl: time.Duration,
}

/* Per-client-IP token bucket limiter. Initialize with `rate_limit_init`; must outlive the server. */
Rate_Limit :: struct {
	keyed: ratelimit.Keyed(net.Address),
}

rate_limit_init :: proc(rl: ^Rate_Limit, cfg: Rate_Limit_Config, allocator := context.allocator) {
	burst := cfg.burst if cfg.burst > 0 else max(1, int(cfg.rate))
	ratelimit.keyed_init(&rl.keyed, {
		capacity = f64(burst),
		rate     = cfg.rate,
		max_keys = cfg.max_keys,
		idle_ttl = cfg.idle_ttl,
	}, allocator)
}

rate_limit_destroy :: proc(rl: ^Rate_Limit) {
	ratelimit.keyed_destroy(&rl.keyed)
}

/*
Rejects clients over their rate with `429 Too Many Requests` and `Retry-After`. Keys on
`client_ip`, so place it after `real_ip` when running behind a proxy. IPv6 clients are keyed by
their /64 prefix, because one subscriber typically controls a whole /64.
*/
@(require_results)
rate_limit :: proc(rl: ^Rate_Limit) -> http.Handler {
	return http.middleware_with_data(rl, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		rl := (^Rate_Limit)(data)
		ok, retry_after := ratelimit.keyed_allow(&rl.keyed, _rate_limit_key(client_ip(ctx)))
		if !ok {
			secs := max(1, int(time.duration_seconds(retry_after) + 0.999))
			_ = http.set_header(ctx, .Retry_After, fmt.tprint(secs))
			_respond_status(ctx, .Too_Many_Requests, "too many requests\n")
			return
		}
		http.handle(next, ctx)
	})
}

@(private)
_rate_limit_key :: proc(addr: net.Address) -> net.Address {
	a := realip.unmap(addr)
	if v6, is_v6 := a.(net.IP6_Address); is_v6 {
		v6[4], v6[5], v6[6], v6[7] = 0, 0, 0, 0
		return v6
	}
	return a
}

/*
Caps the number of in-flight requests across all server threads. Requests over `limit` get
`503 Service Unavailable` with `Retry-After: 1`. A slot is released when the response finishes
or the connection closes. A `limit <= 0` disables the cap.
*/
Throttle :: struct {
	limit:     int,
	in_flight: int,
}

@(require_results)
throttle :: proc(t: ^Throttle) -> http.Handler {
	return http.middleware_with_data(t, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		t := (^Throttle)(data)
		if t.limit <= 0 {
			http.handle(next, ctx)
			return
		}
		if sync.atomic_add(&t.in_flight, 1) >= t.limit {
			sync.atomic_sub(&t.in_flight, 1)
			_ = http.set_header(ctx, .Retry_After, "1")
			_respond_status(ctx, .Service_Unavailable, "server busy\n")
			return
		}
		if err := http.response_defer(ctx, t, proc(_: ^http.Ctx, t: ^Throttle) {
			sync.atomic_sub(&t.in_flight, 1)
		}); err != nil {
			sync.atomic_sub(&t.in_flight, 1)
			_respond_status(ctx, .Internal_Server_Error, "internal server error\n")
			return
		}
		http.handle(next, ctx)
	})
}

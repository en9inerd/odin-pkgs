package client

import "core:mem/virtual"
import "core:strings"
import "core:sync"
import "core:time"

import "pkgs:retry"

/*
GETs `url` and succeeds only on status 200. Meant for container health probes of distroless
images, for example `./app healthcheck` calling `health_check("http://127.0.0.1:8080/healthz")`.
*/
@(require_results)
health_check :: proc(url: string, timeout := 2 * time.Second) -> Error {
	cl := Client{timeout = timeout}
	res, err := get(&cl, url)
	if err.kind != .None {
		return err
	}
	if res.status != 200 {
		return {kind = .Status, status = res.status, message = "health check failed"}
	}
	return {status = 200}
}

DEFAULT_POLL_TIMEOUT :: 60 * time.Second

DEFAULT_POLL_RETRY :: retry.Strategy{
	initial_delay = time.Second,
	max_delay     = 30 * time.Second,
	multiplier    = 2,
	jitter        = 0.1,
}

Poll_Config :: struct {
	// Empty means GET.
	method:       string,
	headers:      []Header,
	// Per-request timeout; should exceed the server's long-poll hold time. Zero means 60s.
	poll_timeout: time.Duration,
	// Backoff between failed polls (`max_attempts` is ignored). Zero value means `DEFAULT_POLL_RETRY`.
	retry:        retry.Strategy,
	// Consecutive failures tolerated before `poll` returns: negative is unlimited, zero is none.
	max_retries:  int,
	// Builds the request body for each poll (optional). The result must stay valid until the request finishes.
	body:         proc(data: rawptr) -> []byte,
}

Poll_Action :: enum {
	Continue,
	Stop,
}

/*
Called with every successful poll response. `res` is freed after the call returns. To change the
URL for the next poll (for example to advance an offset), assign `next_url^`; the string is
copied.
*/
Poll_Handler :: #type proc(data: rawptr, res: Response, next_url: ^string) -> Poll_Action

/*
Port of go-pkgs `longpoll.Client.Poll`. Repeatedly requests `url` and hands each response to
`handler`, until the handler returns `.Stop`, `cancel^` becomes true, or more than
`max_retries` consecutive polls fail.

A poll fails on a transport error or a `429`/`5xx` status; other statuses reach the handler.
Blocks the calling thread (run it on a dedicated thread). Returns the last error, or a zero
`Error` when stopped by the handler or `cancel`. A returned error's `message` is allocated with
`context.allocator`; the caller frees it.
*/
poll :: proc(cl: ^Client, url: string, data: rawptr, handler: Poll_Handler, cfg := Poll_Config{}, cancel: ^bool = nil) -> Error {
	strategy := cfg.retry if cfg.retry != {} else DEFAULT_POLL_RETRY
	strategy.max_attempts = 0

	poll_client := cl^
	poll_client.timeout = cfg.poll_timeout if cfg.poll_timeout > 0 else DEFAULT_POLL_TIMEOUT

	current := strings.clone(url, context.allocator)
	defer delete(current, context.allocator)

	arena: virtual.Arena
	if virtual.arena_init_growing(&arena) != nil {
		return {kind = .Init, message = "could not allocate poll arena"}
	}
	defer virtual.arena_destroy(&arena)
	iter_alloc := virtual.arena_allocator(&arena)

	failures := 0
	for {
		if cancel != nil && sync.atomic_load(cancel) {
			return {}
		}
		defer virtual.arena_free_all(&arena)

		body: []byte
		if cfg.body != nil {
			body = cfg.body(data)
		}
		res, err := request(&poll_client, {method = cfg.method, url = current, headers = cfg.headers, body = body, cancel = cancel}, iter_alloc)
		if err.kind == .Canceled {
			return {}
		}
		if err.kind == .None && (res.status == 429 || res.status >= 500) {
			err = {kind = .Status, status = res.status, message = "retryable status"}
		}

		if err.kind != .None {
			failures += 1
			if cfg.max_retries >= 0 && failures > cfg.max_retries {
				err.message = strings.clone(err.message, context.allocator)
				return err
			}
			sleep := strategy.sleep if strategy.sleep != nil else retry.default_sleep
			if sleep(retry.delay(strategy, failures - 1), cancel) {
				return {}
			}
			continue
		}
		failures = 0

		next := current
		action := handler(data, res, &next)
		if next != current {
			owned := strings.clone(next, context.allocator)
			delete(current, context.allocator)
			current = owned
		}
		if action == .Stop {
			return {}
		}
	}
}

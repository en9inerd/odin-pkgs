/*
Retrying operations with exponential backoff and jitter.

`run` blocks the calling thread between attempts, so use it from worker threads or CLI code,
never from an `nbio` event loop (such as a `core:http/server` handler).
*/
#+vet explicit-allocators
package retry

import "core:math"
import "core:math/rand"
import "core:sync"
import "core:time"

Strategy :: struct {
	// Total attempts including the first; values `<= 0` mean 1.
	max_attempts:  int,
	initial_delay: time.Duration,
	max_delay:     time.Duration,
	// Delay growth factor per attempt; values `< 1` mean 1 (constant delay).
	multiplier:    f64,
	// Adds up to `jitter * delay` of random extra delay (0 disables, 0.1 = up to +10%).
	jitter:        f64,
	// Sleeps between attempts; nil uses a cancellable `time.sleep`. Mostly useful for tests.
	sleep:         proc(d: time.Duration, cancel: ^bool) -> (canceled: bool),
}

DEFAULT_STRATEGY :: Strategy{
	max_attempts  = 3,
	initial_delay = 100 * time.Millisecond,
	max_delay     = 10 * time.Second,
	multiplier    = 2,
	jitter        = 0.1,
}

/* What the operation reports after each attempt. */
Outcome :: enum {
	Success,
	Retry, // failed, try again
	Stop,  // failed permanently, do not retry
}

Result :: enum {
	Ok,
	Stopped,   // the operation returned `.Stop`
	Exhausted, // `max_attempts` reached
	Canceled,  // `cancel^` became true
}

/*
Delay before retry number `attempt + 1` (0-based `attempt`), without jitter:
`initial_delay * multiplier^attempt`, capped at `max_delay` (when positive).
*/
@(require_results)
backoff :: proc(s: Strategy, attempt: int) -> time.Duration {
	mult := max(s.multiplier, 1)
	d := f64(s.initial_delay) * math.pow(mult, f64(max(attempt, 0)))
	if s.max_delay > 0 {
		d = min(d, f64(s.max_delay))
	}
	return _saturate(d)
}

/* `backoff` plus random jitter. */
@(require_results)
delay :: proc(s: Strategy, attempt: int) -> time.Duration {
	d := f64(backoff(s, attempt))
	if s.jitter > 0 {
		d += rand.float64_range(0, 1) * s.jitter * d
	}
	return _saturate(d)
}

// f64(max(i64)) rounds up to 2^63, which is out of range for i64, hence `>=`.
@(private)
_saturate :: proc(d: f64) -> time.Duration {
	if d >= f64(max(i64)) {
		return time.Duration(max(i64))
	}
	return time.Duration(d)
}

/*
Calls `fn(data, attempt)` until it returns `.Success` or `.Stop`, `max_attempts` is reached, or
`cancel^` (read atomically) becomes true. `attempt` is 0-based.
*/
run :: proc(s: Strategy, data: rawptr, fn: proc(data: rawptr, attempt: int) -> Outcome, cancel: ^bool = nil) -> (res: Result, attempts: int) {
	max_attempts := max(s.max_attempts, 1)
	for attempt in 0 ..< max_attempts {
		if _canceled(cancel) {
			return .Canceled, attempts
		}

		attempts += 1
		switch fn(data, attempt) {
		case .Success: return .Ok, attempts
		case .Stop:    return .Stopped, attempts
		case .Retry:
		}

		if attempt < max_attempts - 1 {
			sleep := s.sleep if s.sleep != nil else default_sleep
			if sleep(delay(s, attempt), cancel) {
				return .Canceled, attempts
			}
		}
	}
	return .Exhausted, attempts
}

/* Typed variant of `run`. */
run_poly :: proc(s: Strategy, data: ^$T, fn: proc(data: ^T, attempt: int) -> Outcome, cancel: ^bool = nil) -> (res: Result, attempts: int) {
	Thunk :: struct { data: ^T, fn: proc(data: ^T, attempt: int) -> Outcome }
	thunk := Thunk{data, fn}
	return run(s, &thunk, proc(p: rawptr, attempt: int) -> Outcome {
		th := (^Thunk)(p)
		return th.fn(th.data, attempt)
	}, cancel)
}

/* Sleeps for `d` in short slices, returning early with `true` once `cancel^` is set. */
default_sleep :: proc(d: time.Duration, cancel: ^bool) -> (canceled: bool) {
	if cancel == nil {
		time.sleep(d)
		return false
	}
	SLICE :: 10 * time.Millisecond
	start := time.tick_now()
	for {
		if _canceled(cancel) {
			return true
		}
		left := d - time.tick_since(start)
		if left <= 0 {
			return false
		}
		time.sleep(min(left, SLICE))
	}
}

@(private)
_canceled :: #force_inline proc(cancel: ^bool) -> bool {
	return cancel != nil && sync.atomic_load(cancel)
}

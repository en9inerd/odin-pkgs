package ratelimit

import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
test_bucket_fractional_cost :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	b: Token_Bucket
	bucket_init(&b, 1, 1, t0)
	for _ in 0 ..< 4 {
		ok, _ := bucket_allow(&b, t0, 0.25)
		testing.expect(t, ok)
	}
	ok, _ := bucket_allow(&b, t0, 0.25)
	testing.expect(t, !ok)
}

@(test)
test_bucket_retry_after_saturates :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	b: Token_Bucket
	bucket_init(&b, 1e6, 1e-12, t0)
	b.tokens = 0
	ok, retry := bucket_allow(&b, t0, 1e6)
	testing.expect(t, !ok)
	testing.expect_value(t, retry, time.Duration(max(i64)))
}

@(test)
test_bucket_clock_going_backwards :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	b: Token_Bucket
	bucket_init(&b, 1, 1, time.tick_add(t0, time.Second))
	ok, _ := bucket_allow(&b, time.tick_add(t0, time.Second))
	testing.expect(t, ok)
	ok, _ = bucket_allow(&b, t0)
	testing.expect(t, !ok, "an earlier timestamp must not refill tokens")
	testing.expect(t, b.tokens >= 0)
}

@(test)
test_window_resets_exactly :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	w: Fixed_Window
	window_init(&w, 1, 100 * time.Millisecond, t0)
	ok, _ := window_allow(&w, t0)
	testing.expect(t, ok)
	ok, _ = window_allow(&w, time.tick_add(t0, 99 * time.Millisecond))
	testing.expect(t, !ok)
	ok, _ = window_allow(&w, time.tick_add(t0, 100 * time.Millisecond))
	testing.expect(t, ok, "a new window starts at exactly `window` elapsed")
}

@(test)
test_limiter_concurrent :: proc(t: ^testing.T) {
	l: Limiter
	limiter_init(&l, 100, 0.001)

	State :: struct { l: ^Limiter, allowed: int }
	state := State{l = &l}
	threads: [4]^thread.Thread
	for &th in threads {
		th = thread.create_and_start_with_poly_data(&state, proc(s: ^State) {
			for _ in 0 ..< 100 {
				if ok, _ := limiter_allow(s.l); ok {
					sync.atomic_add(&s.allowed, 1)
				}
			}
		})
	}
	for th in threads {
		thread.join(th)
		thread.destroy(th)
	}
	testing.expect_value(t, state.allowed, 100)
}

@(test)
test_keyed_lazy_sweep_during_allow :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	k: Keyed(int)
	keyed_init(&k, {capacity = 1, rate = 1, idle_ttl = time.Second, sweep_interval = time.Second}, context.allocator, t0)
	defer keyed_destroy(&k)

	// The sweep is per shard, so the second key must share the first key's shard.
	a := 0
	b := 1
	for _shard_of(&k, b) != _shard_of(&k, a) {
		b += 1
	}

	_, _ = keyed_allow(&k, a, t0)
	testing.expect_value(t, keyed_len(&k), 1)
	_, _ = keyed_allow(&k, b, time.tick_add(t0, 5 * time.Second))
	testing.expect_value(t, keyed_len(&k), 1)
}

@(test)
test_keyed_retry_after :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	k: Keyed(string)
	keyed_init(&k, {capacity = 1, rate = 2}, context.allocator, t0)
	defer keyed_destroy(&k)

	_, _ = keyed_allow(&k, "a", t0)
	ok, retry := keyed_allow(&k, "a", t0)
	testing.expect(t, !ok)
	testing.expectf(t, retry > 400 * time.Millisecond && retry <= 501 * time.Millisecond, "retry_after = %v", retry)
}

@(test)
test_keyed_destroy_frees_string_keys :: proc(t: ^testing.T) {
	k: Keyed(string)
	keyed_init(&k, {capacity = 1, rate = 1}, context.allocator)
	for key in ([]string{"a", "b", "c", "d"}) {
		_, _ = keyed_allow(&k, key)
	}
	testing.expect_value(t, keyed_len(&k), 4)
	keyed_destroy(&k) // the test runner's tracking allocator reports any leak
}

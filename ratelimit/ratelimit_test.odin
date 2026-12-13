package ratelimit

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(private="file")
at :: proc(base: time.Tick, d: time.Duration) -> time.Tick {
	return time.tick_add(base, d)
}

@(test)
test_bucket :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	b: Token_Bucket
	bucket_init(&b, 3, 1, t0)

	for _ in 0 ..< 3 {
		ok, _ := bucket_allow(&b, t0)
		testing.expect(t, ok)
	}
	ok, retry := bucket_allow(&b, t0)
	testing.expect(t, !ok)
	testing.expectf(t, retry > 900 * time.Millisecond && retry <= time.Second + time.Millisecond, "retry_after = %v", retry)

	ok, _ = bucket_allow(&b, at(t0, 500 * time.Millisecond))
	testing.expect(t, !ok, "half a token is not enough")
	ok, _ = bucket_allow(&b, at(t0, time.Second))
	testing.expect(t, ok, "one token refilled after 1s")

	ok, _ = bucket_allow(&b, at(t0, time.Hour))
	testing.expect(t, ok)
	testing.expectf(t, b.tokens <= b.capacity, "refill must cap at capacity, got %v", b.tokens)
}

@(test)
test_bucket_cost_over_capacity :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	b: Token_Bucket
	bucket_init(&b, 2, 2, t0)
	ok, retry := bucket_allow(&b, t0, 5)
	testing.expect(t, !ok)
	testing.expect(t, retry > 0)
}

@(test)
test_window :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	w: Fixed_Window
	window_init(&w, 2, time.Second, t0)

	ok, _ := window_allow(&w, t0); testing.expect(t, ok)
	ok, _  = window_allow(&w, at(t0, 100 * time.Millisecond)); testing.expect(t, ok)
	retry: time.Duration
	ok, retry = window_allow(&w, at(t0, 400 * time.Millisecond))
	testing.expect(t, !ok)
	testing.expect_value(t, retry, 600 * time.Millisecond)
	ok, _ = window_allow(&w, at(t0, time.Second)); testing.expect(t, ok)
}

@(test)
test_keyed_independent_keys :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	k: Keyed(net.Address)
	keyed_init(&k, {capacity = 1, rate = 1}, context.allocator, t0)
	defer keyed_destroy(&k)

	a := net.Address(net.IP4_Address{1, 1, 1, 1})
	b := net.Address(net.IP6_Address{0x2001, 0xdb8, 0, 0, 0, 0, 0, 1})

	ok, _ := keyed_allow(&k, a, t0); testing.expect(t, ok)
	ok, _  = keyed_allow(&k, a, t0); testing.expect(t, !ok)
	ok, _  = keyed_allow(&k, b, t0); testing.expect(t, ok, "other key has its own bucket")
	testing.expect_value(t, keyed_len(&k), 2)
}

@(test)
test_keyed_eviction :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	k: Keyed(string)
	keyed_init(&k, {capacity = 1, rate = 1, idle_ttl = time.Minute, sweep_interval = time.Second}, context.allocator, t0)
	defer keyed_destroy(&k)

	key_buf := [?]byte{'u', 's', 'e', 'r'}
	ok, _ := keyed_allow(&k, string(key_buf[:]), t0)
	testing.expect(t, ok)
	key_buf[0] = 'X' // the limiter must have cloned the key
	ok, _ = keyed_allow(&k, "user", t0)
	testing.expect(t, !ok)

	keyed_sweep(&k, at(t0, 2 * time.Minute))
	testing.expect_value(t, keyed_len(&k), 0)
}

@(test)
test_keyed_max_keys :: proc(t: ^testing.T) {
	t0 := time.tick_now()
	k: Keyed(int)
	keyed_init(&k, {capacity = 10, rate = 1, max_keys = SHARD_COUNT}, context.allocator, t0)
	defer keyed_destroy(&k)

	rejected := 0
	for i in 0 ..< SHARD_COUNT * 8 {
		if ok, _ := keyed_allow(&k, i, t0); !ok {
			rejected += 1
		}
	}
	testing.expect(t, rejected > 0, "new keys must be rejected once shards are full")
	testing.expect(t, keyed_len(&k) <= SHARD_COUNT)
}

@(test)
test_keyed_concurrent :: proc(t: ^testing.T) {
	k: Keyed(int)
	keyed_init(&k, {capacity = 1000, rate = 0.001}, context.allocator)
	defer keyed_destroy(&k)

	State :: struct { k: ^Keyed(int), allowed: int }
	state := State{k = &k}

	threads: [8]^thread.Thread
	for &th in threads {
		th = thread.create_and_start_with_poly_data(&state, proc(s: ^State) {
			for i in 0 ..< 500 {
				if ok, _ := keyed_allow(s.k, i % 4); ok {
					sync.atomic_add(&s.allowed, 1)
				}
			}
		})
	}
	for th in threads {
		thread.join(th)
		thread.destroy(th)
	}
	testing.expect_value(t, state.allowed, 4000)
}

/*
Rate limiting primitives: token bucket, fixed window, and a sharded per-key limiter.

`Token_Bucket` and `Fixed_Window` hold no lock and are meant for single-threaded use (or to be
embedded in something that locks). `Limiter` and `Keyed` are thread-safe. Every procedure accepts
the current time (an `at` left at zero means now), so tests can drive the clock without sleeping.

Nothing blocks: on rejection, respond `429` with `Retry-After`, or sleep for `retry_after` on a
worker thread.
*/
#+vet explicit-allocators
package ratelimit

import "base:intrinsics"
import "base:runtime"
import "core:sync"
import "core:time"

Token_Bucket :: struct {
	tokens:   f64,
	capacity: f64,
	rate:     f64, // tokens per second
	last:     time.Tick,
}

/* Initializes a full bucket holding `capacity` tokens and refilling `rate` tokens per second. */
bucket_init :: proc(b: ^Token_Bucket, capacity, rate: f64, at := time.Tick{}) {
	now := _resolve(at)
	assert(capacity > 0, "capacity must be positive")
	assert(rate > 0, "rate must be positive")
	b^ = {tokens = capacity, capacity = capacity, rate = rate, last = now}
}

/*
Takes `cost` tokens if available. On rejection `retry_after` is how long until enough tokens
will have accumulated.
*/
@(require_results)
bucket_allow :: proc(b: ^Token_Bucket, now: time.Tick, cost := 1.0) -> (ok: bool, retry_after: time.Duration) {
	_bucket_refill(b, now)
	if b.tokens >= cost {
		b.tokens -= cost
		return true, 0
	}
	missing := min(cost, b.capacity) - b.tokens
	wait := missing / b.rate * f64(time.Second)
	if wait >= f64(max(i64) - 1) {
		return false, time.Duration(max(i64))
	}
	return false, time.Duration(wait) + 1
}

@(private)
_bucket_refill :: proc(b: ^Token_Bucket, now: time.Tick) {
	elapsed := time.duration_seconds(time.tick_diff(b.last, now))
	if elapsed > 0 {
		b.tokens = min(b.capacity, b.tokens + elapsed * b.rate)
		b.last   = now
	}
}

Fixed_Window :: struct {
	limit:  int,
	count:  int,
	window: time.Duration,
	start:  time.Tick,
}

/* Initializes a window allowing `limit` events per `window`. */
window_init :: proc(w: ^Fixed_Window, limit: int, window: time.Duration, at := time.Tick{}) {
	now := _resolve(at)
	assert(limit > 0, "limit must be positive")
	assert(window > 0, "window must be positive")
	w^ = {limit = limit, window = window, start = now}
}

@(require_results)
window_allow :: proc(w: ^Fixed_Window, now: time.Tick) -> (ok: bool, retry_after: time.Duration) {
	elapsed := time.tick_diff(w.start, now)
	if elapsed >= w.window {
		w.count = 0
		w.start = now
		elapsed = 0
	}
	if w.count < w.limit {
		w.count += 1
		return true, 0
	}
	return false, w.window - elapsed
}

/* A token bucket guarded by a mutex, for one limit shared across threads. */
Limiter :: struct {
	mu:     sync.Mutex,
	bucket: Token_Bucket,
}

limiter_init :: proc(l: ^Limiter, capacity, rate: f64, at := time.Tick{}) {
	bucket_init(&l.bucket, capacity, rate, at)
}

@(require_results)
limiter_allow :: proc(l: ^Limiter, at := time.Tick{}, cost := 1.0) -> (ok: bool, retry_after: time.Duration) {
	now := _resolve(at)
	sync.guard(&l.mu)
	return bucket_allow(&l.bucket, now, cost)
}

SHARD_COUNT :: 32

DEFAULT_IDLE_TTL       :: 3 * time.Minute
DEFAULT_SWEEP_INTERVAL :: time.Minute

Keyed_Config :: struct {
	// Bucket size: the burst allowed per key.
	capacity:       f64,
	// Sustained tokens per second per key.
	rate:           f64,
	// Keys idle longer than this are evicted. Zero means `DEFAULT_IDLE_TTL`.
	idle_ttl:       time.Duration,
	// Minimum time between eviction sweeps of a shard. Zero means `DEFAULT_SWEEP_INTERVAL`.
	sweep_interval: time.Duration,
	// Approximate cap on tracked keys; zero means unlimited. Each shard holds at most
	// `max(1, max_keys / SHARD_COUNT)` keys; a full shard rejects new keys until entries expire.
	max_keys:       int,
}

@(private)
_Entry :: struct {
	bucket:    Token_Bucket,
	last_seen: time.Tick,
}

@(private)
_Shard :: struct($K: typeid) {
	mu:         sync.Mutex,
	entries:    map[K]_Entry,
	last_sweep: time.Tick,
	_:          [64]byte, // keep shard mutexes on separate cache lines
}

/*
A thread-safe per-key token bucket limiter (for example keyed by client IP).

Keys are spread over `SHARD_COUNT` independently locked shards. Idle keys are evicted lazily
during calls; there is no background thread. String keys are cloned with the limiter's
allocator. Must not be copied after `keyed_init`.
*/
Keyed :: struct($K: typeid) where intrinsics.type_is_comparable(K) {
	shards:    [SHARD_COUNT]_Shard(K),
	cfg:       Keyed_Config,
	allocator: runtime.Allocator,
}

keyed_init :: proc(k: ^Keyed($K), cfg: Keyed_Config, allocator := context.allocator, at := time.Tick{}) {
	now := _resolve(at)
	assert(cfg.capacity > 0, "capacity must be positive")
	assert(cfg.rate > 0, "rate must be positive")
	k.cfg       = cfg
	k.allocator = allocator
	if k.cfg.idle_ttl <= 0       { k.cfg.idle_ttl = DEFAULT_IDLE_TTL }
	if k.cfg.sweep_interval <= 0 { k.cfg.sweep_interval = DEFAULT_SWEEP_INTERVAL }
	for &s in k.shards {
		s.entries    = make(map[K]_Entry, allocator)
		s.last_sweep = now
	}
}

keyed_destroy :: proc(k: ^Keyed($K)) {
	for &s in k.shards {
		when K == string {
			for key in s.entries {
				delete(key, k.allocator)
			}
		}
		delete(s.entries)
	}
}

@(require_results)
keyed_allow :: proc(k: ^Keyed($K), key: K, at := time.Tick{}, cost := 1.0) -> (ok: bool, retry_after: time.Duration) {
	now := _resolve(at)
	s := _shard_of(k, key)
	sync.guard(&s.mu)

	if time.tick_diff(s.last_sweep, now) >= k.cfg.sweep_interval {
		_shard_sweep(k, s, now)
	}

	entry, found := &s.entries[key]
	if !found {
		if k.cfg.max_keys > 0 && len(s.entries) >= max(1, k.cfg.max_keys / SHARD_COUNT) {
			_shard_sweep(k, s, now)
			if len(s.entries) >= max(1, k.cfg.max_keys / SHARD_COUNT) {
				return false, k.cfg.sweep_interval
			}
		}

		stored_key := key
		when K == string {
			clone_err: runtime.Allocator_Error
			stored_key, clone_err = _clone_string(key, k.allocator)
			if clone_err != nil {
				return false, k.cfg.sweep_interval
			}
		}
		insert_err: runtime.Allocator_Error
		_, entry, _, insert_err = map_entry(&s.entries, stored_key)
		if insert_err != nil {
			when K == string { delete(stored_key, k.allocator) }
			return false, k.cfg.sweep_interval
		}
		bucket_init(&entry.bucket, k.cfg.capacity, k.cfg.rate, now)
	}
	entry.last_seen = now
	return bucket_allow(&entry.bucket, now, cost)
}

/* Number of tracked keys. Takes every shard lock; intended for metrics and tests. */
@(require_results)
keyed_len :: proc(k: ^Keyed($K)) -> (n: int) {
	for &s in k.shards {
		sync.guard(&s.mu)
		n += len(s.entries)
	}
	return
}

/* Evicts idle keys from every shard now, regardless of `sweep_interval`. */
keyed_sweep :: proc(k: ^Keyed($K), at := time.Tick{}) {
	now := _resolve(at)
	for &s in k.shards {
		sync.guard(&s.mu)
		_shard_sweep(k, &s, now)
	}
}

@(private)
_shard_of :: proc(k: ^Keyed($K), key: K) -> ^_Shard(K) {
	hasher := intrinsics.type_hasher_proc(K)
	key := key
	h := hasher(&key, 0)
	return &k.shards[h % SHARD_COUNT]
}

@(private)
_shard_sweep :: proc(k: ^Keyed($K), s: ^_Shard(K), now: time.Tick) {
	s.last_sweep = now
	expired := make([dynamic]K, context.temp_allocator)
	for key, entry in s.entries {
		if time.tick_diff(entry.last_seen, now) > k.cfg.idle_ttl {
			append(&expired, key)
		}
	}
	for key in expired {
		stored, _ := delete_key(&s.entries, key)
		when K == string {
			delete(stored, k.allocator)
		} else {
			_ = stored
		}
	}
}

@(private)
_clone_string :: proc(s: string, allocator: runtime.Allocator) -> (res: string, err: runtime.Allocator_Error) {
	buf := make([]byte, len(s), allocator) or_return
	copy(buf, s)
	return string(buf), nil
}

@(private)
_resolve :: #force_inline proc(at: time.Tick) -> time.Tick {
	return time.tick_now() if at == {} else at
}

/*
Authentication helpers for `core:http/server`:

- `Session_Store`: an in-memory, thread-safe session store with TTL (single-instance apps).
- Session cookie helpers and the `require_session` middleware.
- `require_bearer`: static or custom bearer-token authentication.
- `sign` / `verify`: HMAC-SHA256 signed values for stateless cookies.
*/
#+vet explicit-allocators
package auth

import "base:runtime"
import "core:crypto"
import "core:encoding/base64"
import "core:strings"
import "core:sync"
import "core:time"

SESSION_ID_BYTES :: 32

@(private)
SESSION_SHARDS :: 16

@(private)
_Session :: struct {
	value:   string,
	expires: time.Tick,
}

@(private)
_Session_Shard :: struct {
	mu:         sync.Mutex,
	sessions:   map[string]_Session,
	last_sweep: time.Tick,
}

/*
In-memory sessions with a fixed TTL, sharded for concurrent access from server threads.
Expired sessions are removed lazily (on access, and by a periodic per-shard sweep during
calls); there is no background thread. Must not be copied after `store_init`.
*/
Session_Store :: struct {
	shards:    [SESSION_SHARDS]_Session_Shard,
	ttl:       time.Duration,
	// Extend a session's expiry on every successful `store_get`.
	sliding:   bool,
	allocator: runtime.Allocator,
}

store_init :: proc(s: ^Session_Store, ttl: time.Duration, sliding := false, allocator := context.allocator) {
	assert(ttl > 0, "session ttl must be positive")
	s.ttl       = ttl
	s.sliding   = sliding
	s.allocator = allocator
	now := time.tick_now()
	for &sh in s.shards {
		sh.sessions   = make(map[string]_Session, allocator)
		sh.last_sweep = now
	}
}

store_destroy :: proc(s: ^Session_Store) {
	for &sh in s.shards {
		for id, sess in sh.sessions {
			delete(id, s.allocator)
			delete(sess.value, s.allocator)
		}
		delete(sh.sessions)
	}
}

/*
Creates a session holding `value` (for example a user ID; may be empty) and returns its ID:
32 random bytes as unpadded base64url. The store keeps its own copies; the returned ID is
allocated with `allocator`.
*/
@(require_results)
store_create :: proc(s: ^Session_Store, value := "", allocator := context.temp_allocator) -> (id: string, ok: bool) {
	raw: [SESSION_ID_BYTES]byte
	crypto.rand_bytes(raw[:])
	encoded, err := base64.encode(raw[:], base64.ENC_URL_TABLE, s.allocator, {.No_Padding})
	if err != nil {
		return
	}
	owned_value, value_err := strings.clone(value, s.allocator)
	if value_err != nil {
		delete(encoded, s.allocator)
		return
	}

	sh := _shard(s, encoded)
	{
		sync.guard(&sh.mu)
		now := time.tick_now()
		_sweep(s, sh, now)
		_, insert_err := map_insert(&sh.sessions, encoded, _Session{owned_value, time.tick_add(now, s.ttl)})
		if insert_err != nil {
			delete(encoded, s.allocator)
			delete(owned_value, s.allocator)
			return
		}
	}

	id, err = strings.clone(encoded, allocator)
	return id, err == nil
}

/* Looks up a live session. `value` is copied with `allocator` (sessions may be deleted concurrently). */
@(require_results)
store_get :: proc(s: ^Session_Store, id: string, allocator := context.temp_allocator) -> (value: string, ok: bool) {
	sh := _shard(s, id)
	sync.guard(&sh.mu)
	now := time.tick_now()
	_sweep(s, sh, now)

	sess, found := &sh.sessions[id]
	if !found {
		return
	}
	if time.tick_diff(sess.expires, now) >= 0 {
		_remove(s, sh, id)
		return
	}
	if s.sliding {
		sess.expires = time.tick_add(now, s.ttl)
	}
	value, _ = strings.clone(sess.value, allocator)
	return value, true
}

@(require_results)
store_valid :: proc(s: ^Session_Store, id: string) -> bool {
	_, ok := store_get(s, id, runtime.nil_allocator())
	return ok
}

/* Removes a session (logout). Unknown IDs are ignored. */
store_delete :: proc(s: ^Session_Store, id: string) {
	sh := _shard(s, id)
	sync.guard(&sh.mu)
	_remove(s, sh, id)
}

/* Number of stored sessions, including expired ones not yet swept. */
@(require_results)
store_len :: proc(s: ^Session_Store) -> (n: int) {
	for &sh in s.shards {
		sync.guard(&sh.mu)
		n += len(sh.sessions)
	}
	return
}

@(private)
_shard :: proc(s: ^Session_Store, id: string) -> ^_Session_Shard {
	h: u32 = 2166136261
	for b in transmute([]byte)id {
		h = (h ~ u32(b)) * 16777619
	}
	return &s.shards[h % SESSION_SHARDS]
}

@(private)
_remove :: proc(s: ^Session_Store, sh: ^_Session_Shard, id: string) {
	if id not_in sh.sessions {
		return
	}
	key, sess := delete_key(&sh.sessions, id)
	delete(key, s.allocator)
	delete(sess.value, s.allocator)
}

@(private)
_sweep :: proc(s: ^Session_Store, sh: ^_Session_Shard, now: time.Tick) {
	if time.tick_diff(sh.last_sweep, now) < time.Minute {
		return
	}
	sh.last_sweep = now
	expired := make([dynamic]string, context.temp_allocator)
	for id, sess in sh.sessions {
		if time.tick_diff(sess.expires, now) >= 0 {
			append(&expired, id)
		}
	}
	for id in expired {
		_remove(s, sh, id)
	}
}

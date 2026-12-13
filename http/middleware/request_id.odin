package middleware

import "core:crypto"
import "core:encoding/hex"

import http "core:http/server"

REQUEST_ID_HEADER :: "X-Request-ID"
MAX_REQUEST_ID_LEN :: 128

/* Request-scoped ID set by `request_id`. */
Request_ID :: struct {
	value: string,
}

/* The ID assigned by `request_id`, or `""` when it did not run. */
@(require_results)
get_request_id :: proc(ctx: ^http.Ctx) -> string {
	if id := http.context_get(ctx, Request_ID); id != nil {
		return id.value
	}
	return ""
}

/*
Assigns every request an ID: the incoming `X-Request-ID` when it is well-formed (1–128 chars
of `[A-Za-z0-9._:-]`), otherwise 16 random bytes in hex. The ID is echoed in the response
header and available through `get_request_id`.
*/
request_id :: proc(ctx: ^http.Ctx, next: []http.Handler) {
	id, has_id := http.get_header(ctx, REQUEST_ID_HEADER)
	if !has_id || !valid_request_id(id) {
		id = new_request_id(context.temp_allocator)
	}
	http.context_add(ctx, Request_ID{id})
	_ = http.set_header(ctx, REQUEST_ID_HEADER, id)
	http.handle(next, ctx)
}

/* 16 random bytes, hex encoded (32 chars). */
@(require_results)
new_request_id :: proc(allocator := context.allocator) -> string {
	raw: [16]byte
	crypto.rand_bytes(raw[:])
	encoded, _ := hex.encode(raw[:], allocator)
	return string(encoded)
}

@(require_results)
valid_request_id :: proc(id: string) -> bool {
	if len(id) == 0 || len(id) > MAX_REQUEST_ID_LEN {
		return false
	}
	for b in transmute([]byte)id {
		switch b {
		case 'a'..='z', 'A'..='Z', '0'..='9', '.', '_', ':', '-':
		case:
			return false
		}
	}
	return true
}

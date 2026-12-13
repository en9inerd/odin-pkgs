package auth

import "core:crypto/hmac"
import "core:encoding/base64"
import "core:strconv"
import "core:strings"
import "core:time"

@(private)
MAC_SIZE :: 32

@(private)
MAC_B64_LEN :: 43 // unpadded base64url of 32 bytes

MIN_KEY_SIZE :: 32

/*
Returns `value + "." + base64url(HMAC-SHA256(key, value))`. The value is not encrypted: anyone
can read it, but nobody without `key` can forge or alter it. To keep the result cookie-safe,
`value` should itself be cookie-safe (for example base64url). `key` should be at least
`MIN_KEY_SIZE` random bytes.
*/
@(require_results)
sign :: proc(key: []byte, value: string, allocator := context.allocator) -> string {
	assert(len(key) >= MIN_KEY_SIZE, "signing key too short")
	mac: [MAC_SIZE]byte
	hmac.sum(.SHA256, mac[:], transmute([]byte)value, key)
	enc_buf: [MAC_B64_LEN]byte
	encoded, _ := base64.encode_into_buf(enc_buf[:], mac[:], base64.ENC_URL_TABLE, {.No_Padding})
	return strings.concatenate({value, ".", string(encoded)}, allocator)
}

/* Checks a value produced by `sign`. `value` is a substring of `signed`. */
@(require_results)
verify :: proc(key: []byte, signed: string) -> (value: string, ok: bool) {
	dot := strings.last_index_byte(signed, '.')
	if dot < 0 || len(signed) - dot - 1 != MAC_B64_LEN {
		return
	}
	value = signed[:dot]
	tag: [MAC_SIZE + 2]byte
	decoded, err := base64.decode_into_buf(tag[:], signed[dot + 1:], base64.DEC_URL_TABLE, {.No_Padding, .Strict})
	if err != nil || len(decoded) != MAC_SIZE {
		return "", false
	}
	if !hmac.verify(.SHA256, decoded, transmute([]byte)value, key) {
		return "", false
	}
	return value, true
}

/* Like `sign`, but the result stops verifying after `expires`. */
@(require_results)
sign_expiring :: proc(key: []byte, value: string, expires: time.Time, allocator := context.allocator) -> string {
	buf: [32]byte
	unix := strconv.write_int(buf[:], time.time_to_unix(expires), 10)
	payload := strings.concatenate({value, ".", unix}, context.temp_allocator)
	return sign(key, payload, allocator)
}

/* Checks a value produced by `sign_expiring`; fails once `now` is at or past the expiry. */
@(require_results)
verify_expiring :: proc(key: []byte, signed: string, now := time.Time{}) -> (value: string, ok: bool) {
	payload := verify(key, signed) or_return
	dot := strings.last_index_byte(payload, '.')
	if dot < 0 {
		return
	}
	unix := strconv.parse_i64(payload[dot + 1:], 10) or_return
	current := time.now() if now == {} else now
	if time.time_to_unix(current) >= unix {
		return
	}
	return payload[:dot], true
}

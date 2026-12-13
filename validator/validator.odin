/*
Collects field and non-field validation errors, plus common check procedures.

	v: validator.Validator
	validator.init(&v)
	validator.check(&v, validator.not_blank(in.title), "title", "must not be blank")
	validator.check(&v, validator.max_chars(in.title, 100), "title", "must be at most 100 characters")
	if !validator.valid(v) { ... }

A validator usually lives for one request, so it defaults to `context.temp_allocator`. Field
names and messages are stored by reference: pass literals or strings that outlive the validator.
Marshaling a `Validator` with `core:encoding/json` produces
`{"fieldErrors":{"title":["..."]},"nonFieldErrors":[...]}`.
*/
#+vet explicit-allocators
package validator

import "base:runtime"
import "core:strconv"
import "core:strings"
import "core:unicode/utf8"

Validator :: struct {
	field_errors: map[string][dynamic]string `json:"fieldErrors"`,
	errors:       [dynamic]string            `json:"nonFieldErrors"`,
	allocator:    runtime.Allocator          `json:"-"`,
}

init :: proc(v: ^Validator, allocator := context.temp_allocator) {
	v.allocator    = allocator
	v.field_errors = make(map[string][dynamic]string, allocator)
	v.errors       = make([dynamic]string, allocator)
}

destroy :: proc(v: ^Validator) {
	for _, msgs in v.field_errors {
		delete(msgs)
	}
	delete(v.field_errors)
	delete(v.errors)
}

@(require_results)
valid :: proc(v: Validator) -> bool {
	return len(v.field_errors) == 0 && len(v.errors) == 0
}

add_field_error :: proc(v: ^Validator, field, msg: string) -> runtime.Allocator_Error {
	_, msgs, inserted, err := map_entry(&v.field_errors, field)
	if err != nil {
		return err
	}
	if inserted {
		msgs^ = make([dynamic]string, v.allocator)
	}
	_, err = append(msgs, msg)
	return err
}

add_error :: proc(v: ^Validator, msg: string) -> runtime.Allocator_Error {
	_, err := append(&v.errors, msg)
	return err
}

/* Adds `msg` to `field` when `ok` is false. Returns `ok` so checks can be chained or short-circuited. */
check :: proc(v: ^Validator, ok: bool, field, msg: string) -> bool {
	if !ok {
		_ = add_field_error(v, field, msg)
	}
	return ok
}

/* First message recorded for `field`, if any. */
@(require_results)
field_error :: proc(v: Validator, field: string) -> (msg: string, ok: bool) {
	msgs := v.field_errors[field] or_return
	if len(msgs) == 0 {
		return
	}
	return msgs[0], true
}

@(require_results)
blank :: proc(s: string) -> bool {
	return len(strings.trim_space(s)) == 0
}

@(require_results)
not_blank :: proc(s: string) -> bool {
	return !blank(s)
}

/* At least `n` characters (runes, not bytes). */
@(require_results)
min_chars :: proc(s: string, n: int) -> bool {
	return utf8.rune_count_in_string(s) >= n
}

/* At most `n` characters (runes, not bytes). */
@(require_results)
max_chars :: proc(s: string, n: int) -> bool {
	return utf8.rune_count_in_string(s) <= n
}

/* Parses as a number (integer or float). */
@(require_results)
is_number :: proc(s: string) -> bool {
	_, ok := strconv.parse_f64(s)
	return ok
}

/* Only ASCII letters; empty is false. */
@(require_results)
is_alpha :: proc(s: string) -> bool {
	if len(s) == 0 { return false }
	for b in transmute([]byte)s {
		if !_is_letter(b) { return false }
	}
	return true
}

/* Only ASCII letters and digits; empty is false. */
@(require_results)
is_alnum :: proc(s: string) -> bool {
	if len(s) == 0 { return false }
	for b in transmute([]byte)s {
		if !_is_letter(b) && !_is_digit(b) { return false }
	}
	return true
}

/* Only ASCII digits; empty is false. */
@(require_results)
is_numeric :: proc(s: string) -> bool {
	if len(s) == 0 { return false }
	for b in transmute([]byte)s {
		if !_is_digit(b) { return false }
	}
	return true
}

/*
Pragmatic email check equivalent to `^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`.
It does not try to implement RFC 5322; confirm addresses by sending mail.
*/
@(require_results)
is_email :: proc(s: string) -> bool {
	at := strings.last_index_byte(s, '@')
	if at <= 0 || at == len(s) - 1 {
		return false
	}
	local, domain := s[:at], s[at + 1:]
	for b in transmute([]byte)local {
		if !(_is_letter(b) || _is_digit(b) || strings.index_byte("._%+-", b) >= 0) {
			return false
		}
	}
	dot := strings.last_index_byte(domain, '.')
	if dot <= 0 {
		return false
	}
	for b in transmute([]byte)domain[:dot] {
		if !(_is_letter(b) || _is_digit(b) || b == '.' || b == '-') {
			return false
		}
	}
	tld := domain[dot + 1:]
	return len(tld) >= 2 && is_alpha(tld)
}

/* `scheme://host...` with a non-empty host (like Go's `url.Parse` with scheme and host set). */
@(require_results)
is_url :: proc(s: string) -> bool {
	_, host, ok := _split_scheme_host(s)
	return ok && len(host) > 0
}

/* An `http://` or `https://` URL with a non-empty host. */
@(require_results)
is_http_url :: proc(s: string) -> bool {
	scheme, host, ok := _split_scheme_host(s)
	if !ok || len(host) == 0 {
		return false
	}
	return strings.equal_fold(scheme, "http") || strings.equal_fold(scheme, "https")
}

/* `lo <= value <= hi`. Works for any ordered type, including `time.Duration`. */
@(require_results)
between :: proc(value, lo, hi: $T) -> bool {
	return value >= lo && value <= hi
}

/* `value` equals one of `allowed`. */
@(require_results)
one_of :: proc(value: $T, allowed: ..T) -> bool {
	for a in allowed {
		if value == a { return true }
	}
	return false
}

@(private)
_is_letter :: #force_inline proc(b: byte) -> bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

@(private)
_is_digit :: #force_inline proc(b: byte) -> bool {
	return b >= '0' && b <= '9'
}

@(private)
_split_scheme_host :: proc(s: string) -> (scheme, host: string, ok: bool) {
	sep := strings.index(s, "://")
	if sep <= 0 {
		return
	}
	scheme = s[:sep]
	if !_is_letter(scheme[0]) {
		return
	}
	for b in transmute([]byte)scheme {
		if !(_is_letter(b) || _is_digit(b) || b == '+' || b == '-' || b == '.') {
			return
		}
	}
	rest := s[sep + 3:]
	end := len(rest)
	for b, i in transmute([]byte)rest {
		if b == '/' || b == '?' || b == '#' {
			end = i
			break
		}
		if b <= ' ' || b == 0x7f {
			return
		}
	}
	host = rest[:end]
	if at := strings.last_index_byte(host, '@'); at >= 0 {
		host = host[at + 1:]
	}
	return scheme, host, true
}

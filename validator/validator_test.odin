package validator

import "core:encoding/json"
import "core:testing"
import "core:time"

@(test)
test_collects_errors :: proc(t: ^testing.T) {
	v: Validator
	init(&v, context.allocator)
	defer destroy(&v)

	testing.expect(t, valid(v))
	testing.expect(t, check(&v, true, "name", "unused"))
	testing.expect(t, !check(&v, false, "name", "required"))
	check(&v, false, "name", "too short")
	check(&v, false, "age", "must be positive")
	add_error(&v, "form expired")

	testing.expect(t, !valid(v))
	testing.expect_value(t, len(v.field_errors["name"]), 2)
	msg, ok := field_error(v, "name")
	testing.expect(t, ok)
	testing.expect_value(t, msg, "required")
	_, ok = field_error(v, "missing")
	testing.expect(t, !ok)
}

@(test)
test_json_shape :: proc(t: ^testing.T) {
	v: Validator
	init(&v, context.allocator)
	defer destroy(&v)
	check(&v, false, "title", "required")
	add_error(&v, "bad")

	data, err := json.marshal(v, allocator = context.allocator)
	defer delete(data)
	testing.expect_value(t, err, nil)
	testing.expect_value(t, string(data), `{"fieldErrors":{"title":["required"]},"nonFieldErrors":["bad"]}`)
}

@(test)
test_string_checks :: proc(t: ^testing.T) {
	testing.expect(t, blank("  \t\n"))
	testing.expect(t, not_blank(" x "))
	testing.expect(t, max_chars("héllo", 5), "counts runes, not bytes")
	testing.expect(t, !max_chars("héllo!", 5))
	testing.expect(t, min_chars("日本", 2))
	testing.expect(t, is_number("-3.5e2"))
	testing.expect(t, !is_number("12abc"))
	testing.expect(t, is_alpha("abcXYZ") && !is_alpha("abc1") && !is_alpha(""))
	testing.expect(t, is_alnum("abc123") && !is_alnum("abc-123"))
	testing.expect(t, is_numeric("0123") && !is_numeric("1.5") && !is_numeric(""))
}

@(test)
test_email :: proc(t: ^testing.T) {
	good := []string{"a@b.co", "first.last+tag@example.com", "x_y%z@sub.domain.org"}
	bad  := []string{"", "a@b", "@b.com", "a@.com", "a@b.c", "a b@c.com", "a@b.c0m", "a@b.com."}
	for s in good { testing.expectf(t, is_email(s), "%q should be valid", s) }
	for s in bad  { testing.expectf(t, !is_email(s), "%q should be invalid", s) }
}

@(test)
test_url :: proc(t: ^testing.T) {
	testing.expect(t, is_url("ftp://files.example.com/x"))
	testing.expect(t, is_url("https://user:pw@example.com:8443/p?q#f"))
	testing.expect(t, !is_url("mailto:me@example.com"))
	testing.expect(t, !is_url("example.com"))
	testing.expect(t, !is_url("http:///path"))
	testing.expect(t, !is_url("http://exa mple.com"))
	testing.expect(t, is_http_url("HTTPS://example.com"))
	testing.expect(t, !is_http_url("ftp://example.com"))
}

@(test)
test_generic :: proc(t: ^testing.T) {
	testing.expect(t, between(5, 1, 10))
	testing.expect(t, !between(11, 1, 10))
	testing.expect(t, between(2.5, 2.5, 3.0))
	testing.expect(t, between(time.Second, 0, time.Minute))
	testing.expect(t, one_of("b", "a", "b", "c"))
	testing.expect(t, !one_of(4, 1, 2, 3))
}

package validator

import "core:encoding/json"
import "core:testing"

@(test)
test_field_error_order :: proc(t: ^testing.T) {
	v: Validator
	init(&v, context.allocator)
	defer destroy(&v)
	add_field_error(&v, "a", "first")
	add_field_error(&v, "a", "second")
	testing.expect_value(t, v.field_errors["a"][0], "first")
	testing.expect_value(t, v.field_errors["a"][1], "second")
}

@(test)
test_only_non_field_errors :: proc(t: ^testing.T) {
	v: Validator
	init(&v, context.allocator)
	defer destroy(&v)
	add_error(&v, "expired")
	testing.expect(t, !valid(v))
	_, ok := field_error(v, "anything")
	testing.expect(t, !ok)
}

@(test)
test_empty_json :: proc(t: ^testing.T) {
	v: Validator
	init(&v, context.allocator)
	defer destroy(&v)
	data, _ := json.marshal(v, allocator = context.allocator)
	defer delete(data)
	testing.expect_value(t, string(data), `{"fieldErrors":{},"nonFieldErrors":[]}`)
}

@(test)
test_temp_allocator_default :: proc(t: ^testing.T) {
	v: Validator
	init(&v)
	check(&v, false, "x", "bad")
	testing.expect(t, !valid(v))
	free_all(context.temp_allocator)
}

@(test)
test_url_edge_cases :: proc(t: ^testing.T) {
	testing.expect(t, is_url("http://example.com/@not-userinfo"))
	testing.expect(t, is_url("http://[::1]:8080/"))
	testing.expect(t, is_url("git+ssh://host/repo"))
	testing.expect(t, !is_url("1http://example.com"), "scheme must start with a letter")
	testing.expect(t, !is_url("ht_tp://example.com"))
	testing.expect(t, !is_url("http://user@"), "userinfo with no host")
	testing.expect(t, !is_http_url(""))
}

@(test)
test_email_edge_cases :: proc(t: ^testing.T) {
	testing.expect(t, !is_email("a@b@c.com"), "the local part may not contain @")
	testing.expect(t, !is_email("a@b_c.com"))
	testing.expect(t, is_email("a@b-c.com"))
	testing.expect(t, is_email("UPPER@EXAMPLE.COM"))
}

@(test)
test_one_of_enum :: proc(t: ^testing.T) {
	Color :: enum { Red, Green, Blue }
	testing.expect(t, one_of(Color.Green, .Red, .Green))
	testing.expect(t, !one_of(Color.Blue, .Red, .Green))
	testing.expect(t, !one_of(1), "no allowed values matches nothing")
}

@(test)
test_char_limits_boundaries :: proc(t: ^testing.T) {
	testing.expect(t, min_chars("", 0))
	testing.expect(t, max_chars("", 0))
	testing.expect(t, !min_chars("ab", 3))
	testing.expect(t, max_chars("🙂🙂", 2), "emoji count as one rune each")
}

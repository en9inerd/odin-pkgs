/*
JSON helpers for `core:http/server` handlers: body decoding, a single error format, and
validation responses.

Every error response has the shape `{"code":400,"message":"...","details":"..."}`
(`details` omitted when empty); validation failures add the `pkgs:validator` field errors.

Decoding needs the body buffered first, so put `http.body_parser` in front of the handler:

	http.route_post(&r, "/notes", httpjson.require_json, http.body_parser, create_note)

	create_note :: proc(ctx: ^http.Ctx) {
		input: Note_Input
		if !httpjson.decode_or_respond(ctx, &input) {
			return
		}
		...
		httpjson.respond(ctx, .Created, note)
	}

The maximum body size comes from the server's `body_limits` (or `http.request_set_limits`).
*/
#+vet explicit-allocators
package httpjson

import "core:encoding/json"
import "core:strings"

import http "core:http/server"
import "pkgs:validator"

Error :: struct {
	code:    int    `json:"code"`,
	message: string `json:"message"`,
	details: string `json:"details,omitempty"`,
}

@(private)
_Validation_Error :: struct {
	code:             int                       `json:"code"`,
	message:          string                    `json:"message"`,
	field_errors:     map[string][dynamic]string `json:"fieldErrors"`,
	non_field_errors: [dynamic]string            `json:"nonFieldErrors"`,
}

@(private)
_FALLBACK_500 :: `{"code":500,"message":"internal server error"}`

/*
Responds with `status` and `v` marshaled as JSON. If marshaling fails, responds with a `500`
error body instead and returns `false`.
*/
respond :: proc(ctx: ^http.Ctx, status: http.Status, v: any, opt := json.Marshal_Options{}) -> bool {
	ctx.res.status = status
	if http.respond_json(ctx, v, opt) != nil {
		ctx.res.status = .Internal_Server_Error
		_respond_raw(ctx, _FALLBACK_500)
		return false
	}
	return true
}

/* Responds with an `Error` body. `message` defaults to the lowercase status text. */
respond_error :: proc(ctx: ^http.Ctx, status: http.Status, message := "", details := "") {
	msg := message if message != "" else _status_message(status)
	respond(ctx, status, Error{code = int(status), message = msg, details = details})
}

/* Responds with the validator's field and non-field errors (status defaults to `400`). */
respond_invalid :: proc(ctx: ^http.Ctx, v: ^validator.Validator, status := http.Status.Bad_Request, message := "validation failed") {
	respond(ctx, status, _Validation_Error{
		code             = int(status),
		message          = message,
		field_errors     = v.field_errors,
		non_field_errors = v.errors,
	})
}

Decode_Error :: enum {
	None,
	Unsupported_Media_Type, // Content-Type is not JSON
	No_Body,                // `http.body_parser` did not run, or the body could not be buffered
	Empty_Body,
	Invalid_JSON,           // syntax error, wrong types, or (with `strict`) unknown fields
}

/*
Decodes the buffered request body into `out`. Strings in `out` are allocated on the request's
temp allocator, so clone anything kept past the response.

- `require_content_type`: reject bodies whose `Content-Type` is not JSON.
- `strict`: reject unknown fields.
*/
@(require_results)
decode :: proc(ctx: ^http.Ctx, out: ^$T, require_content_type := true, strict := false) -> Decode_Error {
	if require_content_type && !is_json_request(ctx) {
		return .Unsupported_Media_Type
	}
	body, ok := http.body_parser_collect(ctx, context.temp_allocator)
	if !ok {
		return .No_Body
	}
	if len(body) == 0 {
		return .Empty_Body
	}
	flags: json.Unmarshal_Flags
	if strict {
		flags += {.Disallow_Unknown_Fields}
	}
	if json.unmarshal(body, out, allocator = context.temp_allocator, flags = flags) != nil {
		return .Invalid_JSON
	}
	return .None
}

/* `decode`, responding with `415`, `400`, or `500` on failure. Returns whether decoding succeeded. */
@(require_results)
decode_or_respond :: proc(ctx: ^http.Ctx, out: ^$T, require_content_type := true, strict := false) -> bool {
	switch decode(ctx, out, require_content_type, strict) {
	case .None:
		return true
	case .Unsupported_Media_Type:
		respond_error(ctx, .Unsupported_Media_Type, "expected application/json")
	case .No_Body:
		respond_error(ctx, .Internal_Server_Error, details = "request body unavailable")
	case .Empty_Body:
		respond_error(ctx, .Bad_Request, "request body is empty")
	case .Invalid_JSON:
		respond_error(ctx, .Bad_Request, "invalid json")
	}
	return false
}

/* `Content-Type` is `application/json` or any `application/<subtype>+json`, ignoring parameters and case. */
@(require_results)
is_json_request :: proc(ctx: ^http.Ctx) -> bool {
	ct, ok := http.get_header(ctx, .Content_Type)
	if !ok {
		return false
	}
	media, _, _ := strings.partition(ct, ";")
	media = strings.trim_space(media)
	if strings.equal_fold(media, "application/json") {
		return true
	}
	return len(media) > len("application/+json") &&
		strings.equal_fold(media[:len("application/")], "application/") &&
		strings.equal_fold(media[len(media) - len("+json"):], "+json")
}

/* Middleware rejecting non-JSON request bodies with `415` before they are buffered. Requests without a body pass through. */
require_json :: proc(ctx: ^http.Ctx, next: []http.Handler) {
	clen, has_clen, _ := http.get_content_length_header(&ctx.req)
	_, chunked := http.get_header(ctx, .Transfer_Encoding)
	has_body := (has_clen && clen > 0) || chunked
	if has_body && !is_json_request(ctx) {
		respond_error(ctx, .Unsupported_Media_Type, "expected application/json")
		return
	}
	http.handle(next, ctx)
}

@(private)
_respond_raw :: proc(ctx: ^http.Ctx, body: string) {
	_ = http.set_header(ctx, .Content_Type, "application/json")
	http.respond_bytes(ctx, transmute([]byte)body)
}

@(private)
_status_message :: proc(status: http.Status) -> string {
	text := http.status_string(status)
	if len(text) > 4 {
		text = text[4:] // drop "404 "
	}
	if text == "" {
		return "error"
	}
	return strings.to_lower(text, context.temp_allocator)
}

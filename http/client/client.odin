/*
A blocking HTTP client built on libcurl (`vendor:curl`), with JSON helpers.

Requests block the calling thread, so do not call them from a `core:http/server` handler; use a
worker thread (see the server's worker pool example) or CLI code.

	c := client.Client{base_url = "https://api.example.com", headers = {{"Accept", "application/json"}}}
	user: User
	if err := client.get_json(&c, "/users/1", &user); err.kind != .None {
		fmt.eprintln(err.kind, err.status, err.message)
	}

Each thread reuses one curl handle, which keeps connections alive between requests. Call
`thread_cleanup` before a thread that made requests exits, and `cleanup` once at program exit.
HTTPS, HTTP/2, redirects, and response decompression come from the system libcurl.
*/
#+vet explicit-allocators
package client

import "base:runtime"
import "core:c"
import "core:encoding/json"
import "core:strings"
import "core:sync"
import "core:time"

import curl "vendor:curl"

DEFAULT_TIMEOUT       :: 30 * time.Second
DEFAULT_MAX_BODY_SIZE :: 32 * 1024 * 1024

Header :: struct {
	name, value: string,
}

/* Client configuration. The zero value works. Strings and slices are referenced, not copied. */
Client :: struct {
	// Prefix for relative paths (see `build_url`).
	base_url:          string,
	// Sent with every request (before per-request headers).
	headers:           []Header,
	// Total time per request. Zero means `DEFAULT_TIMEOUT`; negative disables it.
	timeout:           time.Duration,
	// Zero uses libcurl's default (300s).
	connect_timeout:   time.Duration,
	user_agent:        string,
	// Follows up to `max_redirects` redirects (zero means 10).
	follow_redirects:  bool,
	max_redirects:     int,
	// Responses larger than this fail with `.Too_Large`. Zero means `DEFAULT_MAX_BODY_SIZE`.
	max_body_size:     int,
}

Request :: struct {
	method:  string, // empty means GET
	url:     string, // absolute, or relative to `Client.base_url`
	headers: []Header,
	body:    []byte,
	// Aborts the request when it becomes true (read atomically while the transfer runs).
	cancel:  ^bool,
}

Response :: struct {
	status:  int,
	headers: []Header,
	body:    []byte,
}

Error_Kind :: enum {
	None,
	Init,            // curl could not be initialized
	Invalid_Request, // a header name or value is malformed (nothing was sent)
	Transport,       // DNS, connect, TLS, or protocol failure, including non-HTTP(S) URLs
	Timeout,
	Canceled,
	Too_Large,       // response exceeded `max_body_size`
	Status,          // non-2xx response (JSON helpers only)
	Encode,          // request body could not be marshaled
	Decode,          // response body could not be unmarshaled
}

Error :: struct {
	kind:      Error_Kind,
	// HTTP status, when a response was received.
	status:    int,
	curl_code: curl.code,
	// Error text, or the response body (truncated to 1 KiB) for `.Status`.
	message:   string,
}

/* The first response header named `name` (case-insensitive). */
@(require_results)
header :: proc(res: Response, name: string) -> (value: string, ok: bool) #optional_ok {
	for h in res.headers {
		if strings.equal_fold(h.name, name) {
			return h.value, true
		}
	}
	return "", false
}

/*
Joins `base_url` and `path` with exactly one `/` (same rules as go-pkgs). Absolute URLs (with
`://`) and an empty `base_url` return `path` unchanged.
*/
@(require_results)
build_url :: proc(base_url, path: string, allocator := context.temp_allocator) -> string {
	if base_url == "" || strings.contains(path, "://") {
		return path
	}
	if path == "" {
		return base_url
	}
	base_slash := base_url[len(base_url) - 1] == '/'
	path_slash := path[0] == '/'
	switch {
	case base_slash && path_slash:   return strings.concatenate({base_url, path[1:]}, allocator)
	case !base_slash && !path_slash: return strings.concatenate({base_url, "/", path}, allocator)
	}
	return strings.concatenate({base_url, path}, allocator)
}

/*
Performs `req`. Transport problems return an error; any HTTP status (including 4xx/5xx) is a
successful response. The response is allocated with `allocator`.
*/
@(require_results)
request :: proc(cl: ^Client, req: Request, allocator := context.temp_allocator) -> (res: Response, err: Error) {
	for hdr in cl.headers {
		if e := _check_header(hdr); e.kind != .None {
			return {}, e
		}
	}
	for hdr in req.headers {
		if e := _check_header(hdr); e.kind != .None {
			return {}, e
		}
	}

	h := _thread_handle()
	if h == nil {
		return {}, {kind = .Init, message = "curl initialization failed"}
	}
	curl.easy_reset(h)

	tmp := context.temp_allocator
	url := strings.clone_to_cstring(build_url(cl.base_url, req.url, tmp), tmp)
	method := req.method if req.method != "" else "GET"

	state := _Transfer{
		body      = make([dynamic]byte, allocator),
		headers   = make([dynamic]Header, allocator),
		allocator = allocator,
		max_body  = cl.max_body_size if cl.max_body_size > 0 else DEFAULT_MAX_BODY_SIZE,
		cancel    = req.cancel,
		ctx       = context,
	}
	err_buf: [curl.ERROR_SIZE]byte
	empty_body: [1]byte

	curl.easy_setopt(h, .URL, url)
	// libcurl otherwise accepts every protocol it was built with, including file://.
	curl.easy_setopt(h, .PROTOCOLS_STR, cstring("http,https"))
	curl.easy_setopt(h, .REDIR_PROTOCOLS_STR, cstring("http,https"))
	curl.easy_setopt(h, .NOSIGNAL, c.long(1))
	curl.easy_setopt(h, .ERRORBUFFER, raw_data(err_buf[:]))
	curl.easy_setopt(h, .ACCEPT_ENCODING, cstring(""))
	curl.easy_setopt(h, .WRITEFUNCTION, _on_write)
	curl.easy_setopt(h, .WRITEDATA, &state)
	curl.easy_setopt(h, .HEADERFUNCTION, _on_header)
	curl.easy_setopt(h, .HEADERDATA, &state)
	curl.easy_setopt(h, .NOPROGRESS, c.long(0))
	curl.easy_setopt(h, .XFERINFOFUNCTION, _on_progress)
	curl.easy_setopt(h, .XFERINFODATA, &state)

	timeout := cl.timeout if cl.timeout != 0 else DEFAULT_TIMEOUT
	if timeout > 0 {
		curl.easy_setopt(h, .TIMEOUT_MS, _millis(timeout))
	}
	if cl.connect_timeout > 0 {
		curl.easy_setopt(h, .CONNECTTIMEOUT_MS, _millis(cl.connect_timeout))
	}
	if cl.user_agent != "" {
		curl.easy_setopt(h, .USERAGENT, strings.clone_to_cstring(cl.user_agent, tmp))
	}
	if cl.follow_redirects {
		curl.easy_setopt(h, .FOLLOWLOCATION, c.long(1))
		curl.easy_setopt(h, .MAXREDIRS, c.long(cl.max_redirects if cl.max_redirects > 0 else 10))
	}

	switch method {
	case "GET":
		curl.easy_setopt(h, .HTTPGET, c.long(1))
	case "HEAD":
		curl.easy_setopt(h, .NOBODY, c.long(1))
	case:
		curl.easy_setopt(h, .CUSTOMREQUEST, strings.clone_to_cstring(method, tmp))
	}
	if len(req.body) > 0 || method == "POST" || method == "PUT" || method == "PATCH" {
		curl.easy_setopt(h, .POSTFIELDSIZE_LARGE, curl.off_t(len(req.body)))
		curl.easy_setopt(h, .POSTFIELDS, rawptr(raw_data(req.body)) if len(req.body) > 0 else rawptr(&empty_body))
	}

	list: ^curl.slist
	defer curl.slist_free_all(list)
	for hdr in cl.headers {
		list = curl.slist_append(list, _header_line(hdr, tmp))
	}
	for hdr in req.headers {
		list = curl.slist_append(list, _header_line(hdr, tmp))
	}
	// Disable curl's automatic "Expect: 100-continue" for bodies over 1 MiB.
	list = curl.slist_append(list, "Expect:")
	curl.easy_setopt(h, .HTTPHEADER, list)

	code := curl.easy_perform(h)
	status: c.long
	curl.easy_getinfo(h, .RESPONSE_CODE, &status)
	res = Response{status = int(status), headers = state.headers[:], body = state.body[:]}

	if code != .E_OK {
		err = {curl_code = code, status = int(status)}
		switch {
		case state.too_large:               err.kind = .Too_Large
		case state.canceled:                err.kind = .Canceled
		case code == .E_OPERATION_TIMEDOUT: err.kind = .Timeout
		case:                               err.kind = .Transport
		}
		msg := string(cstring(raw_data(err_buf[:])))
		if msg == "" {
			msg = string(curl.easy_strerror(code))
		}
		err.message, _ = strings.clone(msg, allocator)
	}
	return
}

@(require_results)
get :: proc(cl: ^Client, url: string, headers: []Header = nil, allocator := context.temp_allocator) -> (Response, Error) {
	return request(cl, {method = "GET", url = url, headers = headers}, allocator)
}

@(require_results)
post :: proc(cl: ^Client, url: string, body: []byte, content_type: string, headers: []Header = nil, allocator := context.temp_allocator) -> (Response, Error) {
	return _with_body(cl, "POST", url, body, content_type, headers, allocator)
}

@(require_results)
put :: proc(cl: ^Client, url: string, body: []byte, content_type: string, headers: []Header = nil, allocator := context.temp_allocator) -> (Response, Error) {
	return _with_body(cl, "PUT", url, body, content_type, headers, allocator)
}

@(require_results)
patch :: proc(cl: ^Client, url: string, body: []byte, content_type: string, headers: []Header = nil, allocator := context.temp_allocator) -> (Response, Error) {
	return _with_body(cl, "PATCH", url, body, content_type, headers, allocator)
}

@(require_results)
delete_ :: proc(cl: ^Client, url: string, headers: []Header = nil, allocator := context.temp_allocator) -> (Response, Error) {
	return request(cl, {method = "DELETE", url = url, headers = headers}, allocator)
}

/*
GET `url` and unmarshal the JSON response into `out` (pass nil to ignore the body). Non-2xx
responses return `.Status` with the body in `message`. Strings in `out` use `allocator`.
*/
@(require_results)
get_json :: proc(cl: ^Client, url: string, out: any, allocator := context.temp_allocator) -> Error {
	return send_json(cl, "GET", url, nil, out, allocator)
}

@(require_results)
post_json :: proc(cl: ^Client, url: string, body: any, out: any, allocator := context.temp_allocator) -> Error {
	return send_json(cl, "POST", url, body, out, allocator)
}

@(require_results)
put_json :: proc(cl: ^Client, url: string, body: any, out: any, allocator := context.temp_allocator) -> Error {
	return send_json(cl, "PUT", url, body, out, allocator)
}

@(require_results)
patch_json :: proc(cl: ^Client, url: string, body: any, out: any, allocator := context.temp_allocator) -> Error {
	return send_json(cl, "PATCH", url, body, out, allocator)
}

@(require_results)
delete_json :: proc(cl: ^Client, url: string, out: any, allocator := context.temp_allocator) -> Error {
	return send_json(cl, "DELETE", url, nil, out, allocator)
}

/* Sends `body` (marshaled as JSON unless nil) with `method` and decodes the response into `out`. */
@(require_results)
send_json :: proc(cl: ^Client, method, url: string, body: any, out: any, allocator := context.temp_allocator) -> Error {
	payload: []byte
	headers := []Header{{"Accept", "application/json"}, {"Content-Type", "application/json"}}
	if body != nil {
		data, marshal_err := json.marshal(body, allocator = context.temp_allocator)
		if marshal_err != nil {
			return {kind = .Encode, message = "could not marshal request body"}
		}
		payload = data
	} else {
		headers = headers[:1]
	}
	res, err := request(cl, {method = method, url = url, headers = headers, body = payload}, allocator)
	if err.kind != .None {
		return err
	}
	return decode_json_response(res, out, allocator)
}

/* Port of go-pkgs `DecodeJSONResponse`: `.Status` for non-2xx, else unmarshal into `out` unless nil. */
@(require_results)
decode_json_response :: proc(res: Response, out: any, allocator := context.temp_allocator) -> Error {
	if res.status < 200 || res.status >= 300 {
		return {kind = .Status, status = res.status, message = string(res.body[:min(len(res.body), 1024)])}
	}
	if out == nil || len(res.body) == 0 {
		return {status = res.status}
	}
	if json.unmarshal_any(res.body, out, allocator = allocator) != nil {
		return {kind = .Decode, status = res.status, message = "could not unmarshal response body"}
	}
	return {status = res.status}
}

/* Initializes libcurl. Called automatically by the first request; call it from `main` to fail early. */
init :: proc() -> bool {
	sync.once_do(&_global_once, proc() {
		_global_ok = curl.global_init(curl.GLOBAL_DEFAULT) == .E_OK
	})
	return _global_ok
}

/* Releases libcurl global state. Call once at exit, after all threads stopped making requests. */
cleanup :: proc() {
	thread_cleanup()
	if _global_ok {
		curl.global_cleanup()
	}
}

/* Frees the calling thread's cached curl handle (and its open connections). */
thread_cleanup :: proc() {
	if _handle != nil {
		curl.easy_cleanup(_handle)
		_handle = nil
	}
}

@(private)
_global_once: sync.Once
@(private)
_global_ok: bool
@(private, thread_local)
_handle: ^curl.CURL

@(private)
_thread_handle :: proc() -> ^curl.CURL {
	if _handle == nil && init() {
		_handle = curl.easy_init()
	}
	return _handle
}

@(private)
_Transfer :: struct {
	body:      [dynamic]byte,
	headers:   [dynamic]Header,
	allocator: runtime.Allocator,
	max_body:  int,
	cancel:    ^bool,
	too_large: bool,
	canceled:  bool,
	ctx:       runtime.Context,
}

@(private)
_on_write :: proc "c" (buffer: [^]byte, size, nitems: c.size_t, userdata: rawptr) -> c.size_t {
	t := (^_Transfer)(userdata)
	context = t.ctx
	n := int(size * nitems)
	if len(t.body) + n > t.max_body {
		t.too_large = true
		return 0
	}
	if _, err := append(&t.body, ..buffer[:n]); err != nil {
		return 0
	}
	return c.size_t(n)
}

@(private)
_on_header :: proc "c" (buffer: [^]byte, size, nitems: c.size_t, userdata: rawptr) -> c.size_t {
	t := (^_Transfer)(userdata)
	context = t.ctx
	n := int(size * nitems)
	line := strings.trim_right(string(buffer[:n]), "\r\n")

	// A new status line starts a new header block (redirects, 1xx responses).
	if strings.has_prefix(line, "HTTP/") {
		for h in t.headers {
			delete(h.name, t.allocator)
			delete(h.value, t.allocator)
		}
		clear(&t.headers)
		return c.size_t(n)
	}
	name, sep, value := strings.partition(line, ":")
	if sep != "" {
		owned_name, _  := strings.clone(strings.trim_space(name), t.allocator)
		owned_value, _ := strings.clone(strings.trim_space(value), t.allocator)
		append(&t.headers, Header{owned_name, owned_value})
	}
	return c.size_t(n)
}

@(private)
_on_progress :: proc "c" (userdata: rawptr, dltotal, dlnow, ultotal, ulnow: curl.off_t) -> c.int {
	t := (^_Transfer)(userdata)
	if t.cancel != nil && sync.atomic_load(t.cancel) {
		t.canceled = true
		return 1
	}
	return 0
}

@(private)
_with_body :: proc(cl: ^Client, method, url: string, body: []byte, content_type: string, headers: []Header, allocator: runtime.Allocator) -> (Response, Error) {
	all := make([dynamic]Header, 0, len(headers) + 1, context.temp_allocator)
	if content_type != "" {
		append(&all, Header{"Content-Type", content_type})
	}
	append(&all, ..headers)
	return request(cl, {method = method, url = url, headers = all[:], body = body}, allocator)
}

// libcurl sends header lines verbatim, so CR/LF in a value would inject extra headers.
@(private)
_check_header :: proc(h: Header) -> Error {
	if len(h.name) == 0 {
		return {kind = .Invalid_Request, message = "empty header name"}
	}
	for b in transmute([]byte)h.name {
		switch b {
		case 'a'..='z', 'A'..='Z', '0'..='9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		case:
			return {kind = .Invalid_Request, message = "invalid header name"}
		}
	}
	for b in transmute([]byte)h.value {
		if b == '\r' || b == '\n' || b == 0 {
			return {kind = .Invalid_Request, message = "invalid header value"}
		}
	}
	return {}
}

// `c.long` is 32 bits on Windows, where ~25 days of milliseconds would overflow.
@(private)
_millis :: proc(d: time.Duration) -> c.long {
	return c.long(min(i64(d / time.Millisecond), i64(max(c.long))))
}

@(private)
_header_line :: proc(h: Header, allocator: runtime.Allocator) -> cstring {
	return strings.clone_to_cstring(strings.concatenate({h.name, ": ", h.value}, allocator), allocator)
}

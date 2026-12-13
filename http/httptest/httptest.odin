/*
In-process test harness for `core:http/server`.

`start` runs a real server on `127.0.0.1` with an OS-assigned port on a background thread.
`request` and its helpers talk to it over a plain blocking TCP connection with a minimal
HTTP/1.1 client (every request sends `Connection: close` and reads until EOF).

	ts: httptest.Server
	httptest.start(&ts, {http.router(&r)})
	defer httptest.stop(&ts)

	res, ok := httptest.get(&ts, "/hello")
	testing.expect_value(t, res.status, 200)
*/
#+vet explicit-allocators
package httptest

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

import http "core:http/server"

/* A running test server. Must not be copied or moved after `start`. */
Server :: struct {
	server:     http.Server,
	port:       int,
	listen_err: http.Error,
	serve_err:  http.Serve_Error,
	_thread:    ^thread.Thread,
	_ready:     sync.Sema,
	_opts:      http.Options,
}

/*
Starts serving `handlers` (the slice must outlive the server). `opts.handlers`, `address`,
`port`, and `thread_count` are overridden; other options such as limits are kept.
*/
@(require_results)
start :: proc(ts: ^Server, handlers: []http.Handler, opts := http.Options{}) -> bool {
	ts._opts              = opts
	ts._opts.handlers     = handlers
	ts._opts.address      = net.IP4_Loopback
	ts._opts.port         = http.OS_ASSIGNED_PORT
	ts._opts.thread_count = 1

	ts._thread = thread.create_and_start_with_poly_data(ts, _serve_thread, context)
	sync.sema_wait(&ts._ready)
	if ts.listen_err != nil {
		thread.join(ts._thread)
		thread.destroy(ts._thread)
		ts._thread = nil
		return false
	}
	return true
}

/* Gracefully shuts the server down and joins its thread. */
stop :: proc(ts: ^Server) {
	if ts._thread == nil {
		return
	}
	http.shutdown(&ts.server)
	thread.join(ts._thread)
	thread.destroy(ts._thread)
	ts._thread = nil
}

@(private)
_serve_thread :: proc(ts: ^Server) {
	ts.server = http.server_make(ts._opts, context.allocator)
	defer http.server_destroy(&ts.server)

	if err := http.listen(&ts.server); err != nil {
		ts.listen_err = err
		sync.sema_post(&ts._ready)
		return
	}
	ts.port = ts.server.endpoint.port
	sync.sema_post(&ts._ready)

	ts.serve_err = http.serve(&ts.server)
}

/* `http://127.0.0.1:<port><path>`, allocated with `allocator`. */
@(require_results)
url :: proc(ts: ^Server, path := "/", allocator := context.temp_allocator) -> string {
	return fmt.aprintf("http://127.0.0.1:%d%s", ts.port, path, allocator = allocator)
}

Header :: struct {
	name, value: string,
}

Response :: struct {
	status:  int,
	reason:  string,
	headers: []Header,
	body:    string,
	raw:     string,
}

/* First header named `name` (case-insensitive). */
@(require_results)
header :: proc(res: Response, name: string) -> (value: string, ok: bool) #optional_ok {
	for h in res.headers {
		if strings.equal_fold(h.name, name) {
			return h.value, true
		}
	}
	return "", false
}

/* Every value of header `name` (case-insensitive), in order. */
@(require_results)
header_all :: proc(res: Response, name: string, allocator := context.temp_allocator) -> []string {
	out := make([dynamic]string, allocator)
	for h in res.headers {
		if strings.equal_fold(h.name, name) {
			append(&out, h.value)
		}
	}
	return out[:]
}

DEFAULT_TIMEOUT :: 5 * time.Second

/*
Sends one request and reads the whole response. `Host`, `Connection: close`, and (when `body`
is non-empty) `Content-Length` are added automatically. Everything in the returned `Response`
is allocated with `allocator`.
*/
@(require_results)
request :: proc(
	ts: ^Server,
	method, path: string,
	headers: []Header = nil,
	body := "",
	allocator := context.temp_allocator,
) -> (res: Response, ok: bool) {
	b := strings.builder_make(allocator)
	defer strings.builder_destroy(&b)

	fmt.sbprintf(&b, "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n", method, path, ts.port)
	has_length := false
	for h in headers {
		fmt.sbprintf(&b, "%s: %s\r\n", h.name, h.value)
		has_length ||= strings.equal_fold(h.name, "Content-Length") || strings.equal_fold(h.name, "Transfer-Encoding")
	}
	if len(body) > 0 && !has_length {
		fmt.sbprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	strings.write_string(&b, "\r\n")
	strings.write_string(&b, body)

	return raw(ts, strings.to_string(b), allocator)
}

@(require_results)
get :: proc(ts: ^Server, path: string, headers: []Header = nil, allocator := context.temp_allocator) -> (Response, bool) {
	return request(ts, "GET", path, headers, "", allocator)
}

@(require_results)
post :: proc(ts: ^Server, path, body: string, headers: []Header = nil, allocator := context.temp_allocator) -> (Response, bool) {
	return request(ts, "POST", path, headers, body, allocator)
}

/* Sends `raw_request` verbatim and parses the response (the request should ask for `Connection: close`). */
@(require_results)
raw :: proc(ts: ^Server, raw_request: string, allocator := context.temp_allocator) -> (res: Response, ok: bool) {
	sock, dial_err := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = ts.port})
	if dial_err != nil {
		return
	}
	defer net.close(sock)
	_ = net.set_option(sock, .Receive_Timeout, DEFAULT_TIMEOUT)
	_ = net.set_option(sock, .Send_Timeout, DEFAULT_TIMEOUT)

	data := transmute([]byte)raw_request
	for len(data) > 0 {
		n, send_err := net.send_tcp(sock, data)
		if send_err != nil {
			return
		}
		data = data[n:]
	}

	buf := make([dynamic]byte, 0, 4096, allocator)
	chunk: [4096]byte
	for {
		n, recv_err := net.recv_tcp(sock, chunk[:])
		if n > 0 {
			append(&buf, ..chunk[:n])
		}
		if recv_err != nil || n == 0 {
			break
		}
	}
	return parse_response(string(buf[:]), allocator)
}

/* Parses a complete HTTP/1.1 response, decoding chunked bodies. */
@(require_results)
parse_response :: proc(data: string, allocator := context.temp_allocator) -> (res: Response, ok: bool) {
	res.raw = data
	head_end := strings.index(data, "\r\n\r\n")
	if head_end < 0 {
		return
	}
	head, rest := data[:head_end], data[head_end + 4:]

	status_line, _, header_block := _cut(head, "\r\n")
	proto, _, status_rest := _cut(status_line, " ")
	if !strings.has_prefix(proto, "HTTP/1.") {
		return
	}
	code, _, reason := _cut(status_rest, " ")
	res.status = strconv.parse_int(code, 10) or_return
	res.reason = reason

	headers := make([dynamic]Header, allocator)
	for line in strings.split_lines_iterator(&header_block) {
		name, found, value := _cut(line, ":")
		if !found {
			continue
		}
		append(&headers, Header{strings.trim_space(name), strings.trim_space(value)})
	}
	res.headers = headers[:]

	if te, has_te := header(res, "Transfer-Encoding"); has_te && strings.contains(te, "chunked") {
		res.body = _dechunk(rest, allocator) or_return
	} else if cl, has_cl := header(res, "Content-Length"); has_cl {
		n := strconv.parse_int(cl, 10) or_return
		if n > len(rest) {
			return
		}
		res.body = rest[:n]
	} else {
		res.body = rest
	}
	return res, true
}

@(private)
_cut :: proc(s, sep: string) -> (before: string, found: bool, after: string) {
	i := strings.index(s, sep)
	if i < 0 {
		return s, false, ""
	}
	return s[:i], true, s[i + len(sep):]
}

@(private)
_dechunk :: proc(data: string, allocator: runtime.Allocator) -> (body: string, ok: bool) {
	out := make([dynamic]byte, allocator)
	rest := data
	for {
		size_line, found, after := _cut(rest, "\r\n")
		if !found {
			return
		}
		size_str, _, _ := _cut(size_line, ";")
		size := strconv.parse_int(strings.trim_space(size_str), 16) or_return
		if size == 0 {
			return string(out[:]), true
		}
		if len(after) < size + 2 {
			return
		}
		append(&out, ..transmute([]byte)after[:size])
		rest = after[size + 2:]
	}
}

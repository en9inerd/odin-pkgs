package middleware

import "base:runtime"
import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:net"
import "core:time"

import http "core:http/server"

Access_Log_Format :: enum {
	Text, // GET /path 200 512B 1.2ms ip=1.2.3.4 rid=...
	JSON, // {"method":"GET","path":"/path","status":200,...}
}

/*
Logs one line per finished request through `context.logger`, or stderr when no logger is set.
Includes `client_ip` and `get_request_id`, so place it after `real_ip` and `request_id`.
*/
Access_Log :: struct {
	format: Access_Log_Format,
	// Unset means `.Info`.
	level:  Maybe(log.Level),
}

@(private)
_Access_Entry :: struct {
	method:      string  `json:"method"`,
	path:        string  `json:"path"`,
	status:      int     `json:"status"`,
	bytes:       int     `json:"bytes"`,
	duration_ms: f64     `json:"duration_ms"`,
	ip:          string  `json:"ip"`,
	request_id:  string  `json:"request_id,omitempty"`,
}

@(private)
_Access_Start :: struct {
	cfg:   ^Access_Log,
	start: time.Tick,
}

@(require_results)
access_log :: proc(a: ^Access_Log) -> http.Handler {
	return http.middleware_with_data(a, proc(data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
		_ = http.response_defer(ctx, _Access_Start{(^Access_Log)(data), time.tick_now()}, _access_log_write)
		http.handle(next, ctx)
	})
}

@(private)
_access_log_write :: proc(ctx: ^http.Ctx, s: _Access_Start) {
	entry := _Access_Entry{
		method      = http.method_string(ctx.req.line.method),
		path        = request_path(ctx),
		status      = int(ctx.res.status),
		bytes       = ctx.res.sent,
		duration_ms = time.duration_milliseconds(time.tick_since(s.start)),
		ip          = net.address_to_string(client_ip(ctx), context.temp_allocator),
		request_id  = get_request_id(ctx),
	}

	line: string
	switch s.cfg.format {
	case .Text:
		line = fmt.tprintf("%s %s %d %dB %.3fms ip=%s", entry.method, entry.path, entry.status, entry.bytes, entry.duration_ms, entry.ip)
		if entry.request_id != "" {
			line = fmt.tprintf("%s rid=%s", line, entry.request_id)
		}
	case .JSON:
		data, err := json.marshal(entry, allocator = context.temp_allocator)
		if err != nil {
			return
		}
		line = string(data)
	}

	if context.logger.procedure == nil || context.logger.procedure == runtime.default_logger_proc {
		fmt.eprintln(line)
		return
	}
	logger := context.logger
	logger.options -= {.Line, .Short_File_Path, .Long_File_Path, .Procedure}
	context.logger = logger
	log.log(s.cfg.level.? or_else .Info, line)
}

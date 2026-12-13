// Notes API using every package in the collection.
//
// Run:   make run-api
// Probe: ./.bin/examples_api healthcheck
//
// Try:
//   curl -i -c jar -H 'Content-Type: application/json' -d '{"user":"alice"}' localhost:8080/login
//   curl -i -b jar -H 'Content-Type: application/json' -d '{"title":"hi","body":"there"}' localhost:8080/api/notes
//   curl -i -b jar localhost:8080/api/notes
//   curl -i -b jar localhost:8080/api/notes/1
//   curl -i -b jar -X DELETE localhost:8080/api/notes/1
//   curl -i localhost:8080/healthz
package main

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:terminal"
import "core:time"

import http "core:http/server"
import "pkgs:http/auth"
import "pkgs:http/client"
import "pkgs:http/httpjson"
import mw "pkgs:http/middleware"
import "pkgs:realip"
import "pkgs:validator"

PORT :: 8080

Note :: struct {
	id:     int    `json:"id"`,
	author: string `json:"author"`,
	title:  string `json:"title"`,
	body:   string `json:"body"`,
}

Store :: struct {
	mu:      sync.RW_Mutex,
	next_id: int,
	notes:   map[int]Note,
}

store:    Store
sessions: auth.Session_Store

COOKIE :: auth.Cookie_Options{name = "sid"}

main :: proc() {
	if len(os.args) > 1 && os.args[1] == "healthcheck" {
		err := client.health_check(fmt.tprintf("http://127.0.0.1:%d/healthz", PORT))
		client.cleanup()
		os.exit(0 if err.kind == .None else 1)
	}

	auth.store_init(&sessions, 24 * time.Hour, sliding = true)
	defer auth.store_destroy(&sessions)
	store.notes = make(map[int]Note)
	defer delete(store.notes)

	// Middleware state must outlive the server.
	proxies, bad, ok := realip.trusted_make({"127.0.0.1", "10.0.0.0/8"})
	fmt.assertf(ok, "invalid trusted proxy %q", bad)
	defer realip.trusted_destroy(&proxies)
	real_ip := mw.Real_IP{trusted = proxies}

	access := mw.Access_Log{format = .Text}
	throttle := mw.Throttle{limit = 1000}

	limiter: mw.Rate_Limit
	mw.rate_limit_init(&limiter, {rate = 20, burst = 40, max_keys = 100_000})
	defer mw.rate_limit_destroy(&limiter)

	cors: mw.Cors
	mw.cors_init(&cors, {origins = {"http://localhost:3000"}, credentials = true})
	defer mw.cors_destroy(&cors)

	require_session := auth.Require_Session{store = &sessions, cookie = COOKIE, on_unauthorized = proc(ctx: ^http.Ctx) {
		httpjson.respond_error(ctx, .Unauthorized, "login required")
	}}
	health := mw.Health{checks = {{name = "store", check = proc(_: rawptr) -> (bool, string) { return true, "" }}}}

	api := http.router_make()
	defer http.router_destroy(api)
	http.route_get   (&api, "/notes",     list_notes)
	http.route_post  (&api, "/notes",     httpjson.require_json, http.body_parser, create_note)
	http.route_get   (&api, "/notes/:id", get_note)
	http.route_delete(&api, "/notes/:id", delete_note)

	r := http.router_make()
	defer http.router_destroy(r)
	http.route_get (&r, "/healthz", mw.health(&health))
	http.route_post(&r, "/login",   httpjson.require_json, http.body_parser, login)
	http.route_post(&r, "/logout",  logout)
	http.route_all (&r, "/api/*",   auth.require_session(&require_session), http.router(&api))

	handlers := []http.Handler{
		mw.request_id,
		mw.real_ip(&real_ip),
		mw.access_log(&access),
		mw.throttle(&throttle),
		mw.rate_limit(&limiter),
		mw.cors(&cors),
		mw.secure_headers(&mw.DEFAULT_SECURE_HEADERS),
		mw.strip_slash,
		http.router(&r),
	}

	s := http.server_make({port = PORT, handlers = handlers})
	terminal.set_termination_handler(proc "contextless" (server: rawptr) -> bool {
		return http.shutdown_async((^http.Server)(server))
	}, rawptr(&s))
	defer terminal.set_termination_handler(nil, nil)

	fmt.printfln("Listening on http://127.0.0.1:%d", PORT)
	err := http.listen_and_serve(&s)
	fmt.assertf(err == nil, "server error: %v", err)
}

login :: proc(ctx: ^http.Ctx) {
	Input :: struct { user: string }
	in_: Input
	if !httpjson.decode_or_respond(ctx, &in_) {
		return
	}

	v: validator.Validator
	validator.init(&v)
	validator.check(&v, validator.not_blank(in_.user), "user", "required")
	validator.check(&v, validator.max_chars(in_.user, 64), "user", "at most 64 characters")
	if !validator.valid(v) {
		httpjson.respond_invalid(ctx, &v)
		return
	}

	id, ok := auth.store_create(&sessions, in_.user)
	if !ok || auth.set_session_cookie(ctx, id, COOKIE) != nil {
		httpjson.respond_error(ctx, .Internal_Server_Error)
		return
	}
	httpjson.respond(ctx, .OK, struct{ user: string }{in_.user})
}

logout :: proc(ctx: ^http.Ctx) {
	if id, ok := http.get_cookie(ctx, auth.cookie_name(COOKIE)); ok {
		auth.store_delete(&sessions, id)
	}
	_ = auth.clear_session_cookie(ctx, COOKIE)
	ctx.res.status = .No_Content
	http.respond(ctx)
}

// Notes are private to their author.
current_user :: proc(ctx: ^http.Ctx) -> string {
	session, _ := auth.current_session(ctx)
	return session.value
}

list_notes :: proc(ctx: ^http.Ctx) {
	q, has_q := http.query_get(ctx, "q")
	user := current_user(ctx)
	matching := make([dynamic]Note, context.temp_allocator)
	if sync.shared_guard(&store.mu) {
		for _, note in store.notes {
			if note.author != user {
				continue
			}
			if !has_q || strings.contains(note.title, q) || strings.contains(note.body, q) {
				append(&matching, note)
			}
		}
	}
	slice.sort_by_key(matching[:], proc(n: Note) -> int { return n.id })
	httpjson.respond(ctx, .OK, matching[:])
}

create_note :: proc(ctx: ^http.Ctx) {
	Input :: struct { title, body: string }
	in_: Input
	if !httpjson.decode_or_respond(ctx, &in_, strict = true) {
		return
	}

	v: validator.Validator
	validator.init(&v)
	validator.check(&v, validator.not_blank(in_.title), "title", "required")
	validator.check(&v, validator.max_chars(in_.title, 200), "title", "at most 200 characters")
	validator.check(&v, validator.max_chars(in_.body, 10_000), "body", "at most 10000 characters")
	if !validator.valid(v) {
		httpjson.respond_invalid(ctx, &v)
		return
	}

	// Request memory is freed after the response, so clone what the store keeps.
	note := Note{
		id     = sync.atomic_add(&store.next_id, 1) + 1,
		author = strings.clone(current_user(ctx)),
		title  = strings.clone(in_.title),
		body   = strings.clone(in_.body),
	}
	if sync.guard(&store.mu) {
		store.notes[note.id] = note
	}
	httpjson.respond(ctx, .Created, note)
}

get_note :: proc(ctx: ^http.Ctx) {
	id, ok := http.route_param_int(ctx, "id")
	if !ok {
		httpjson.respond_error(ctx, .Bad_Request, "invalid id")
		return
	}
	note: Note
	found: bool
	if sync.shared_guard(&store.mu) {
		note, found = store.notes[id]
	}
	// Other users' notes answer 404 so their IDs are not revealed.
	if !found || note.author != current_user(ctx) {
		httpjson.respond_error(ctx, .Not_Found)
		return
	}
	httpjson.respond(ctx, .OK, note)
}

delete_note :: proc(ctx: ^http.Ctx) {
	id, ok := http.route_param_int(ctx, "id")
	if !ok {
		httpjson.respond_error(ctx, .Bad_Request, "invalid id")
		return
	}
	deleted := false
	if sync.guard(&store.mu) {
		if note, found := store.notes[id]; found && note.author == current_user(ctx) {
			delete(note.author)
			delete(note.title)
			delete(note.body)
			delete_key(&store.notes, id)
			deleted = true
		}
	}
	if !deleted {
		httpjson.respond_error(ctx, .Not_Found)
		return
	}
	ctx.res.status = .No_Content
	http.respond(ctx)
}

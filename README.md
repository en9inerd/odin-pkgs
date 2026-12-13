# odin-pkgs

Personal collection of Odin packages, ported from [en9inerd/go-pkgs](https://github.com/en9inerd/go-pkgs)
and adapted to Odin and `core:http/server`.

Requires Odin nightly with `core:http/server` (tested with `dev-2026-12-nightly:80bb3c4`).
`http/client` also needs libcurl, which ships with macOS and is a package on Linux
(`libcurl4-openssl-dev` or `curl-devel`).

## Usage

Use the repository as an Odin collection:

```sh
odin build . -collection:pkgs=/path/to/odin-pkgs
```

```odin
import "pkgs:realip"
import mw "pkgs:http/middleware"
```

## Packages

| Package | Purpose |
|---|---|
| `realip` | Client IP from `X-Forwarded-For` / `X-Real-IP`, trusting only configured proxies |
| `ratelimit` | Token bucket, fixed window, and a sharded thread-safe per-key limiter |
| `retry` | Exponential backoff with jitter and cancellation |
| `validator` | Field-error collector plus string, email, URL, and range checks |
| `http/middleware` | `cors`, `secure_headers`, `static_headers`, `request_id`, `real_ip`, `rate_limit`, `throttle`, `access_log`, `strip_slash`, `health` |
| `http/httpjson` | JSON body decoding, one error format, validation responses, time-range query parsing |
| `http/auth` | In-memory sessions, session cookies, `require_session`, `require_bearer`, HMAC-signed values |
| `http/client` | Blocking HTTP client on libcurl with JSON helpers, `health_check`, and long polling |
| `http/httptest` | Runs a real server on a random port, plus a raw HTTP/1.1 client for tests |

`examples/api` is a notes API that uses every package.

## Conventions

- Configurable middleware takes a pointer to a state or config struct and returns an
  `http.Handler`. That struct must outlive the server.
- Nothing blocks a server event loop. `retry.run`, `client.*`, and `client.poll` block, so
  call them from worker threads or CLI code.
- Every package uses `#+vet explicit-allocators`. Request-scoped helpers default to
  `context.temp_allocator`, which the server frees after each response.

## Development

```sh
make -j4              # check + test + build examples
make test/http/auth   # one package
make help             # all targets
```

New packages must be added to `PKGS` in the `Makefile`.

## License

[MIT](LICENSE)

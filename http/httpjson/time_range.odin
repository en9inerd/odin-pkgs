package httpjson

import "core:strconv"
import "core:time"

import http "core:http/server"

/*
Parses a timestamp in one of the formats accepted by go-pkgs `ParseDateRange`:
RFC 3339 (with zone), `YYYY-MM-DDTHH:MM:SS[.fraction]`, `YYYY-MM-DDTHH:MM`, or `YYYYMMDD`.
Timestamps without a zone are taken as UTC.
*/
@(require_results)
parse_time :: proc(s: string) -> (t: time.Time, ok: bool) {
	if res, consumed := time.rfc3339_to_time_utc(s); consumed == len(s) && consumed > 0 {
		return res, true
	}

	if len(s) == 8 {
		y := _digits(s[0:4]) or_return
		m := _digits(s[4:6]) or_return
		d := _digits(s[6:8]) or_return
		return time.datetime_to_time(y, m, d, 0, 0, 0)
	}

	if len(s) < 16 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' {
		return
	}
	y  := _digits(s[0:4])   or_return
	mo := _digits(s[5:7])   or_return
	d  := _digits(s[8:10])  or_return
	h  := _digits(s[11:13]) or_return
	mi := _digits(s[14:16]) or_return
	sec, nsec := 0, 0
	if len(s) > 16 {
		if len(s) < 19 || s[16] != ':' {
			return
		}
		sec = _digits(s[17:19]) or_return
		if len(s) > 19 {
			if s[19] != '.' || len(s) == 20 || len(s) > 29 {
				return
			}
			frac := s[20:]
			nsec = _digits(frac) or_return
			for _ in len(frac) ..< 9 {
				nsec *= 10
			}
		}
	}
	return time.datetime_to_time(y, mo, d, h, mi, sec, nsec)
}

/*
Reads and parses the `from` and `to` query parameters. `ok` is false when either is missing or
malformed; `bad_key` then names the offending parameter.
*/
@(require_results)
query_time_range :: proc(ctx: ^http.Ctx, from_key := "from", to_key := "to") -> (from, to: time.Time, bad_key: string, ok: bool) {
	from_s, has_from := http.query_get(ctx, from_key)
	if !has_from {
		return {}, {}, from_key, false
	}
	from_ok: bool
	from, from_ok = parse_time(from_s)
	if !from_ok {
		return {}, {}, from_key, false
	}
	to_s, has_to := http.query_get(ctx, to_key)
	if !has_to {
		return {}, {}, to_key, false
	}
	to_ok: bool
	to, to_ok = parse_time(to_s)
	if !to_ok {
		return {}, {}, to_key, false
	}
	return from, to, "", true
}

@(private)
_digits :: proc(s: string) -> (n: int, ok: bool) {
	for b in transmute([]byte)s {
		if b < '0' || b > '9' {
			return
		}
	}
	return strconv.parse_int(s, 10)
}

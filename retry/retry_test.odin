package retry

import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(private="file")
Recorder :: struct {
	outcomes: []Outcome,
	calls:    int,
}

@(private="file")
record :: proc(r: ^Recorder, attempt: int) -> Outcome {
	r.calls += 1
	return r.outcomes[min(attempt, len(r.outcomes) - 1)]
}

@(private="file", thread_local)
slept_buf: [16]time.Duration
@(private="file", thread_local)
slept_len: int

@(private="file")
fake_sleep :: proc(d: time.Duration, cancel: ^bool) -> bool {
	if slept_len < len(slept_buf) {
		slept_buf[slept_len] = d
		slept_len += 1
	}
	return false
}

@(private="file")
slept :: proc() -> []time.Duration {
	return slept_buf[:slept_len]
}

@(private="file")
FAST :: Strategy{max_attempts = 4, initial_delay = 10 * time.Millisecond, max_delay = 25 * time.Millisecond, multiplier = 2, sleep = fake_sleep}

@(test)
test_success_first_attempt :: proc(t: ^testing.T) {
	r := Recorder{outcomes = {.Success}}
	res, n := run_poly(FAST, &r, record)
	testing.expect_value(t, res, Result.Ok)
	testing.expect_value(t, n, 1)
}

@(test)
test_retries_then_succeeds :: proc(t: ^testing.T) {
	slept_len = 0
	r := Recorder{outcomes = {.Retry, .Retry, .Success}}
	res, n := run_poly(FAST, &r, record)
	testing.expect_value(t, res, Result.Ok)
	testing.expect_value(t, n, 3)
	testing.expect_value(t, len(slept()), 2)
	testing.expect_value(t, slept()[0], 10 * time.Millisecond)
	testing.expect_value(t, slept()[1], 20 * time.Millisecond)
}

@(test)
test_exhausted_no_sleep_after_last :: proc(t: ^testing.T) {
	slept_len = 0
	r := Recorder{outcomes = {.Retry}}
	res, n := run_poly(FAST, &r, record)
	testing.expect_value(t, res, Result.Exhausted)
	testing.expect_value(t, n, 4)
	testing.expect_value(t, len(slept()), 3)
	testing.expect_value(t, slept()[2], 25 * time.Millisecond) // capped
}

@(test)
test_stop :: proc(t: ^testing.T) {
	r := Recorder{outcomes = {.Retry, .Stop, .Success}}
	res, n := run_poly(FAST, &r, record)
	testing.expect_value(t, res, Result.Stopped)
	testing.expect_value(t, n, 2)
}

@(test)
test_zero_strategy_runs_once :: proc(t: ^testing.T) {
	r := Recorder{outcomes = {.Retry}}
	res, n := run_poly(Strategy{}, &r, record)
	testing.expect_value(t, res, Result.Exhausted)
	testing.expect_value(t, n, 1)
}

@(test)
test_backoff :: proc(t: ^testing.T) {
	s := Strategy{initial_delay = 100 * time.Millisecond, max_delay = time.Second, multiplier = 3}
	testing.expect_value(t, backoff(s, 0), 100 * time.Millisecond)
	testing.expect_value(t, backoff(s, 1), 300 * time.Millisecond)
	testing.expect_value(t, backoff(s, 2), 900 * time.Millisecond)
	testing.expect_value(t, backoff(s, 3), time.Second)
	testing.expect_value(t, backoff(s, 1000), time.Second)

	j := s
	j.jitter = 0.5
	for _ in 0 ..< 100 {
		d := delay(j, 1)
		testing.expect(t, d >= 300 * time.Millisecond && d <= 450 * time.Millisecond)
	}
}

@(test)
test_cancel_during_sleep :: proc(t: ^testing.T) {
	cancel: bool
	canceller := thread.create_and_start_with_poly_data(&cancel, proc(c: ^bool) {
		time.sleep(30 * time.Millisecond)
		sync.atomic_store(c, true)
	})
	defer thread.destroy(canceller)

	r := Recorder{outcomes = {.Retry}}
	s := Strategy{max_attempts = 10, initial_delay = 10 * time.Second}
	start := time.tick_now()
	res, n := run_poly(s, &r, record, &cancel)
	thread.join(canceller)

	testing.expect_value(t, res, Result.Canceled)
	testing.expect_value(t, n, 1)
	testing.expect(t, time.tick_since(start) < 2 * time.Second, "cancel must interrupt the sleep")
}

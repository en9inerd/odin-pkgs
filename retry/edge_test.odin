package retry

import "core:testing"
import "core:time"

@(test)
test_run_untyped :: proc(t: ^testing.T) {
	calls := 0
	s := Strategy{max_attempts = 3, sleep = proc(_: time.Duration, _: ^bool) -> bool { return false }}
	res, n := run(s, &calls, proc(data: rawptr, attempt: int) -> Outcome {
		c := (^int)(data)
		c^ += 1
		return .Success if attempt == 1 else .Retry
	})
	testing.expect_value(t, res, Result.Ok)
	testing.expect_value(t, n, 2)
	testing.expect_value(t, calls, 2)
}

@(test)
test_canceled_before_first_attempt :: proc(t: ^testing.T) {
	cancel := true
	calls := 0
	res, n := run_poly(DEFAULT_STRATEGY, &calls, proc(c: ^int, _: int) -> Outcome {
		c^ += 1
		return .Success
	}, &cancel)
	testing.expect_value(t, res, Result.Canceled)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, calls, 0)
}

@(test)
test_default_sleep :: proc(t: ^testing.T) {
	start := time.tick_now()
	testing.expect(t, !default_sleep(20 * time.Millisecond, nil))
	testing.expect(t, time.tick_since(start) >= 20 * time.Millisecond)

	cancel := false
	start = time.tick_now()
	testing.expect(t, !default_sleep(15 * time.Millisecond, &cancel))
	testing.expect(t, time.tick_since(start) >= 15 * time.Millisecond)

	cancel = true
	testing.expect(t, default_sleep(time.Hour, &cancel), "already-set cancel returns immediately")
}

@(test)
test_backoff_edge_cases :: proc(t: ^testing.T) {
	constant := Strategy{initial_delay = 50 * time.Millisecond, multiplier = 0.5}
	testing.expect_value(t, backoff(constant, 5), 50 * time.Millisecond)

	uncapped := Strategy{initial_delay = time.Millisecond, multiplier = 10}
	testing.expect_value(t, backoff(uncapped, 3), time.Second)
	testing.expect_value(t, backoff(uncapped, 1000), time.Duration(max(i64)))
	jittered := uncapped
	jittered.jitter = 1
	testing.expect_value(t, delay(jittered, 1000), time.Duration(max(i64)))

	testing.expect_value(t, backoff(constant, -1), 50 * time.Millisecond)
	testing.expect_value(t, delay(constant, 2), 50 * time.Millisecond)
}

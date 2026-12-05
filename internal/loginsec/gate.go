// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec

import "time"

// LatencyStdDevThreshold is the acceptance threshold for the population standard
// deviation of normalized login durations in the 10,000-attempt variance gate.
// Deterministic target settlement drives the control-plane variance to zero;
// real scheduler noise on top of the fixed target is expected to stay below it.
const LatencyStdDevThreshold = 2 * time.Millisecond

// DelayGate settles request latency to an absolute target without random
// jitter. The caller records the request start time; Settle sleeps only for the
// remainder needed to reach DelayTarget. Because the wait is computed from the
// measured elapsed work and the same target is used for every outcome, the
// normalized total duration converges to the target and its variance is limited
// to scheduling noise only.
type DelayGate struct {
	now   func() time.Time
	sleep func(time.Duration)
}

// NewDelayGate returns a gate backed by the real clock and time.Sleep.
func NewDelayGate() *DelayGate {
	return &DelayGate{now: time.Now, sleep: time.Sleep}
}

// NewDelayGateWith returns a gate with injectable clock and sleeper, primarily
// for deterministic variance tests. The sleeper may record the requested wait
// instead of sleeping.
func NewDelayGateWith(now func() time.Time, sleep func(time.Duration)) *DelayGate {
	if now == nil {
		now = time.Now
	}

	if sleep == nil {
		sleep = time.Sleep
	}

	return &DelayGate{now: now, sleep: sleep}
}

// Elapsed returns the time elapsed since start according to the gate clock.
func (g *DelayGate) Elapsed(start time.Time) time.Duration {
	return g.now().Sub(start)
}

// Settle measures elapsed work since start and sleeps until the total reaches
// target. It returns the measured elapsed work and the wait that was applied.
// When elapsed already exceeds target no wait is applied.
func (g *DelayGate) Settle(start time.Time, target time.Duration) (elapsed, waited time.Duration) {
	elapsed = g.Elapsed(start)

	if target <= elapsed {
		return elapsed, 0
	}

	waited = target - elapsed
	g.sleep(waited)

	return elapsed, waited
}

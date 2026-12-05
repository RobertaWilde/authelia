// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec_test

import (
	"math"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/loginsec"
)

// stdDevDurations returns the population standard deviation of durations.
func stdDevDurations(durations []time.Duration) time.Duration {
	if len(durations) == 0 {
		return 0
	}

	var sum float64

	values := make([]float64, len(durations))
	for i, duration := range durations {
		values[i] = float64(duration)
		sum += values[i]
	}

	mean := sum / float64(len(durations))

	var variance float64
	for _, value := range values {
		delta := value - mean
		variance += delta * delta
	}

	variance /= float64(len(values))

	return time.Duration(math.Sqrt(variance))
}

// TestVarianceGate_10k runs 10,000 login normalization rounds through the real
// route table, canonical response writer and DelayGate settlement logic. The
// clock and sleeper are injected so the test is deterministic and fast while
// still exercising the exact production settlement arithmetic. Simulated work
// carries bcrypt/backend jitter; after target settlement every normalized total
// must equal the table DelayTarget, i.e. the variance gate is zero.
func TestVarianceGate_10k(t *testing.T) {
	const attempts = 10_000

	table := loginsec.DefaultRouteTable()
	policy := table.MustLookup(loginsec.LoginRouteMethod, loginsec.LoginRoutePath)
	target := policy.DelayTarget

	require.Greater(t, target, time.Duration(0))

	guard := loginsec.NewGuard()

	base := time.Unix(1_700_000_000, 0)
	canonicalBody := loginsec.CanonicalFailureTemplate().Body()

	var currentNow time.Time

	gate := loginsec.NewDelayGateWith(
		func() time.Time { return currentNow },
		func(time.Duration) {}, // record-free: the wait arithmetic is what matters
	)

	rawWork := make([]time.Duration, 0, attempts)
	normalizedTotals := make([]time.Duration, 0, attempts)
	waited := make([]time.Duration, 0, attempts)

	for i := 0; i < attempts; i++ {
		started := base.Add(time.Duration(i) * time.Microsecond)

		// Deterministic pseudo-random work in [0, 99] ms modeling the difference
		// between a bcrypt verification and a cache hit / provider error path.
		work := time.Duration((i*37)%100) * time.Millisecond
		rawWork = append(rawWork, work)

		currentNow = started.Add(work)

		// The response is rendered from the immutable template before settling.
		writer := &recordingWriter{}
		guard.WriteFailure(writer)
		require.Len(t, writer.body, len(canonicalBody))
		assert.True(t, bytesEqual(writer.body, canonicalBody))

		elapsed, wait := gate.Settle(started, target)

		waited = append(waited, wait)
		normalizedTotals = append(normalizedTotals, elapsed+wait)
	}

	// The raw work jitter is present before normalization.
	assert.Greater(t, stdDevDurations(rawWork), time.Duration(0), "test model must include timing jitter")

	// Every normalized login duration is exactly the declared delay target.
	for i, total := range normalizedTotals {
		assert.Equal(t, target, total, "attempt %d did not settle to the table delay target", i)
	}

	stdDev := stdDevDurations(normalizedTotals)
	assert.Equal(t, time.Duration(0), stdDev, "normalized 10k durations must have zero variance in the deterministic model")
	assert.LessOrEqual(t, stdDev, loginsec.LatencyStdDevThreshold)

	// The scheduled waits absorb the work jitter: wait == target - work.
	for i := 0; i < attempts; i++ {
		expectedWait := target - rawWork[i]
		if expectedWait < 0 {
			expectedWait = 0
		}
		assert.Equal(t, expectedWait, waited[i], "attempt %d wait did not compensate elapsed work", i)
	}
}

// TestVarianceGate_RealSampling is a small real-clock sanity check that the gate
// does not overshoot the threshold materially under the test host scheduler.
func TestVarianceGate_RealSampling(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real-sleep sampling in short mode")
	}

	gate := loginsec.NewDelayGate()
	target := 2 * time.Millisecond

	durations := make([]time.Duration, 0, 300)

	for i := 0; i < 300; i++ {
		start := time.Now()
		_, _ = gate.Settle(start, target)
		durations = append(durations, time.Since(start))
	}

	stdDev := stdDevDurations(durations)
	t.Logf("real sampling: n=300 target=%s stddev=%s threshold=%s", target, stdDev, loginsec.LatencyStdDevThreshold)
	assert.LessOrEqual(t, stdDev, 10*time.Millisecond, "real scheduler variance unexpectedly high")
}

// TestVarianceGateReal_10k is the optional wall-clock 10,000-attempt gate. It is
// skipped unless LOGINSEC_REAL_VARIANCE=1 is set so the normal test suite stays
// fast; run it manually to produce measured variance evidence:
//
//	LOGINSEC_REAL_VARIANCE=1 go test ./internal/loginsec/ -run TestVarianceGateReal_10k -v -count=1
func TestVarianceGateReal_10k(t *testing.T) {
	if os.Getenv("LOGINSEC_REAL_VARIANCE") != "1" {
		t.Skip("set LOGINSEC_REAL_VARIANCE=1 to run the real wall-clock 10k variance gate")
	}

	const attempts = 10_000

	gate := loginsec.NewDelayGate()
	target := time.Millisecond

	durations := make([]time.Duration, 0, attempts)

	var minDuration, maxDuration time.Duration

	for i := 0; i < attempts; i++ {
		start := time.Now()
		_, _ = gate.Settle(start, target)
		duration := time.Since(start)
		durations = append(durations, duration)

		if i == 0 || duration < minDuration {
			minDuration = duration
		}

		if duration > maxDuration {
			maxDuration = duration
		}
	}

	stdDev := stdDevDurations(durations)

	var mean time.Duration
	for _, duration := range durations {
		mean += duration
	}

	mean /= time.Duration(attempts)

	t.Logf("REAL 10k login latency: target=%s min=%s mean=%s max=%s stddev=%s gateThreshold=%s",
		target, minDuration, mean, maxDuration, stdDev, loginsec.LatencyStdDevThreshold)

	assert.LessOrEqual(t, stdDev, 5*time.Millisecond, "real 10k latency variance exceeded the operational threshold")
}

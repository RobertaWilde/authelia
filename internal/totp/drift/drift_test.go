// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPeriod = 30 * time.Second

func fixedTime() time.Time {
	return time.Unix(1701295903, 0).UTC()
}

func newTestEstimator(t *testing.T, cfg Config) *Estimator {
	t.Helper()

	if cfg == (Config{}) {
		cfg = DefaultConfig()
	}

	return NewEstimator(cfg)
}

func observeN(t *testing.T, e *Estimator, user string, offset time.Duration, n int, at time.Time) Record {
	t.Helper()

	var record Record

	for i := 0; i < n; i++ {
		record = e.Observe(user, offset, at.Add(time.Duration(i)*time.Minute), testPeriod)
	}

	return record
}

func TestOffsetFromStepsSignConvention(t *testing.T) {
	serverStep := uint64(1000)

	// A device one minute slow on a 30 second period is two steps behind.
	assert.Equal(t, -60*time.Second, OffsetFromSteps(serverStep-2, serverStep, testPeriod))

	// A device one minute fast is two steps ahead.
	assert.Equal(t, 60*time.Second, OffsetFromSteps(serverStep+2, serverStep, testPeriod))

	// In sync devices share the server step.
	assert.Equal(t, time.Duration(0), OffsetFromSteps(serverStep, serverStep, testPeriod))
}

func TestTableObserveAggregatesSamplesAndMean(t *testing.T) {
	table := NewTable()
	at := fixedTime()
	policy := Policy{MinSamples: 3, HighSamples: 10, Period: testPeriod}

	first := table.Observe("alice", -60*time.Second, at, policy)
	assert.Equal(t, "alice", first.User)
	assert.Equal(t, 1, first.Samples)
	assert.Equal(t, -60*time.Second, first.Offset)
	assert.Equal(t, ConfidenceLow, first.Confidence)
	assert.Zero(t, first.StdDev)

	second := table.Observe("alice", -60*time.Second, at.Add(time.Minute), policy)
	assert.Equal(t, 2, second.Samples)
	assert.Equal(t, -60*time.Second, second.Offset)

	third := table.Observe("alice", -30*time.Second, at.Add(2*time.Minute), policy)
	assert.Equal(t, 3, third.Samples)
	// Mean of (-60, -60, -30) seconds is -50 seconds.
	assert.Equal(t, -50*time.Second, third.Offset)
	assert.Greater(t, third.StdDev, time.Duration(0))

	stored, ok := table.Get("alice")
	require.True(t, ok)
	assert.Equal(t, 3, stored.Samples)
	assert.Equal(t, -50*time.Second, stored.Offset)

	assert.Equal(t, 1, table.Len())

	table.Delete("alice")
	_, ok = table.Get("alice")
	assert.False(t, ok)
	assert.Zero(t, table.Len())
}

func TestConfidenceProgression(t *testing.T) {
	e := newTestEstimator(t, Config{MinSamples: 3, HighSamples: 10, WarnOffset: time.Minute, MaxOffset: 5 * time.Minute})
	at := fixedTime()

	decision := e.Decision("bob")
	assert.False(t, decision.Found)
	assert.Equal(t, ReasonNoRecord, decision.Reason)
	assert.Nil(t, decision.Notice)

	one := observeN(t, e, "bob", -60*time.Second, 1, at)
	assert.Equal(t, ConfidenceLow, one.Confidence)

	observeN(t, e, "bob", -60*time.Second, 2, at.Add(time.Hour))

	record, ok := e.Table().Get("bob")
	require.True(t, ok)
	assert.Equal(t, 3, record.Samples)
	assert.Equal(t, ConfidenceMedium, record.Confidence)
	assert.True(t, record.Score > 0)

	for i := 0; i < 10; i++ {
		e.Observe("bob", -60*time.Second, at.Add(time.Duration(i)*time.Minute), testPeriod)
	}

	record, ok = e.Table().Get("bob")
	require.True(t, ok)
	assert.GreaterOrEqual(t, record.Samples, 10)
	assert.Equal(t, ConfidenceHigh, record.Confidence)
	assert.InDelta(t, 1.0, record.Score, 0.01)
}

// TestBoundary_PositiveOffset covers a device clock running ahead (fast phone).
func TestBoundary_PositiveOffset(t *testing.T) {
	cfg := Config{MinSamples: 3, HighSamples: 10, WarnOffset: 45 * time.Second, MaxOffset: 2 * time.Minute}
	e := newTestEstimator(t, cfg)
	at := fixedTime()

	// Phone is exactly one minute fast: matched step is server step + 2.
	record := observeN(t, e, "fast-user", 60*time.Second, 3, at)

	assert.Equal(t, 3, record.Samples)
	assert.Equal(t, 60*time.Second, record.Offset)
	assert.Equal(t, ConfidenceMedium, record.Confidence)

	decision := e.Decision("fast-user")
	require.True(t, decision.Found)
	assert.True(t, decision.Apply, "a trusted positive estimate must be applied")
	assert.Equal(t, ReasonEstimated, decision.Reason)
	require.NotNil(t, decision.Notice)
	assert.Equal(t, DirectionFast, decision.Notice.Direction)
	assert.Equal(t, 60*time.Second, decision.Notice.AbsOffset)
	assert.True(t, decision.Notice.Warning, "offset above the 45s warn threshold must warn")
	assert.False(t, decision.Notice.Exceeded, "60s is inside the 120s window")
	assert.Contains(t, decision.Notice.Message, "ahead")

	// Correction shifts the server clock forward by the positive offset so the
	// validation base step lands on the fast device's step.
	serverNow := at
	corrected := serverNow.Add(decision.Record.Offset)
	assert.Equal(t, uint64(corrected.Unix())/30, uint64(serverNow.Unix())/30+2)
}

// TestBoundary_NegativeOffset covers the reported incident: a phone one minute
// slow whose codes never pass the default skew window.
func TestBoundary_NegativeOffset(t *testing.T) {
	e := newTestEstimator(t, Config{MinSamples: 3, HighSamples: 10, WarnOffset: time.Minute, MaxOffset: 5 * time.Minute})
	at := fixedTime()

	record := observeN(t, e, "slow-user", -60*time.Second, 3, at)

	assert.Equal(t, -60*time.Second, record.Offset)
	assert.Equal(t, ConfidenceMedium, record.Confidence)

	decision := e.Decision("slow-user")
	require.True(t, decision.Apply)
	assert.Equal(t, ReasonEstimated, decision.Reason)
	require.NotNil(t, decision.Notice)
	assert.Equal(t, DirectionSlow, decision.Notice.Direction)
	assert.Equal(t, 60*time.Second, decision.Notice.AbsOffset)
	assert.True(t, decision.Notice.Warning, "offset exactly at the 60s warn boundary must warn")
	assert.False(t, decision.Notice.Exceeded)
	assert.Contains(t, decision.Notice.Message, "behind")

	// The correction moves the validation clock back by one minute, i.e. two
	// TOTP periods, which is exactly where the slow phone's counter lives.
	corrected := at.Add(decision.Record.Offset)
	assert.Equal(t, uint64(corrected.Unix())/30, uint64(at.Unix())/30-2)
}

// TestBoundary_InsufficientSamples covers users with zero, one or two samples:
// the estimate must exist in the table but must not be applied as a correction.
func TestBoundary_InsufficientSamples(t *testing.T) {
	e := newTestEstimator(t, Config{MinSamples: 3, HighSamples: 10, WarnOffset: time.Minute, MaxOffset: 5 * time.Minute})
	at := fixedTime()

	// Zero samples: no row at all.
	decision := e.Decision("new-user")
	assert.False(t, decision.Found)
	assert.False(t, decision.Apply)
	assert.Equal(t, ReasonNoRecord, decision.Reason)

	for _, samples := range []int{1, 2} {
		user := "user-s" + string(rune('0'+samples))
		observeN(t, e, user, -90*time.Second, samples, at)

		decision = e.Decision(user)
		require.True(t, decision.Found, "row must exist after %d sample(s)", samples)
		assert.Equal(t, samples, decision.Record.Samples)
		assert.False(t, decision.Apply, "correction must not be applied with %d < 3 samples", samples)
		assert.Equal(t, ReasonInsufficientSamples, decision.Reason)
		require.NotNil(t, decision.Notice)
		assert.Equal(t, ConfidenceLow, decision.Record.Confidence)
	}

	// The third sample crosses the threshold and enables correction.
	observeN(t, e, "user-s3", -90*time.Second, 3, at)
	decision = e.Decision("user-s3")
	assert.True(t, decision.Apply)
	assert.Equal(t, ReasonEstimated, decision.Reason)
}

// TestBoundary_OffsetAtWindowEdge verifies inclusive semantics at the
// compensation window boundary and the strict beyond-limit classification.
func TestBoundary_OffsetAtWindowEdge(t *testing.T) {
	const maxOffset = 120 * time.Second // exactly four 30s periods
	const warnOffset = 60 * time.Second

	e := newTestEstimator(t, Config{MinSamples: 3, HighSamples: 10, WarnOffset: warnOffset, MaxOffset: maxOffset})
	at := fixedTime()

	// Offset exactly equal to the hard limit is still inside the window:
	// the last scanned/anchored step is inclusive.
	observeN(t, e, "edge-at-max", maxOffset, 3, at)

	decision := e.Decision("edge-at-max")
	assert.True(t, decision.Apply, "offset exactly at MaxOffset must remain compensatable")
	assert.Equal(t, ReasonEstimated, decision.Reason)
	require.NotNil(t, decision.Notice)
	assert.False(t, decision.Notice.Exceeded, "equality with MaxOffset is not exceeded")
	assert.True(t, decision.Notice.Warning, "at/above WarnOffset must warn")

	// Offset exactly at the warning threshold triggers the warning (>=).
	noticeAtWarn := e.Notice(Record{User: "w", Offset: warnOffset, Samples: 5, Confidence: ConfidenceMedium})
	assert.True(t, noticeAtWarn.Warning)
	assert.False(t, noticeAtWarn.Exceeded)

	// One second below the warning threshold stays quiet.
	noticeBelowWarn := e.Notice(Record{User: "w", Offset: warnOffset - time.Second, Samples: 5, Confidence: ConfidenceMedium})
	assert.False(t, noticeBelowWarn.Warning)
	assert.Empty(t, noticeBelowWarn.Message)

	// Offset strictly beyond the hard limit is rejected as drift exceeded.
	exceeded := e.Table().Observe("edge-beyond-max", maxOffset+testPeriod, at, Policy{
		MinSamples: 3, HighSamples: 10, Period: testPeriod,
	})
	// Seed enough samples so the row is not merely sample-limited.
	for i := 0; i < 3; i++ {
		exceeded = e.Table().Observe("edge-beyond-max", maxOffset+testPeriod, at.Add(time.Duration(i+1)*time.Minute), Policy{
			MinSamples: 3, HighSamples: 10, Period: testPeriod,
		})
	}

	assert.Equal(t, maxOffset+testPeriod, exceeded.Offset)

	decision = e.Decision("edge-beyond-max")
	assert.True(t, decision.Found)
	assert.False(t, decision.Apply)
	assert.Equal(t, ReasonOffsetExceeded, decision.Reason)
	require.NotNil(t, decision.Notice)
	assert.True(t, decision.Notice.Exceeded)
	assert.Contains(t, decision.Notice.Message, "beyond the allowed drift")
}

func TestConcurrentObserveIsConsistent(t *testing.T) {
	e := newTestEstimator(t, DefaultConfig())
	at := fixedTime()

	const goroutines = 64
	const perGoroutine = 50

	var wg sync.WaitGroup

	for g := 0; g < goroutines; g++ {
		wg.Add(1)

		go func(g int) {
			defer wg.Done()

			for i := 0; i < perGoroutine; i++ {
				offset := -60*time.Second + time.Duration((g+i)%3)*testPeriod
				e.Observe("concurrent-user", offset, at.Add(time.Duration(i)*time.Second), testPeriod)
			}
		}(g)
	}

	wg.Wait()

	record, ok := e.Table().Get("concurrent-user")
	require.True(t, ok)
	assert.Equal(t, goroutines*perGoroutine, record.Samples)
}

func TestEstimateAllIsSortedAndComplete(t *testing.T) {
	e := newTestEstimator(t, DefaultConfig())
	at := fixedTime()

	for _, user := range []string{"zeta", "alpha", "mid"} {
		observeN(t, e, user, -30*time.Second, 3, at)
	}

	decisions := e.EstimateAll()
	require.Len(t, decisions, 3)
	assert.Equal(t, "alpha", decisions[0].Record.User)
	assert.Equal(t, "mid", decisions[1].Record.User)
	assert.Equal(t, "zeta", decisions[2].Record.User)

	for _, decision := range decisions {
		assert.True(t, decision.Apply)
	}
}

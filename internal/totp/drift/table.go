// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"math"
	"sort"
	"sync"
	"time"
)

// Table is the user drift table: username -> [observed offset, sample count,
// confidence]. It is safe for concurrent use and keeps the running estimate
// with an incremental mean and Welford variance so an observation costs O(1)
// and a full 10,000-user estimate pass stays well within the performance
// budget.
type Table struct {
	mu      sync.RWMutex
	records map[string]Record
}

// NewTable creates an empty user drift table.
func NewTable() *Table {
	return &Table{records: make(map[string]Record)}
}

// Observe applies one signed offset observation for the user and returns the
// updated row as a copy. The offset is the device-minus-server offset derived
// from the matched TOTP step.
func (t *Table) Observe(user string, observation time.Duration, at time.Time, policy Policy) Record {
	t.mu.Lock()
	defer t.mu.Unlock()

	record := t.records[user]
	if record.User == "" {
		record.User = user
	}

	x := float64(observation)
	record.Samples++

	n := record.Samples
	if n == 1 {
		record.meanNS = x
		record.m2NS = 0
	} else {
		delta := x - record.meanNS
		record.meanNS += delta / float64(n)
		deltaUpdated := x - record.meanNS
		record.m2NS += delta * deltaUpdated
	}

	record.Offset = time.Duration(math.Round(record.meanNS))

	if n > 1 {
		record.StdDev = time.Duration(math.Sqrt(record.m2NS / float64(n)))
	} else {
		record.StdDev = 0
	}

	record.UpdatedAt = at
	deriveConfidence(&record, policy)

	t.records[user] = record

	return record
}

// Get returns a copy of the row for the user and whether it exists.
func (t *Table) Get(user string) (Record, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	record, ok := t.records[user]

	return record, ok
}

// Put stores a row directly. It is primarily intended for persistence
// adapters and tests that seed the table.
func (t *Table) Put(record Record) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.records[record.User] = record
}

// Delete removes the row for the user.
func (t *Table) Delete(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.records, user)
}

// Len returns the number of rows in the table.
func (t *Table) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return len(t.records)
}

// Reset removes every row from the table.
func (t *Table) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()

	clear(t.records)
}

// List returns all rows sorted by username so batch estimates and tests are
// deterministic. Rows are returned as copies.
func (t *Table) List() []Record {
	t.mu.RLock()
	records := make([]Record, 0, len(t.records))

	for _, record := range t.records {
		records = append(records, record)
	}

	t.mu.RUnlock()

	sort.Slice(records, func(i, j int) bool {
		return records[i].User < records[j].User
	})

	return records
}

// deriveConfidence classifies the estimate from the sample count and the
// observation consistency. The numeric score combines the sample maturation
// factor with the consistency factor relative to the TOTP period.
func deriveConfidence(record *Record, policy Policy) {
	if record.Samples <= 0 {
		record.Confidence = ConfidenceNone
		record.Score = 0

		return
	}

	minSamples := policy.MinSamples
	if minSamples < 1 {
		minSamples = DefaultMinSamples
	}

	highSamples := policy.HighSamples
	if highSamples <= minSamples {
		highSamples = max(DefaultHighSamples, minSamples+1)
	}

	sampleFactor := math.Min(1, float64(record.Samples)/float64(highSamples))

	consistencyFactor := 1.0
	if policy.Period > 0 {
		consistencyFactor = float64(policy.Period) / (float64(policy.Period) + float64(record.StdDev))
	}

	record.Score = sampleFactor * consistencyFactor

	switch {
	case record.Samples < minSamples:
		record.Confidence = ConfidenceLow
	case policy.Period > 0 && record.StdDev > policy.Period:
		record.Confidence = ConfidenceLow
	case record.Samples >= highSamples && record.StdDev <= policy.Period/2:
		record.Confidence = ConfidenceHigh
	default:
		record.Confidence = ConfidenceMedium
	}
}

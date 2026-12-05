// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// EventKind identifies the enumeration pattern that was detected.
type EventKind string

const (
	// EventUsernameSweep is emitted when one source probes many distinct accounts.
	EventUsernameSweep EventKind = "username_enumeration"
	// EventTenantSweep is emitted when one source probes many distinct tenants.
	EventTenantSweep EventKind = "tenant_enumeration"
	// EventNotFoundStorm is emitted when most attempts in a window report missing
	// tenants or accounts, regardless of the distinct principal count.
	EventNotFoundStorm EventKind = "not_found_storm"
)

// Record is one observed login attempt used for enumeration analysis.
type Record struct {
	RemoteIP string
	Tenant   string
	Username string
	Outcome  Outcome
}

// Event is a detected enumeration pattern. It is safe to log, metricize and
// forward to the regulation layer.
type Event struct {
	Kind              EventKind
	RemoteIP          string
	Window            time.Duration
	Attempts          int
	DistinctUsernames int
	DistinctTenants   int
	MissingPrincipals int
	MissingRatio      float64
	Threshold         int
	DetectedAt        time.Time
}

// DetectorConfig tunes the sliding-window enumeration detector.
type DetectorConfig struct {
	// Window is the sliding observation window.
	Window time.Duration
	// DistinctUsernamesThreshold triggers EventUsernameSweep at or above this count.
	DistinctUsernamesThreshold int
	// DistinctTenantsThreshold triggers EventTenantSweep at or above this count.
	DistinctTenantsThreshold int
	// NotFoundAttemptsThreshold is the minimum number of attempts before the
	// not-found storm ratio is evaluated.
	NotFoundAttemptsThreshold int
	// NotFoundRatioThreshold is the minimum share of missing-principal outcomes.
	NotFoundRatioThreshold float64
	// Cooldown suppresses repeated events of the same kind from one source.
	Cooldown time.Duration
}

// DefaultDetectorConfig returns production thresholds tuned for interactive
// login traffic while catching automated sweeps.
func DefaultDetectorConfig() DetectorConfig {
	return DetectorConfig{
		Window:                     5 * time.Minute,
		DistinctUsernamesThreshold: 20,
		DistinctTenantsThreshold:   5,
		NotFoundAttemptsThreshold:  20,
		NotFoundRatioThreshold:     0.8,
		Cooldown:                   5 * time.Minute,
	}
}

// DetectorOption configures a Detector.
type DetectorOption func(*Detector)

// WithDetectorClock injects the clock used for windowing and event timestamps.
func WithDetectorClock(now func() time.Time) DetectorOption {
	return func(d *Detector) {
		if now != nil {
			d.now = now
		}
	}
}

type sample struct {
	at       time.Time
	tenant   string
	username string
	missing  bool
}

type sourceState struct {
	samples []sample
}

// Detector maintains per-source sliding windows and evaluates enumeration rules.
// It is safe for concurrent use.
type Detector struct {
	mu       sync.Mutex
	config   DetectorConfig
	now      func() time.Time
	sources  map[string]*sourceState
	lastEmit map[string]time.Time
}

// NewDetector creates a detector with the given configuration.
func NewDetector(config DetectorConfig, options ...DetectorOption) *Detector {
	d := &Detector{
		config:   config,
		now:      time.Now,
		sources:  make(map[string]*sourceState),
		lastEmit: make(map[string]time.Time),
	}

	for _, option := range options {
		option(d)
	}

	return d
}

// Observe records one attempt and returns the enumeration events crossing a
// threshold at this moment. Events subject to the per-kind cooldown are not
// returned again.
func (d *Detector) Observe(record Record) []Event {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.now()

	key := normalizeSourceKey(record.RemoteIP)

	state := d.sources[key]
	if state == nil {
		state = &sourceState{}
		d.sources[key] = state
	}

	cutoff := now.Add(-d.config.Window)

	kept := state.samples[:0]
	for _, sample := range state.samples {
		if !sample.at.Before(cutoff) {
			kept = append(kept, sample)
		}
	}

	state.samples = append(kept, sample{
		at:       now,
		tenant:   strings.TrimSpace(record.Tenant),
		username: strings.TrimSpace(record.Username),
		missing:  record.Outcome.IsMissingPrincipal(),
	})

	stats := d.statsLocked(state)

	var events []Event

	base := Event{
		RemoteIP:          key,
		Window:            d.config.Window,
		Attempts:          stats.attempts,
		DistinctUsernames: stats.distinctUsernames,
		DistinctTenants:   stats.distinctTenants,
		MissingPrincipals: stats.missing,
		DetectedAt:        now,
	}

	if stats.distinctUsernames >= d.config.DistinctUsernamesThreshold {
		base.Kind = EventUsernameSweep
		base.Threshold = d.config.DistinctUsernamesThreshold
		if d.allowEmitLocked(key, EventUsernameSweep, now) {
			events = append(events, base)
		}
	}

	if stats.distinctTenants >= d.config.DistinctTenantsThreshold {
		event := base
		event.Kind = EventTenantSweep
		event.Threshold = d.config.DistinctTenantsThreshold
		if d.allowEmitLocked(key, EventTenantSweep, now) {
			events = append(events, event)
		}
	}

	if stats.attempts >= d.config.NotFoundAttemptsThreshold {
		ratio := float64(stats.missing) / float64(stats.attempts)
		if ratio >= d.config.NotFoundRatioThreshold {
			event := base
			event.Kind = EventNotFoundStorm
			event.Threshold = d.config.NotFoundAttemptsThreshold
			event.MissingRatio = ratio
			if d.allowEmitLocked(key, EventNotFoundStorm, now) {
				events = append(events, event)
			}
		}
	}

	return events
}

// SourceStats is a point-in-time view of one source window.
type SourceStats struct {
	Attempts          int
	DistinctUsernames int
	DistinctTenants   int
	MissingPrincipals int
}

// Stats returns the current window statistics for a source IP.
func (d *Detector) Stats(remoteIP string) SourceStats {
	d.mu.Lock()
	defer d.mu.Unlock()

	state := d.sources[normalizeSourceKey(remoteIP)]
	if state == nil {
		return SourceStats{}
	}

	stats := d.statsLocked(state)

	return SourceStats{
		Attempts:          stats.attempts,
		DistinctUsernames: stats.distinctUsernames,
		DistinctTenants:   stats.distinctTenants,
		MissingPrincipals: stats.missing,
	}
}

// Reset clears all windows and cooldown state. Used by tests.
func (d *Detector) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.sources = make(map[string]*sourceState)
	d.lastEmit = make(map[string]time.Time)
}

func (d *Detector) allowEmitLocked(source string, kind EventKind, now time.Time) bool {
	cooldownKey := source + "|" + string(kind)

	if last, ok := d.lastEmit[cooldownKey]; ok && now.Sub(last) < d.config.Cooldown {
		return false
	}

	d.lastEmit[cooldownKey] = now
	return true
}

type windowStats struct {
	attempts          int
	distinctUsernames int
	distinctTenants   int
	missing           int
}

func (d *Detector) statsLocked(state *sourceState) windowStats {
	usernames := make(map[string]struct{})
	tenants := make(map[string]struct{})

	var missing int

	for _, sample := range state.samples {
		if sample.username != "" {
			usernames[sample.username] = struct{}{}
		}

		if sample.tenant != "" {
			tenants[sample.tenant] = struct{}{}
		}

		if sample.missing {
			missing++
		}
	}

	return windowStats{
		attempts:          len(state.samples),
		distinctUsernames: len(usernames),
		distinctTenants:   len(tenants),
		missing:           missing,
	}
}

func normalizeSourceKey(remoteIP string) string {
	key := strings.TrimSpace(remoteIP)
	if key == "" {
		return "unknown"
	}

	return key
}

// SortedEventKinds is a test/debug helper returning event kinds in a stable order.
func SortedEventKinds(events []Event) []EventKind {
	kinds := make([]EventKind, 0, len(events))
	for _, event := range events {
		kinds = append(kinds, event.Kind)
	}

	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })

	return kinds
}

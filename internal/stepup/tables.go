// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package stepup

import (
	"errors"
	"sort"
	"sync"
	"time"
)

// ErrStrengthRegression is returned when an update attempts to record a
// strength lower than the session's current monotonic high-water mark.
var ErrStrengthRegression = errors.New("stepup: authenticated strength must not decrease")

// Tables aggregates the three state tables mandated by the step-up model:
// the session table, the authenticated-strength table and the covered-operation
// set table. All three are keyed by the same session identifier so every
// upgrade result is bound to exactly one session.
type Tables struct {
	// Sessions is 会话表.
	Sessions *SessionTable
	// Strengths is 已认证强度表.
	Strengths *StrengthTable
	// Coverage is 已覆盖操作集表.
	Coverage *CoverageTable
}

// NewTables creates the three empty tables ready for use.
func NewTables() *Tables {
	return &Tables{
		Sessions:  NewSessionTable(),
		Strengths: NewStrengthTable(),
		Coverage:  NewCoverageTable(),
	}
}

// SessionRecord is one row of the session table: the binding anchor for all
// step-up state.
type SessionRecord struct {
	// ID is the Authelia session public identifier (the session key).
	ID string
	// Username is the authenticated user bound to the session.
	Username string
	// BaseStrength is the strength established by the underlying login
	// (one factor, or one factor plus second factor). It is the floor that
	// remains effective when a time-limited step-up grant expires.
	BaseStrength Strength
	// BoundIP optionally anchors the session to a remote IP; decisions reject
	// a request whose IP differs when both values are populated.
	BoundIP string
	// BoundUserAgent optionally anchors the session to a user agent string.
	BoundUserAgent string
	// CreatedAt is when the row was first bound.
	CreatedAt time.Time
	// LastSeenAt is the most recent binding/activity observation.
	LastSeenAt time.Time
}

// SessionTable is the 会话表: session identifier -> bound session record.
type SessionTable struct {
	mu       sync.RWMutex
	sessions map[string]SessionRecord
}

// NewSessionTable creates an empty session table.
func NewSessionTable() *SessionTable {
	return &SessionTable{sessions: make(map[string]SessionRecord)}
}

// Bind inserts or refreshes the session row. The original CreatedAt and the
// first recorded binding attributes (remote IP, user agent) are preserved on
// refresh so a session cannot be re-anchored to a different client context by
// a later request. The stored record is copied so callers may safely mutate
// their input afterwards.
func (t *SessionTable) Bind(record SessionRecord) SessionRecord {
	t.mu.Lock()
	defer t.mu.Unlock()

	if existing, ok := t.sessions[record.ID]; ok {
		record.CreatedAt = existing.CreatedAt
		record.BoundIP = existing.BoundIP
		record.BoundUserAgent = existing.BoundUserAgent
	}

	t.sessions[record.ID] = record

	return record
}

// Get returns a copy of the session row and whether it exists.
func (t *SessionTable) Get(sessionID string) (SessionRecord, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	record, ok := t.sessions[sessionID]

	return record, ok
}

// Touch updates the LastSeenAt timestamp of a session.
func (t *SessionTable) Touch(sessionID string, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if record, ok := t.sessions[sessionID]; ok {
		record.LastSeenAt = at
		t.sessions[sessionID] = record
	}
}

// Delete removes the session row.
func (t *SessionTable) Delete(sessionID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.sessions, sessionID)
}

// Len returns the number of session rows.
func (t *SessionTable) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return len(t.sessions)
}

// StrengthRecord is one row of the authenticated-strength table.
type StrengthRecord struct {
	// SessionID is the foreign key to SessionTable.
	SessionID string
	// Strength is the monotonic high-water authenticated strength. Writes may
	// only keep or raise it; a lower value is rejected.
	Strength Strength
	// GrantedAt is the time of the last accepted strength transition/renewal.
	GrantedAt time.Time
	// ExpiresAt bounds the validity of a step-up grant. Zero means the row
	// represents the durable base authentication and never expires.
	ExpiresAt time.Time
	// Revision increments on every accepted write (insert, increase or renew).
	Revision uint64
	// Increases counts transitions that raised Strength.
	Increases uint64
	// Renewals counts equal-strength writes that refreshed the grant window.
	Renewals uint64
}

// StrengthTable is the 已认证强度表: session identifier -> strength record.
type StrengthTable struct {
	mu      sync.RWMutex
	records map[string]StrengthRecord
}

// NewStrengthTable creates an empty strength table.
func NewStrengthTable() *StrengthTable {
	return &StrengthTable{records: make(map[string]StrengthRecord)}
}

// Apply records a strength observation for a session using the monotonic
// rule. An absent row is inserted. An equal strength renews the grant window
// (GrantedAt/ExpiresAt and Revision are refreshed, Renewals increment). A
// greater strength raises the high-water mark (Increases and Revision
// increment). A lower strength returns ErrStrengthRegression and leaves the
// row unchanged. The returned record is a value copy.
func (t *StrengthTable) Apply(sessionID string, next Strength, grantedAt, expiresAt time.Time) (record StrengthRecord, increased bool, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	current, exists := t.records[sessionID]

	if !exists {
		record = StrengthRecord{
			SessionID: sessionID,
			Strength:  next,
			GrantedAt: grantedAt,
			ExpiresAt: expiresAt,
			Revision:  1,
			Increases: 1,
		}

		t.records[sessionID] = record

		return record, true, nil
	}

	if next < current.Strength {
		return current, false, ErrStrengthRegression
	}

	current.Revision++
	current.GrantedAt = grantedAt
	current.ExpiresAt = expiresAt

	if next > current.Strength {
		current.Strength = next
		current.Increases++
		increased = true
	} else {
		current.Renewals++
	}

	t.records[sessionID] = current

	return current, increased, nil
}

// Get returns a copy of the strength record and whether it exists.
func (t *StrengthTable) Get(sessionID string) (StrengthRecord, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	record, ok := t.records[sessionID]

	return record, ok
}

// Delete removes the strength row.
func (t *StrengthTable) Delete(sessionID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.records, sessionID)
}

// Len returns the number of strength rows.
func (t *StrengthTable) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return len(t.records)
}

// CoverageRecord is one member of a session's covered-operation set.
type CoverageRecord struct {
	// SessionID is the foreign key to SessionTable.
	SessionID string
	// Operation is the stable operation key (for example
	// "credentials.export_all").
	Operation string
	// Strength is the strength tier at which the operation was covered.
	Strength Strength
	// CoveredAt is when the set member was first recorded.
	CoveredAt time.Time
	// ExpiresAt bounds the validity of the coverage. Zero means it inherits
	// the durable base authentication and never expires on its own.
	ExpiresAt time.Time
}

// CoverageTable is the 已覆盖操作集表: session identifier -> set of operation
// records. The set grows by union; upgrades never remove members.
type CoverageTable struct {
	mu      sync.RWMutex
	covered map[string]map[string]CoverageRecord
}

// NewCoverageTable creates an empty coverage table.
func NewCoverageTable() *CoverageTable {
	return &CoverageTable{covered: make(map[string]map[string]CoverageRecord)}
}

// Add inserts or refreshes a covered operation. It returns added=true only
// when the operation was not already a member of the session's set. A
// re-cover after expiry refreshes Strength and the validity window while the
// set membership itself remains a union.
func (t *CoverageTable) Add(record CoverageRecord) (added bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	operations, ok := t.covered[record.SessionID]

	if !ok {
		operations = make(map[string]CoverageRecord)
		t.covered[record.SessionID] = operations
	}

	existing, exists := operations[record.Operation]

	if !exists {
		added = true
	} else {
		record.CoveredAt = existing.CoveredAt
		record.Strength = MaxStrength(existing.Strength, record.Strength)
	}

	operations[record.Operation] = record

	return added
}

// Get returns a copy of a coverage record and whether the operation is a
// member of the set (regardless of expiry).
func (t *CoverageTable) Get(sessionID, operation string) (CoverageRecord, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	operations, ok := t.covered[sessionID]
	if !ok {
		return CoverageRecord{}, false
	}

	record, ok := operations[operation]

	return record, ok
}

// Valid reports whether the operation is a set member whose coverage is valid
// at now: a zero ExpiresAt means no time bound, otherwise now must precede
// the expiry instant.
func (t *CoverageTable) Valid(sessionID, operation string, now time.Time) bool {
	record, ok := t.Get(sessionID, operation)
	if !ok {
		return false
	}

	return record.ExpiresAt.IsZero() || now.Before(record.ExpiresAt)
}

// ValidOperations returns the sorted operation keys covered and valid at now.
func (t *CoverageTable) ValidOperations(sessionID string, now time.Time) []string {
	t.mu.RLock()
	defer t.mu.RUnlock()

	operations := t.covered[sessionID]

	result := make([]string, 0, len(operations))

	for key, record := range operations {
		if record.ExpiresAt.IsZero() || now.Before(record.ExpiresAt) {
			result = append(result, key)
		}
	}

	sort.Strings(result)

	return result
}

// Operations returns every operation key in the session's set including
// expired members.
func (t *CoverageTable) Operations(sessionID string) []string {
	t.mu.RLock()
	defer t.mu.RUnlock()

	operations := t.covered[sessionID]

	result := make([]string, 0, len(operations))

	for key := range operations {
		result = append(result, key)
	}

	sort.Strings(result)

	return result
}

// Count returns the total number of set members across all sessions.
func (t *CoverageTable) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	total := 0

	for _, operations := range t.covered {
		total += len(operations)
	}

	return total
}

// DeleteSession removes the whole operation set of a session (for example on
// logout or session destruction).
func (t *CoverageTable) DeleteSession(sessionID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.covered, sessionID)
}

// PruneExpired removes expired members and returns how many were removed. It
// is a maintenance operation; authorization decisions never rely on pruning.
func (t *CoverageTable) PruneExpired(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()

	removed := 0

	for sessionID, operations := range t.covered {
		for key, record := range operations {
			if !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt) {
				delete(operations, key)

				removed++
			}
		}

		if len(operations) == 0 {
			delete(t.covered, sessionID)
		}
	}

	return removed
}

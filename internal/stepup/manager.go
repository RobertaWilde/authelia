// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package stepup

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Sentinel errors for the step-up state machine.
var (
	// ErrSessionNotFound is returned when an operation references a session
	// that has no row in the session table.
	ErrSessionNotFound = errors.New("stepup: session is not bound to the step-up state machine")

	// ErrInvalidArgument is returned for empty identifiers or operations.
	ErrInvalidArgument = errors.New("stepup: invalid argument")

	// ErrInvalidStrength is returned when an upgrade asserts an unknown or
	// non-authentic strength tier.
	ErrInvalidStrength = errors.New("stepup: invalid authenticated strength")

	// ErrChallengeNotFound is returned when a completion references an unknown
	// challenge identifier.
	ErrChallengeNotFound = errors.New("stepup: upgrade challenge not found")

	// ErrChallengeExpired is returned when a challenge is completed after its
	// issuance window elapsed (the "upgrade expires mid-way" case for the
	// ceremony itself).
	ErrChallengeExpired = errors.New("stepup: upgrade challenge has expired")

	// ErrChallengeConsumed is returned when a one-time challenge is completed
	// more than once.
	ErrChallengeConsumed = errors.New("stepup: upgrade challenge has already been consumed")

	// ErrChallengeSessionMismatch is returned when a challenge is completed
	// against a different session than it was issued for.
	ErrChallengeSessionMismatch = errors.New("stepup: upgrade challenge is bound to a different session")

	// ErrInsufficientStrength is returned when the re-authentication proving an
	// upgrade does not reach the strength the challenge required.
	ErrInsufficientStrength = errors.New("stepup: proven strength is below the required strength")

	// ErrBindingMismatch is returned when a request's binding attributes do not
	// match the session row.
	ErrBindingMismatch = errors.New("stepup: session binding mismatch")
)

const (
	// DefaultUpgradeTTL is the default validity window of a completed
	// step-up grant (10 minutes, aligned with the existing elevated-session
	// lifespan default).
	DefaultUpgradeTTL = 10 * time.Minute

	// DefaultChallengeTTL is the default window in which a issued step-up
	// challenge must be completed (5 minutes, aligned with the existing
	// one-time-code lifespan default).
	DefaultChallengeTTL = 5 * time.Minute
)

// State is the observable state of a session in the step-up machine.
type State int

const (
	// StateUnknown is used when no state can be determined.
	StateUnknown State = iota
	// StateAnonymous means the request carries no bound session.
	StateAnonymous
	// StateAuthenticated means the base login is valid and only low-sensitivity
	// operations are reachable without an upgrade.
	StateAuthenticated
	// StateStepUpPending means a step-up challenge is outstanding.
	StateStepUpPending
	// StateElevated means a valid session-bound upgrade grant is in effect.
	StateElevated
	// StateExpired means a previous upgrade grant elapsed; decisions have
	// fallen back to the base login strength.
	StateExpired
)

// String returns the stable name of the state.
func (s State) String() string {
	switch s {
	case StateAnonymous:
		return "anonymous"
	case StateAuthenticated:
		return "authenticated"
	case StateStepUpPending:
		return "step_up_pending"
	case StateElevated:
		return "elevated"
	case StateExpired:
		return "upgrade_expired"
	default:
		return "unknown"
	}
}

// DecisionStatus is the outcome of an authorization decision.
type DecisionStatus int

const (
	// DecisionDeny means the operation is forbidden by policy or binding.
	DecisionDeny DecisionStatus = iota
	// DecisionUnauthenticated means there is no bound session; the caller must
	// establish a login session first.
	DecisionUnauthenticated
	// DecisionStepUp means the session may proceed only after a step-up
	// upgrade; the attached Challenge drives the re-authentication flow.
	DecisionStepUp
	// DecisionAllow means the operation is authorized at the effective strength.
	DecisionAllow
)

// String returns the stable name of the decision status.
func (d DecisionStatus) String() string {
	switch d {
	case DecisionDeny:
		return "deny"
	case DecisionUnauthenticated:
		return "unauthenticated"
	case DecisionStepUp:
		return "step_up_required"
	case DecisionAllow:
		return "allow"
	default:
		return "unknown"
	}
}

// Challenge is a single-flight step-up ceremony bound to one session and one
// operation requirement.
type Challenge struct {
	// ID is the opaque one-time nonce presented when completing the upgrade.
	ID string
	// SessionID is the session the challenge is bound to.
	SessionID string
	// Operation is the sensitive operation that triggered the challenge.
	Operation string
	// Required is the strength the completed re-authentication must prove.
	Required Strength
	// IssuedAt is when the challenge was created.
	IssuedAt time.Time
	// ExpiresAt is the challenge deadline.
	ExpiresAt time.Time
}

// Expired reports whether the challenge is past its deadline at now.
func (c *Challenge) Expired(now time.Time) bool {
	return !now.Before(c.ExpiresAt)
}

// Decision is the result of evaluating one operation against one session.
type Decision struct {
	// Status is the machine-readable outcome.
	Status DecisionStatus
	// Allowed is true only for DecisionAllow.
	Allowed bool
	// Operation is the evaluated operation key.
	Operation string
	// Required is the policy strength requirement.
	Required Strength
	// Current is the effective strength used for the decision (base strength
	// combined with any valid, unexpired upgrade).
	Current Strength
	// Recorded is the monotonic high-water strength from the strength table,
	// including an expired upgrade.
	Recorded Strength
	// State is the session state observed during the decision.
	State State
	// Reason is a human-readable diagnostic.
	Reason string
	// Policy is the winning policy name (empty for the default).
	Policy string
	// PolicyPosition is the winning policy position (0 for the default).
	PolicyPosition int
	// Covered reports whether the operation is a valid member of the
	// coverage set.
	Covered bool
	// Challenge is the coalesced outstanding challenge when Status is
	// DecisionStepUp.
	Challenge *Challenge
	// DecidedAt is the evaluation timestamp.
	DecidedAt time.Time
	// SessionUsername is the bound user when the session exists.
	SessionUsername string
}

// DecisionRequest is the input to a decision.
type DecisionRequest struct {
	// SessionID is the Authelia session public identifier.
	SessionID string
	// Operation is the stable operation key (for example
	// "credentials.export_all").
	Operation string
	// Now overrides the clock for deterministic tests; zero uses the clock.
	Now time.Time
	// RemoteIP optionally participates in session binding checks.
	RemoteIP string
	// UserAgent optionally participates in session binding checks.
	UserAgent string
}

// Config configures a Manager.
type Config struct {
	// Clock supplies time; defaults to SystemClock.
	Clock Clock
	// UpgradeTTL is the validity window of a completed upgrade grant.
	UpgradeTTL time.Duration
	// ChallengeTTL is the validity window of a pending challenge.
	ChallengeTTL time.Duration
	// DefaultRequired is the strength required when no policy matches. Use
	// StrengthNone for public/bypass default semantics.
	DefaultRequired Strength
	// DefaultDeny makes unmatched operations deny by default (the safe
	// counterpart of a default-deny ACL policy).
	DefaultDeny bool
	// IDGenerator produces challenge identifiers; defaults to random hex.
	IDGenerator func() (string, error)
}

// Manager is the step-up state machine facade over the three tables and the
// single-flight challenge registry. It is safe for concurrent use.
type Manager struct {
	cfg          Config
	engine       *PolicyEngine
	tables       *Tables
	clock        Clock
	idgen        func() (string, error)
	upgradeTTL   time.Duration
	challengeTTL time.Duration

	challengeMu sync.Mutex
	challenges  map[string]*Challenge
	pending     map[string]string

	locksMu sync.Mutex
	locks   map[string]*sync.Mutex
}

// NewManager creates a state machine with empty tables and the default policy
// engine (only the configured default requirement). Call SetPolicies to load
// sensitivity policies.
func NewManager(cfg Config) *Manager {
	clock := cfg.Clock
	if clock == nil {
		clock = SystemClock{}
	}

	upgradeTTL := cfg.UpgradeTTL
	if upgradeTTL <= 0 {
		upgradeTTL = DefaultUpgradeTTL
	}

	challengeTTL := cfg.ChallengeTTL
	if challengeTTL <= 0 {
		challengeTTL = DefaultChallengeTTL
	}

	idgen := cfg.IDGenerator
	if idgen == nil {
		idgen = randomChallengeID
	}

	defaultRequirement := Requirement{Required: cfg.DefaultRequired, Deny: cfg.DefaultDeny}

	return &Manager{
		cfg:          cfg,
		clock:        clock,
		idgen:        idgen,
		upgradeTTL:   upgradeTTL,
		challengeTTL: challengeTTL,
		tables:       NewTables(),
		engine:       NewPolicyEngine(nil, defaultRequirement),
		challenges:   make(map[string]*Challenge),
		pending:      make(map[string]string),
		locks:        make(map[string]*sync.Mutex),
	}
}

// NewManagerWithPolicies creates a manager and loads the given policies.
func NewManagerWithPolicies(cfg Config, policies []Policy) *Manager {
	manager := NewManager(cfg)
	manager.SetPolicies(policies)

	return manager
}

// SetPolicies replaces the policy engine while preserving the configured
// default requirement. It is intended for startup configuration before the
// manager serves traffic.
func (m *Manager) SetPolicies(policies []Policy) {
	defaultRequirement := Requirement{Required: m.cfg.DefaultRequired, Deny: m.cfg.DefaultDeny}
	m.engine = NewPolicyEngine(policies, defaultRequirement)
}

// Tables returns the three backing tables.
func (m *Manager) Tables() *Tables {
	return m.tables
}

// Sessions returns the session table (会话表).
func (m *Manager) Sessions() *SessionTable { return m.tables.Sessions }

// Strengths returns the authenticated-strength table (已认证强度表).
func (m *Manager) Strengths() *StrengthTable { return m.tables.Strengths }

// Coverage returns the covered-operation set table (已覆盖操作集表).
func (m *Manager) Coverage() *CoverageTable { return m.tables.Coverage }

// lockSession returns the per-session serialization lock. All state
// transitions for one session hold this lock so concurrent upgrade
// completions cannot lose updates or violate monotonicity.
func (m *Manager) lockSession(sessionID string) *sync.Mutex {
	m.locksMu.Lock()
	defer m.locksMu.Unlock()

	lock, ok := m.locks[sessionID]
	if !ok {
		lock = &sync.Mutex{}
		m.locks[sessionID] = lock
	}

	return lock
}

func (m *Manager) currentTime(now time.Time) time.Time {
	if !now.IsZero() {
		return now.UTC()
	}

	return m.clock.Now().UTC()
}

func pendingKey(sessionID, operation string) string {
	return sessionID + "\x00" + operation
}

func randomChallengeID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("read random challenge id: %w", err)
	}

	return hex.EncodeToString(raw), nil
}

// BindSession registers a session with its base login strength. The call is
// the session-binding anchor: all later strength and coverage rows reference
// this session ID. Existing rows and the monotonic strength high-water mark
// are preserved on refresh; the base strength is stored on the session row.
func (m *Manager) BindSession(sessionID, username string, base Strength, now time.Time, binding ...SessionBinding) (SessionRecord, error) {
	if sessionID == "" {
		return SessionRecord{}, fmt.Errorf("%w: empty session id", ErrInvalidArgument)
	}

	now = m.currentTime(now)

	var bound SessionBinding
	if len(binding) > 0 {
		bound = binding[0]
	}

	lock := m.lockSession(sessionID)
	lock.Lock()
	defer lock.Unlock()

	record := SessionRecord{
		ID:             sessionID,
		Username:       username,
		BaseStrength:   base,
		BoundIP:        bound.RemoteIP,
		BoundUserAgent: bound.UserAgent,
		CreatedAt:      now,
		LastSeenAt:     now,
	}

	m.tables.Sessions.Bind(record)

	if _, exists := m.tables.Strengths.Get(sessionID); !exists {
		_, _, _ = m.tables.Strengths.Apply(sessionID, base, now, time.Time{})
	}

	return record, nil
}

// SessionBinding carries optional request attributes used to anchor a
// session's step-up state to the same client context.
type SessionBinding struct {
	RemoteIP  string
	UserAgent string
}

// ObserveAuthentication syncs the strength of an underlying authentication
// event (for example completion of the second factor) into the monotonic
// strength table. A value below the existing high-water mark is ignored
// rather than regressing the record.
func (m *Manager) ObserveAuthentication(sessionID string, strength Strength, now time.Time) error {
	if sessionID == "" {
		return fmt.Errorf("%w: empty session id", ErrInvalidArgument)
	}

	now = m.currentTime(now)

	lock := m.lockSession(sessionID)
	lock.Lock()
	defer lock.Unlock()

	if _, ok := m.tables.Sessions.Get(sessionID); !ok {
		return ErrSessionNotFound
	}

	_, _, err := m.tables.Strengths.Apply(sessionID, strength, now, time.Time{})
	if errors.Is(err, ErrStrengthRegression) {
		return nil
	}

	return err
}

// Evaluate performs a read-only authorization decision. It never creates a
// challenge; when upgrade is required it attaches an already-outstanding
// coalesced challenge if one exists. The hot path takes only read locks and
// is the entry point measured by the performance test.
func (m *Manager) Evaluate(request DecisionRequest) Decision {
	return m.evaluate(request, m.currentTime(request.Now))
}

// EffectiveStrength returns the strength currently governing decisions for a
// session together with the monotonic recorded high-water mark and the
// observed state. An unknown session returns StrengthNone and StateUnknown.
func (m *Manager) EffectiveStrength(sessionID string, now time.Time) (effective Strength, recorded Strength, state State) {
	now = m.currentTime(now)

	session, ok := m.tables.Sessions.Get(sessionID)
	if !ok {
		return StrengthNone, StrengthNone, StateUnknown
	}

	return m.effectiveStrength(session, now)
}

// Decide evaluates the operation and, when a step-up is required, creates or
// coalesces a single-flight challenge bound to the session and operation.
// Two concurrent requests for the same sensitive operation therefore receive
// the same challenge rather than producing competing upgrades.
func (m *Manager) Decide(request DecisionRequest) Decision {
	now := m.currentTime(request.Now)

	decision := m.evaluate(request, now)
	if decision.Status != DecisionStepUp {
		return decision
	}

	challenge, err := m.BeginUpgrade(request.SessionID, request.Operation, decision.Required, now)
	if err != nil {
		decision.Status = DecisionDeny
		decision.Allowed = false
		decision.Challenge = nil
		decision.Reason = err.Error()

		return decision
	}

	decision.Challenge = challenge
	decision.State = StateStepUpPending

	return decision
}

func (m *Manager) evaluate(request DecisionRequest, now time.Time) Decision {
	operation := request.Operation
	decision := Decision{Operation: operation, DecidedAt: now, Current: StrengthNone, Recorded: StrengthNone, State: StateUnknown}

	if operation == "" {
		decision.Status = DecisionDeny
		decision.Reason = "stepup: empty operation key"

		return decision
	}

	requirement := m.engine.Resolve(operation)
	decision.Required = requirement.Required
	decision.Policy = requirement.Policy
	decision.PolicyPosition = requirement.Position

	if requirement.Deny {
		decision.Status = DecisionDeny
		decision.State = StateAuthenticated
		decision.Reason = "operation is explicitly denied by policy"

		return decision
	}

	// A zero requirement is the public/bypass tier and admits even an
	// unbound request, mirroring authorization.Bypass.
	if requirement.Required <= StrengthNone {
		decision.Status = DecisionAllow
		decision.Allowed = true
		decision.State = StateAnonymous
		decision.Reason = "operation requires no authentication"

		return decision
	}

	session, ok := m.tables.Sessions.Get(request.SessionID)
	if !ok {
		decision.Status = DecisionUnauthenticated
		decision.State = StateAnonymous
		decision.Reason = ErrSessionNotFound.Error()

		return decision
	}

	decision.SessionUsername = session.Username

	if denied := checkBinding(session, request); denied != nil {
		return *denied
	}

	effective, recorded, state := m.effectiveStrength(session, now)
	decision.Current = effective
	decision.Recorded = recorded
	decision.State = state

	if coverage, covered := m.tables.Coverage.Get(session.ID, operation); covered {
		decision.Covered = coverage.ExpiresAt.IsZero() || now.Before(coverage.ExpiresAt)
	}

	if effective.AtLeast(requirement.Required) {
		decision.Status = DecisionAllow
		decision.Allowed = true
		decision.Reason = "session strength satisfies the operation requirement"

		return decision
	}

	if decision.Covered {
		if coverage, ok := m.tables.Coverage.Get(session.ID, operation); ok && coverage.Strength.AtLeast(requirement.Required) {
			decision.Status = DecisionAllow
			decision.Allowed = true
			decision.Reason = "operation is covered by a valid upgrade grant"

			return decision
		}
	}

	if challenge := m.lookupPendingChallenge(session.ID, operation, now); challenge != nil {
		decision.Challenge = challenge
		decision.State = StateStepUpPending
	}

	decision.Status = DecisionStepUp
	decision.Reason = fmt.Sprintf("operation %q requires strength %s but session holds %s", operation, requirement.Required, effective)

	return decision
}

// checkBinding verifies the optional client-context anchors of a session row
// against the request. It returns a deny decision when a populated anchor
// disagrees; absent anchors skip the check.
func checkBinding(session SessionRecord, request DecisionRequest) *Decision {
	if request.RemoteIP != "" && session.BoundIP != "" && request.RemoteIP != session.BoundIP {
		return &Decision{
			Status:    DecisionDeny,
			State:     StateElevated,
			Reason:    fmt.Sprintf("%v: remote IP %s does not match bound %s", ErrBindingMismatch, request.RemoteIP, session.BoundIP),
			Operation: request.Operation,
		}
	}

	if request.UserAgent != "" && session.BoundUserAgent != "" && request.UserAgent != session.BoundUserAgent {
		return &Decision{
			Status:    DecisionDeny,
			Reason:    fmt.Sprintf("%v: user agent does not match the bound session", ErrBindingMismatch),
			Operation: request.Operation,
		}
	}

	return nil
}

// effectiveStrength computes the strength that governs a decision. The
// monotonic high-water record is never rewritten on expiry; an expired
// upgrade grant simply stops contributing above the session base.
func (m *Manager) effectiveStrength(session SessionRecord, now time.Time) (effective Strength, recorded Strength, state State) {
	effective = session.BaseStrength
	recorded = session.BaseStrength
	state = StateAuthenticated

	record, ok := m.tables.Strengths.Get(session.ID)
	if !ok {
		return effective, recorded, state
	}

	recorded = record.Strength

	if !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt) {
		return session.BaseStrength, record.Strength, StateExpired
	}

	effective = MaxStrength(session.BaseStrength, record.Strength)

	if record.ExpiresAt.IsZero() || record.Strength <= session.BaseStrength {
		state = StateAuthenticated
	} else {
		state = StateElevated
	}

	return effective, recorded, state
}

// BeginUpgrade issues or coalesces the single-flight challenge for a session
// and operation. A valid pending challenge for the same pair is returned
// unchanged so concurrent trigger requests share one upgrade ceremony.
func (m *Manager) BeginUpgrade(sessionID, operation string, required Strength, now time.Time) (*Challenge, error) {
	if sessionID == "" || operation == "" {
		return nil, fmt.Errorf("%w: session id and operation are required", ErrInvalidArgument)
	}

	now = m.currentTime(now)

	lock := m.lockSession(sessionID)
	lock.Lock()
	defer lock.Unlock()

	if _, ok := m.tables.Sessions.Get(sessionID); !ok {
		return nil, ErrSessionNotFound
	}

	m.challengeMu.Lock()
	defer m.challengeMu.Unlock()

	key := pendingKey(sessionID, operation)

	if challengeID, ok := m.pending[key]; ok {
		if challenge, exists := m.challenges[challengeID]; exists && !challenge.Expired(now) {
			copy := *challenge

			return &copy, nil
		}

		delete(m.pending, key)

		if challengeID != "" {
			delete(m.challenges, challengeID)
		}
	}

	id, err := m.idgen()
	if err != nil {
		return nil, err
	}

	challenge := &Challenge{
		ID:        id,
		SessionID: sessionID,
		Operation: operation,
		Required:  required,
		IssuedAt:  now,
		ExpiresAt: now.Add(m.challengeTTL),
	}

	m.challenges[challenge.ID] = challenge
	m.pending[key] = challenge.ID

	copy := *challenge

	return &copy, nil
}

func (m *Manager) lookupPendingChallenge(sessionID, operation string, now time.Time) *Challenge {
	m.challengeMu.Lock()
	defer m.challengeMu.Unlock()

	challengeID, ok := m.pending[pendingKey(sessionID, operation)]
	if !ok {
		return nil
	}

	challenge, exists := m.challenges[challengeID]
	if !exists || challenge.Expired(now) {
		return nil
	}

	copy := *challenge

	return &copy
}

// CompleteUpgradeRequest completes a step-up ceremony or applies a direct
// verified upgrade grant. When ChallengeID is set the one-time challenge is
// validated and consumed; when empty the call is a direct grant used by
// Authelia's existing re-authentication handlers after they verify the
// second factor or elevation code.
type CompleteUpgradeRequest struct {
	SessionID   string
	ChallengeID string
	Strength    Strength
	Now         time.Time
	TTL         time.Duration
	Operations  []string
}

// UpgradeResult describes the applied transition and the resulting coverage.
type UpgradeResult struct {
	Challenge  *Challenge
	Record     StrengthRecord
	Increased  bool
	Renewed    bool
	CoveredNew []string
	CoveredAll []string
}

// CompleteUpgrade validates the challenge (if any), applies the monotonic
// strength transition and materializes the covered operation set. Concurrent
// completions for the same session serialize on the per-session lock; a
// one-time challenge is consumed exactly once.
func (m *Manager) CompleteUpgrade(request CompleteUpgradeRequest) (*UpgradeResult, error) {
	if request.SessionID == "" {
		return nil, ErrSessionNotFound
	}

	if !request.Strength.Valid() || request.Strength <= StrengthNone {
		return nil, fmt.Errorf("%w: %d", ErrInvalidStrength, request.Strength)
	}

	now := m.currentTime(request.Now)

	ttl := request.TTL
	if ttl <= 0 {
		ttl = m.upgradeTTL
	}

	lock := m.lockSession(request.SessionID)
	lock.Lock()
	defer lock.Unlock()

	if _, ok := m.tables.Sessions.Get(request.SessionID); !ok {
		return nil, ErrSessionNotFound
	}

	challenge, err := m.consumeChallenge(request, now)
	if err != nil {
		return nil, err
	}

	if challenge != nil && request.Strength < challenge.Required {
		return nil, fmt.Errorf("%w: proved=%s required=%s", ErrInsufficientStrength, request.Strength, challenge.Required)
	}

	record, increased, err := m.tables.Strengths.Apply(request.SessionID, request.Strength, now, now.Add(ttl))
	if err != nil {
		return nil, err
	}

	newlyCovered := m.materializeCoverage(request, challenge, now, now.Add(ttl))

	return &UpgradeResult{
		Challenge:  challenge,
		Record:     record,
		Increased:  increased,
		Renewed:    !increased && record.Renewals > 0,
		CoveredNew: newlyCovered,
		CoveredAll: m.tables.Coverage.ValidOperations(request.SessionID, now),
	}, nil
}

// consumeChallenge validates and atomically consumes the one-time challenge
// attached to a completion. A completion without a challenge ID is a direct
// verified grant and returns nil.
func (m *Manager) consumeChallenge(request CompleteUpgradeRequest, now time.Time) (*Challenge, error) {
	if request.ChallengeID == "" {
		return nil, nil
	}

	m.challengeMu.Lock()
	defer m.challengeMu.Unlock()

	raw, exists := m.challenges[request.ChallengeID]
	if !exists {
		return nil, ErrChallengeNotFound
	}

	if raw.SessionID != request.SessionID {
		return nil, ErrChallengeSessionMismatch
	}

	if raw.Expired(now) {
		delete(m.challenges, raw.ID)
		delete(m.pending, pendingKey(raw.SessionID, raw.Operation))

		return nil, fmt.Errorf("%w: id=%s", ErrChallengeExpired, raw.ID)
	}

	delete(m.challenges, raw.ID)
	delete(m.pending, pendingKey(raw.SessionID, raw.Operation))

	copy := *raw

	return &copy, nil
}

// materializeCoverage unions the challenge operation, explicitly requested
// operations and every exact policy key at or below the granted strength into
// the session's covered-operation set, returning the newly added keys sorted.
func (m *Manager) materializeCoverage(request CompleteUpgradeRequest, challenge *Challenge, now, expiresAt time.Time) []string {
	operations := make(map[string]struct{})

	if challenge != nil {
		operations[challenge.Operation] = struct{}{}
	}

	for _, operation := range request.Operations {
		if operation != "" {
			operations[operation] = struct{}{}
		}
	}

	for _, policy := range m.engine.Policies() {
		if policy.Deny || policy.Required > request.Strength {
			continue
		}

		for _, key := range policy.Keys {
			if key != "" && key != "*" {
				operations[key] = struct{}{}
			}
		}
	}

	newlyCovered := make([]string, 0, len(operations))

	for operation := range operations {
		if added := m.tables.Coverage.Add(CoverageRecord{
			SessionID: request.SessionID,
			Operation: operation,
			Strength:  request.Strength,
			CoveredAt: now,
			ExpiresAt: expiresAt,
		}); added {
			newlyCovered = append(newlyCovered, operation)
		}
	}

	sort.Strings(newlyCovered)

	return newlyCovered
}

// GrantUpgrade applies a verified upgrade grant without a challenge token. It
// is the integration entry point for Authelia handlers that have already
// verified the re-authentication (password, second factor or elevation code).
// A strength below the current high-water mark is rejected with
// ErrStrengthRegression.
func (m *Manager) GrantUpgrade(sessionID string, strength Strength, ttl time.Duration, now time.Time, operations ...string) (*UpgradeResult, error) {
	return m.CompleteUpgrade(CompleteUpgradeRequest{
		SessionID:  sessionID,
		Strength:   strength,
		TTL:        ttl,
		Now:        now,
		Operations: operations,
	})
}

// RevokeSession removes all step-up state for a session (logout, destruction
// or a binding violation).
func (m *Manager) RevokeSession(sessionID string) {
	m.tables.Sessions.Delete(sessionID)
	m.tables.Strengths.Delete(sessionID)
	m.tables.Coverage.DeleteSession(sessionID)

	m.challengeMu.Lock()
	defer m.challengeMu.Unlock()

	for id, challenge := range m.challenges {
		if challenge.SessionID == sessionID {
			delete(m.challenges, id)
			delete(m.pending, pendingKey(sessionID, challenge.Operation))
		}
	}
}

// PendingChallenge returns the outstanding valid challenge for a session and
// operation, or nil. It is intended for status/UI endpoints.
func (m *Manager) PendingChallenge(sessionID, operation string, now time.Time) *Challenge {
	return m.lookupPendingChallenge(sessionID, operation, m.currentTime(now))
}

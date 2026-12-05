// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec

import (
	"context"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// ResponseWriter is the minimal subset of the fasthttp response API used to
// write the normalized response. *fasthttp.RequestCtx and
// *middlewares.AutheliaCtx both satisfy it.
type ResponseWriter interface {
	SetStatusCode(statusCode int)
	SetContentTypeBytes(contentType []byte)
	SetBody(body []byte)
}

// EventSink receives detected enumeration events. Production wiring forwards
// them to structured logging and metrics; tests collect them.
type EventSink func(Event)

// Guard is the login normalization facade. It owns the route table, the
// enumeration detector and the equal-cost credential verification helper.
// A Guard is safe for concurrent use after construction.
type Guard struct {
	table           *RouteTable
	detector        *Detector
	sink            EventSink
	tenantDirectory TenantDirectory
	dummyHash       []byte
	comparePassword func(hashedPassword, password []byte) error
}

// GuardOption configures a Guard.
type GuardOption func(*Guard)

// WithRouteTable overrides the default route table.
func WithRouteTable(table *RouteTable) GuardOption {
	return func(g *Guard) {
		if table != nil {
			g.table = table
		}
	}
}

// WithDetector sets the enumeration detector.
func WithDetector(detector *Detector) GuardOption {
	return func(g *Guard) {
		if detector != nil {
			g.detector = detector
		}
	}
}

// WithEventSink sets the sink invoked for every detected event.
func WithEventSink(sink EventSink) GuardOption {
	return func(g *Guard) { g.sink = sink }
}

// WithTenantDirectory sets the tenant existence directory.
func WithTenantDirectory(directory TenantDirectory) GuardOption {
	return func(g *Guard) {
		if directory != nil {
			g.tenantDirectory = directory
		}
	}
}

// WithDummyHash overrides the embedded equal-cost bcrypt hash.
func WithDummyHash(hash string) GuardOption {
	return func(g *Guard) { g.dummyHash = []byte(hash) }
}

// WithDummyPasswordCost generates a dummy bcrypt hash at the given cost. This is
// intended for tests where the embedded cost-12 hash would slow repeated runs.
func WithDummyPasswordCost(cost int) GuardOption {
	return func(g *Guard) {
		hash, err := bcrypt.GenerateFromPassword([]byte(dummyPassword), cost)
		if err != nil {
			panic("loginsec: unable to generate dummy bcrypt hash: " + err.Error())
		}

		g.dummyHash = hash
	}
}

// WithPasswordComparer overrides the bcrypt comparison function (tests).
func WithPasswordComparer(compare func(hashedPassword, password []byte) error) GuardOption {
	return func(g *Guard) {
		if compare != nil {
			g.comparePassword = compare
		}
	}
}

// NewGuard builds a Guard with the default route table and detector.
func NewGuard(options ...GuardOption) *Guard {
	g := &Guard{
		table:           DefaultRouteTable(),
		detector:        NewDetector(DefaultDetectorConfig()),
		tenantDirectory: AllowAllTenants,
		dummyHash:       []byte(DummyBcryptHashCost12),
		comparePassword: bcrypt.CompareHashAndPassword,
	}

	for _, option := range options {
		option(g)
	}

	if g.detector == nil {
		g.detector = NewDetector(DefaultDetectorConfig())
	}

	if g.tenantDirectory == nil {
		g.tenantDirectory = AllowAllTenants
	}

	if g.comparePassword == nil {
		g.comparePassword = bcrypt.CompareHashAndPassword
	}

	return g
}

// DefaultGuard returns a Guard with production table/template/dummy hash and the
// default detector but no event sink. Handlers constructed without explicit
// wiring use it; response normalization is always active.
func DefaultGuard() *Guard {
	return NewGuard()
}

// Route returns the declared login route policy.
func (g *Guard) Route() (RoutePolicy, bool) {
	return g.table.Lookup(LoginRouteMethod, LoginRoutePath)
}

// Table returns the backing route table.
func (g *Guard) Table() *RouteTable { return g.table }

// Detector returns the enumeration detector.
func (g *Guard) Detector() *Detector { return g.detector }

// CanonicalBody returns the immutable canonical failure body for the login route.
func (g *Guard) CanonicalBody() []byte {
	policy, ok := g.Route()
	if !ok || policy.Template == nil {
		return CanonicalFailureTemplate().Body()
	}

	return policy.Template.Body()
}

// WriteFailure writes the single canonical failure response for the login route.
// The outcome is intentionally not a parameter: every failure branch must pass
// through this exact method so the status, content type and body cannot diverge.
func (g *Guard) WriteFailure(writer ResponseWriter) {
	policy, ok := g.Route()

	template := CanonicalFailureTemplate()
	if ok && policy.Template != nil {
		template = policy.Template
	}

	writer.SetStatusCode(template.StatusCode())
	writer.SetContentTypeBytes(template.ContentType())
	writer.SetBody(template.Body())
}

// EqualizePasswordCost performs a bcrypt comparison against the dummy hash so
// that principals which do not resolve (unknown account or tenant, locked
// account rejected before credential verification) spend the same credential
// verification CPU time as the existing-account wrong-password path. The result
// is always discarded; any comparison error is ignored because the timing work is
// the only purpose.
func (g *Guard) EqualizePasswordCost(password string) {
	if len(g.dummyHash) == 0 || g.comparePassword == nil {
		return
	}

	_ = g.comparePassword(g.dummyHash, []byte(password))
}

// TenantExists reports whether the explicit tenant scope is known. An empty
// tenant means the default single tenant and is always accepted.
func (g *Guard) TenantExists(ctx context.Context, tenant string) bool {
	if strings.TrimSpace(tenant) == "" {
		return true
	}

	return g.tenantDirectory.TenantExists(ctx, strings.TrimSpace(tenant))
}

// Observe records an attempt with the detector and forwards any events to the
// configured sink.
func (g *Guard) Observe(record Record) []Event {
	events := g.detector.Observe(record)

	if g.sink != nil {
		for _, event := range events {
			g.sink(event)
		}
	}

	return events
}

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec

import (
	"encoding/json"
	"net/http"
	"time"
)

const (
	// LoginRoutePath is the first-factor password login endpoint.
	LoginRoutePath = "/api/firstfactor"

	// LoginRouteMethod is the HTTP method used by the login endpoint.
	LoginRouteMethod = http.MethodPost

	// DefaultDelayTarget is the common absolute floor every login response is
	// settled to. It is deliberately free of random jitter so the variance of
	// normalized login latency stays bounded by scheduler noise only.
	DefaultDelayTarget = 250 * time.Millisecond

	// CanonicalContentType is the JSON content type used by Authelia API responses.
	CanonicalContentType = "application/json; charset=utf-8"

	// CanonicalStatusCode is the status code returned for every failed login.
	CanonicalStatusCode = http.StatusUnauthorized

	// CanonicalErrorCode is the stable machine readable code shared by all failures.
	CanonicalErrorCode = "authentication_failed"

	// CanonicalErrorMessage is the human readable message shared by all failures.
	CanonicalErrorMessage = "Authentication failed. Check your credentials."

	// DummyBcryptHashCost12 is a precomputed cost-12 bcrypt hash of the fixed
	// non-account dummy password dummyPassword. Unknown-tenant and unknown-account
	// paths verify the supplied password against it so they perform the same
	// expensive credential comparison as the existing-account wrong-password path
	// (Authelia's default file backend bcrypt cost is 12).
	DummyBcryptHashCost12 = "$2a$12$DSNhJDkXS3ZMFBvEyKg7v.X4dXi0.S0FfZuAI85L0B23oNCNCmGT."
)

// dummyPassword is the fixed password whose hash is embedded above. It never
// corresponds to a real account.
const dummyPassword = "authelia-loginsec-dummy-timing-equalizer-v1"

// koEnvelope mirrors middlewares.ErrorResponse JSON shape without importing the
// middlewares package, keeping loginsec a leaf package.
type koEnvelope struct {
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// ResponseTemplate is the canonical, immutable byte template for a normalized
// login response. The body is rendered once and reused for every outcome so
// that two resolution paths (principal exists / principal absent) are
// byte-for-byte identical.
type ResponseTemplate struct {
	statusCode  int
	code        string
	message     string
	contentType string
	body        []byte
}

// NewResponseTemplate renders and caches a response template.
func NewResponseTemplate(statusCode int, code, message string) *ResponseTemplate {
	template := &ResponseTemplate{
		statusCode:  statusCode,
		code:        code,
		message:     message,
		contentType: CanonicalContentType,
	}

	body, err := json.Marshal(koEnvelope{Status: "KO", Code: code, Message: message})
	if err != nil {
		// The envelope only contains strings, so marshalling cannot fail.
		panic("loginsec: unable to render canonical response template: " + err.Error())
	}

	template.body = body

	return template
}

// StatusCode returns the template HTTP status code.
func (t *ResponseTemplate) StatusCode() int { return t.statusCode }

// Code returns the stable error code.
func (t *ResponseTemplate) Code() string { return t.code }

// Message returns the human readable message.
func (t *ResponseTemplate) Message() string { return t.message }

// ContentType returns the response content type bytes.
func (t *ResponseTemplate) ContentType() []byte { return []byte(t.contentType) }

// Body returns the canonical response body bytes. The returned slice must not be
// modified by callers.
func (t *ResponseTemplate) Body() []byte { return t.body }

// CanonicalFailureTemplate returns the single template used for every login
// failure outcome.
func CanonicalFailureTemplate() *ResponseTemplate {
	return NewResponseTemplate(CanonicalStatusCode, CanonicalErrorCode, CanonicalErrorMessage)
}

// RoutePolicy is one row of the path -> response template -> delay target
// normalization table.
type RoutePolicy struct {
	// Method is the HTTP method of the route (e.g. POST).
	Method string
	// Path is the exact request path (e.g. /api/firstfactor).
	Path string
	// Name is a human readable identifier for the row.
	Name string
	// Template is the canonical response written for every failure on this path.
	Template *ResponseTemplate
	// DelayTarget is the absolute minimum total request duration enforced for
	// every outcome on this path.
	DelayTarget time.Duration
	// EqualCostHash is an optional bcrypt hash used to equalize credential
	// verification cost for principals that do not resolve.
	EqualCostHash string
}

// RouteTable is the declared normalization table. It is the single source of
// truth consumed by the response writer and the deterministic delay delayer.
type RouteTable struct {
	rows            []RoutePolicy
	byMethodAndPath map[string]RoutePolicy
	byPath          map[string]RoutePolicy
}

// NewRouteTable builds a table from the given rows and indexes them.
func NewRouteTable(rows ...RoutePolicy) *RouteTable {
	table := &RouteTable{
		rows:            make([]RoutePolicy, 0, len(rows)),
		byMethodAndPath: make(map[string]RoutePolicy, len(rows)),
		byPath:          make(map[string]RoutePolicy, len(rows)),
	}

	for _, row := range rows {
		table.rows = append(table.rows, row)
		table.byMethodAndPath[routeKey(row.Method, row.Path)] = row
		table.byPath[row.Path] = row
	}

	return table
}

// DefaultRouteTable returns the production normalization table for the login
// path. The table intentionally contains one authoritative login row: all
// resolution outcomes (existing account with wrong password, locked account,
// unknown account, unknown tenant and combined faults) collapse onto it.
func DefaultRouteTable() *RouteTable {
	return NewRouteTable(DefaultLoginRoutePolicy())
}

// DefaultLoginRoutePolicy returns the canonical /api/firstfactor row.
func DefaultLoginRoutePolicy() RoutePolicy {
	return RoutePolicy{
		Method:        LoginRouteMethod,
		Path:          LoginRoutePath,
		Name:          "first-factor-password-login",
		Template:      CanonicalFailureTemplate(),
		DelayTarget:   DefaultDelayTarget,
		EqualCostHash: DummyBcryptHashCost12,
	}
}

// Rows returns a copy of the table rows in declaration order.
func (t *RouteTable) Rows() []RoutePolicy {
	rows := make([]RoutePolicy, len(t.rows))
	copy(rows, t.rows)
	return rows
}

// Lookup returns the row matching the method and exact path.
func (t *RouteTable) Lookup(method, path string) (RoutePolicy, bool) {
	row, ok := t.byMethodAndPath[routeKey(method, path)]
	return row, ok
}

// LookupPath returns the row matching the exact path regardless of method.
func (t *RouteTable) LookupPath(path string) (RoutePolicy, bool) {
	row, ok := t.byPath[path]
	return row, ok
}

// MustLookup returns the row or panics when the path is not declared. It is
// intended for wiring code and tests that require the login row.
func (t *RouteTable) MustLookup(method, path string) RoutePolicy {
	row, ok := t.Lookup(method, path)
	if !ok {
		panic("loginsec: route table has no policy for " + method + " " + path)
	}

	return row
}

func routeKey(method, path string) string {
	return method + " " + path
}

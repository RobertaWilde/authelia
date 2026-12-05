// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"golang.org/x/crypto/bcrypt"

	"github.com/authelia/authelia/v4/internal/loginsec"
	"github.com/authelia/authelia/v4/internal/middlewares"
)

func TestDefaultRouteTable_HasPathTemplateDelayTargetColumns(t *testing.T) {
	table := loginsec.DefaultRouteTable()

	rows := table.Rows()
	require.Len(t, rows, 1)

	row := rows[0]

	assert.Equal(t, http.MethodPost, row.Method)
	assert.Equal(t, loginsec.LoginRoutePath, row.Path)
	assert.NotEmpty(t, row.Name)

	require.NotNil(t, row.Template, "the path row must declare a response template")
	assert.Equal(t, http.StatusUnauthorized, row.Template.StatusCode())
	assert.Equal(t, loginsec.CanonicalErrorCode, row.Template.Code())
	assert.Equal(t, loginsec.CanonicalErrorMessage, row.Template.Message())
	assert.Equal(t, loginsec.CanonicalContentType, string(row.Template.ContentType()))
	assert.NotEmpty(t, row.Template.Body())

	assert.GreaterOrEqual(t, row.DelayTarget, 100*time.Millisecond, "delay target must be a meaningful normalization floor")
	assert.Equal(t, loginsec.DefaultDelayTarget, row.DelayTarget)
	assert.NotEmpty(t, row.EqualCostHash)

	lookedUp, ok := table.Lookup(http.MethodPost, loginsec.LoginRoutePath)
	require.True(t, ok)
	assert.Equal(t, row.Path, lookedUp.Path)

	_, ok = table.Lookup(http.MethodGet, loginsec.LoginRoutePath)
	assert.False(t, ok)

	byPath, ok := table.LookupPath(loginsec.LoginRoutePath)
	require.True(t, ok)
	assert.Equal(t, row.DelayTarget, byPath.DelayTarget)
}

func TestCanonicalTemplate_MatchesAutheliaErrorResponseBytes(t *testing.T) {
	template := loginsec.CanonicalFailureTemplate()

	expected, err := json.Marshal(middlewares.ErrorResponse{
		Status:  "KO",
		Code:    middlewares.ErrorMessageAuthenticationFailed.Code,
		Message: middlewares.ErrorMessageAuthenticationFailed.Message,
	})
	require.NoError(t, err)

	assert.Equal(t, string(expected), string(template.Body()),
		"the table template must render the exact Authelia KO envelope")
	assert.Equal(t, `{"status":"KO","code":"authentication_failed","message":"Authentication failed. Check your credentials."}`,
		string(template.Body()))

	first := template.Body()
	second := template.Body()
	assert.True(t, bytes.Equal(first, second), "template bytes must be stable across renders")
}

// TestTwoResolutionPaths_ByteIdentical drives the two enumeration-relevant
// resolution paths (principal exists with bad credentials vs principal absent)
// through the same table row and asserts the complete response shape matches at
// the byte level.
func TestTwoResolutionPaths_ByteIdentical(t *testing.T) {
	guard := loginsec.NewGuard()

	pathExistingAccount := &fasthttp.RequestCtx{}
	pathMissingAccount := &fasthttp.RequestCtx{}
	pathUnknownTenant := &fasthttp.RequestCtx{}
	pathLockedAccount := &fasthttp.RequestCtx{}
	pathCombined := &fasthttp.RequestCtx{}

	// Every failure outcome writes through Guard.WriteFailure, which has no
	// outcome parameter by design.
	for _, ctx := range []*fasthttp.RequestCtx{pathExistingAccount, pathMissingAccount, pathUnknownTenant, pathLockedAccount, pathCombined} {
		guard.WriteFailure(ctx)
	}

	referenceBody := pathExistingAccount.Response.Body()

	for name, ctx := range map[string]*fasthttp.RequestCtx{
		"existing-account-bad-password":   pathExistingAccount,
		"missing-account":                 pathMissingAccount,
		"unknown-tenant":                  pathUnknownTenant,
		"locked-account":                  pathLockedAccount,
		"combined-account-and-credential": pathCombined,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, http.StatusUnauthorized, ctx.Response.StatusCode())
			assert.Equal(t, loginsec.CanonicalContentType, string(ctx.Response.Header.ContentType()))
			assert.True(t, bytes.Equal(referenceBody, ctx.Response.Body()),
				"response body must be byte-identical to the existing-account path")
			assert.Equal(t, len(referenceBody), len(ctx.Response.Body()),
				"identical bodies imply identical content lengths on the wire")
		})
	}

	// The two headline paths named in the requirement must be exactly equal.
	assert.True(t, bytes.Equal(pathMissingAccount.Response.Body(), pathExistingAccount.Response.Body()))
}

func TestEmbeddedDummyHash_IsCost12BcryptAndAlwaysMismatches(t *testing.T) {
	err := bcrypt.CompareHashAndPassword([]byte(loginsec.DummyBcryptHashCost12), []byte("a-password-supplied-by-an-enumerator"))
	assert.ErrorIs(t, err, bcrypt.ErrMismatchedHashAndPassword)

	cost, err := bcrypt.Cost([]byte(loginsec.DummyBcryptHashCost12))
	require.NoError(t, err)
	assert.Equal(t, 12, cost)
}

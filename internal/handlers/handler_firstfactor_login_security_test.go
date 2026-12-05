// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/loginsec"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/regulation"
)

// boundaryTestGuard builds a guard with sensitive detector thresholds and a
// cheap dummy hash so handler boundary tests stay fast.
func boundaryTestGuard(sink loginsec.EventSink) *loginsec.Guard {
	cfg := loginsec.DetectorConfig{
		Window:                     time.Minute,
		DistinctUsernamesThreshold: 5,
		DistinctTenantsThreshold:   2,
		NotFoundAttemptsThreshold:  3,
		NotFoundRatioThreshold:     0.8,
		Cooldown:                   time.Hour,
	}

	options := []loginsec.GuardOption{
		loginsec.WithDetector(loginsec.NewDetector(cfg)),
		loginsec.WithDummyPasswordCost(4),
	}

	if sink != nil {
		options = append(options, loginsec.WithEventSink(sink))
	}

	return loginsec.NewGuard(options...)
}

func assertCanonicalLoginFailure(t *testing.T, mock *mocks.MockAutheliaCtx) {
	t.Helper()

	mock.Assert401KO(t, messageAuthenticationFailed)
	assert.Equal(t, string(loginsec.CanonicalFailureTemplate().Body()), string(mock.Ctx.Response.Body()),
		"handler response must be the byte-identical canonical normalization template")
	assert.Equal(t, "application/json; charset=utf-8", string(mock.Ctx.Response.Header.ContentType()))
}

// TestFirstFactorLoginNormalization_AccountNotFound covers the account-does-not-exist
// boundary through the real handler: the response is the canonical template and
// the detector records the missing-principal signal.
func TestFirstFactorLoginNormalization_AccountNotFound(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	guard := boundaryTestGuard(nil)

	attempt := model.AuthenticationAttempt{
		Time:     mock.Clock.Now(),
		Type:     regulation.AuthType1FA,
		RemoteIP: model.NewNullIPFromString("0.0.0.0"),
	}

	gomock.InOrder(
		mock.UserProviderMock.EXPECT().
			GetDetails(gomock.Eq("nobody@example.com")).
			Return(nil, authentication.ErrUserNotFound),
		mock.StorageMock.EXPECT().
			LoadBannedIP(gomock.Eq(mock.Ctx), gomock.Eq(model.NewIP(mock.Ctx.RemoteIP()))).
			Return(nil, nil),
		mock.StorageMock.EXPECT().
			AppendAuthenticationLog(mock.Ctx, gomock.Eq(attempt)).
			Return(nil),
	)

	mock.Ctx.Request.SetBodyString(`{"username":"nobody@example.com","password":"wrong-password"}`)

	FirstFactorPasswordPOSTWithLoginSecurity(nil, guard)(mock.Ctx)

	assertCanonicalLoginFailure(t, mock)

	stats := guard.Detector().Stats(mock.Ctx.RemoteIP().String())
	assert.Equal(t, 1, stats.Attempts)
	assert.Equal(t, 1, stats.MissingPrincipals)
	assert.Equal(t, 1, stats.DistinctUsernames)
}

// TestFirstFactorLoginNormalization_WrongPassword covers the existing-account /
// bad-credentials boundary and proves its body matches the missing-account path.
func TestFirstFactorLoginNormalization_WrongPassword(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	guard := boundaryTestGuard(nil)

	mock.UserProviderMock.EXPECT().
		GetDetails(gomock.Eq("alice")).
		Return(&authentication.UserDetails{Username: "alice", Emails: []string{"alice@example.com"}}, nil)

	mock.StorageMock.EXPECT().
		LoadBannedIP(gomock.Eq(mock.Ctx), gomock.Eq(model.NewIP(mock.Ctx.RemoteIP()))).Return(nil, nil)
	mock.StorageMock.EXPECT().
		LoadBannedUser(gomock.Eq(mock.Ctx), gomock.Eq("alice")).Return(nil, nil)

	mock.UserProviderMock.EXPECT().
		CheckUserPassword(gomock.Eq("alice"), gomock.Eq("correct-horse")).
		Return(false, nil)

	mock.StorageMock.EXPECT().
		AppendAuthenticationLog(mock.Ctx, gomock.Any()).Return(nil)

	mock.Ctx.Request.SetBodyString(`{"username":"alice","password":"correct-horse"}`)

	FirstFactorPasswordPOSTWithLoginSecurity(nil, guard)(mock.Ctx)

	assertCanonicalLoginFailure(t, mock)

	stats := guard.Detector().Stats(mock.Ctx.RemoteIP().String())
	assert.Equal(t, 1, stats.Attempts)
	assert.Equal(t, 0, stats.MissingPrincipals, "wrong password is not a missing-principal signal")
}

// TestFirstFactorLoginNormalization_AccountLocked covers the locked-account
// boundary: a regulation ban still yields the same canonical 401 response.
func TestFirstFactorLoginNormalization_AccountLocked(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	guard := boundaryTestGuard(nil)

	mock.UserProviderMock.EXPECT().
		GetDetails(gomock.Eq("locked-user")).
		Return(&authentication.UserDetails{Username: "locked-user"}, nil)

	mock.StorageMock.EXPECT().
		LoadBannedIP(gomock.Eq(mock.Ctx), gomock.Eq(model.NewIP(mock.Ctx.RemoteIP()))).
		Return([]model.BannedIP{{
			ID:     1,
			IP:     model.IP{IP: mock.Ctx.RemoteIP()},
			Source: "regulation",
		}}, nil)

	mock.StorageMock.EXPECT().
		AppendAuthenticationLog(mock.Ctx, gomock.Eq(model.AuthenticationAttempt{
			Username:   "locked-user",
			Successful: false,
			Banned:     true,
			Time:       mock.Clock.Now(),
			Type:       regulation.AuthType1FA,
			RemoteIP:   model.NewNullIPFromString("0.0.0.0"),
		})).Return(nil)

	mock.Ctx.Request.SetBodyString(`{"username":"locked-user","password":"whatever"}`)

	FirstFactorPasswordPOSTWithLoginSecurity(nil, guard)(mock.Ctx)

	assertCanonicalLoginFailure(t, mock)

	stats := guard.Detector().Stats(mock.Ctx.RemoteIP().String())
	assert.Equal(t, 1, stats.Attempts)
	assert.Equal(t, 0, stats.MissingPrincipals)
}

// TestFirstFactorLoginNormalization_TenantNotFound covers the tenant boundary:
// an unknown tenant is rejected before user lookup but returns the same template.
func TestFirstFactorLoginNormalization_TenantNotFound(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	directory := loginsec.TenantDirectoryFunc(func(_ context.Context, tenant string) bool {
		return tenant == "acme"
	})

	guard := loginsec.NewGuard(
		loginsec.WithDetector(loginsec.NewDetector(loginsec.DetectorConfig{
			Window:                     time.Minute,
			DistinctUsernamesThreshold: 5,
			DistinctTenantsThreshold:   2,
			NotFoundAttemptsThreshold:  3,
			NotFoundRatioThreshold:     0.8,
			Cooldown:                   time.Hour,
		})),
		loginsec.WithTenantDirectory(directory),
		loginsec.WithDummyPasswordCost(4),
	)

	attempt := model.AuthenticationAttempt{
		Time:     mock.Clock.Now(),
		Type:     regulation.AuthType1FA,
		RemoteIP: model.NewNullIPFromString("0.0.0.0"),
	}

	gomock.InOrder(
		mock.StorageMock.EXPECT().
			LoadBannedIP(gomock.Eq(mock.Ctx), gomock.Eq(model.NewIP(mock.Ctx.RemoteIP()))).Return(nil, nil),
		mock.StorageMock.EXPECT().
			AppendAuthenticationLog(mock.Ctx, gomock.Eq(attempt)).Return(nil),
	)

	mock.Ctx.Request.SetBodyString(`{"username":"alice","tenant":"ghost-tenant","password":"secret"}`)

	FirstFactorPasswordPOSTWithLoginSecurity(nil, guard)(mock.Ctx)

	assertCanonicalLoginFailure(t, mock)

	stats := guard.Detector().Stats(mock.Ctx.RemoteIP().String())
	assert.Equal(t, 1, stats.MissingPrincipals)
	assert.Equal(t, 1, stats.DistinctTenants)
}

// TestFirstFactorLoginNormalization_CombinedAccountAndCredential covers the
// intersection where password verification fails with an account/backend error;
// the external response remains the canonical normalized failure.
func TestFirstFactorLoginNormalization_CombinedAccountAndCredential(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	guard := boundaryTestGuard(nil)

	mock.UserProviderMock.EXPECT().
		GetDetails(gomock.Eq("bob")).
		Return(&authentication.UserDetails{Username: "bob"}, nil)

	mock.StorageMock.EXPECT().
		LoadBannedIP(gomock.Eq(mock.Ctx), gomock.Eq(model.NewIP(mock.Ctx.RemoteIP()))).Return(nil, nil)
	mock.StorageMock.EXPECT().
		LoadBannedUser(gomock.Eq(mock.Ctx), gomock.Eq("bob")).Return(nil, nil)

	mock.UserProviderMock.EXPECT().
		CheckUserPassword(gomock.Eq("bob"), gomock.Eq("pw")).
		Return(false, errors.New("account backend password verification failed"))

	mock.StorageMock.EXPECT().
		AppendAuthenticationLog(mock.Ctx, gomock.Any()).Return(nil)

	mock.Ctx.Request.SetBodyString(`{"username":"bob","password":"pw"}`)

	FirstFactorPasswordPOSTWithLoginSecurity(nil, guard)(mock.Ctx)

	assertCanonicalLoginFailure(t, mock)
}

// TestFirstFactorLoginEnumeration_DetectorFiresThroughHandler drives a sweep of
// distinct unknown accounts through the real handler with one shared guard and
// asserts the detection sink receives an enumeration event.
func TestFirstFactorLoginEnumeration_DetectorFiresThroughHandler(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	var events []loginsec.Event

	guard := boundaryTestGuard(func(event loginsec.Event) { events = append(events, event) })

	mock.UserProviderMock.EXPECT().
		GetDetails(gomock.Any()).
		Return(nil, authentication.ErrUserNotFound).AnyTimes()

	mock.StorageMock.EXPECT().
		LoadBannedIP(gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()
	mock.StorageMock.EXPECT().
		AppendAuthenticationLog(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	handler := FirstFactorPasswordPOSTWithLoginSecurity(nil, guard)

	for i := 0; i < 12; i++ {
		mock.Ctx.Request.SetBodyString(fmt.Sprintf(`{"username":"enumerated-%d","password":"x"}`, i))
		handler(mock.Ctx)

		assertCanonicalLoginFailure(t, mock)
	}

	require.NotEmpty(t, events, "enumeration detector must emit events for a distinct-account sweep")

	var kinds []loginsec.EventKind

	for _, event := range events {
		kinds = append(kinds, event.Kind)
		assert.Equal(t, mock.Ctx.RemoteIP().String(), event.RemoteIP)
	}

	assert.Contains(t, kinds, loginsec.EventUsernameSweep)
}

// TestLoginRouteDelayer_SettlesToTableTarget verifies the table-driven delayer
// computes the wait from the same DelayTarget column used by the guard template.
func TestLoginRouteDelayer_SettlesToTableTarget(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	table := loginsec.DefaultRouteTable()
	policy := table.MustLookup(loginsec.LoginRouteMethod, loginsec.LoginRoutePath)

	mock.Ctx.Request.SetRequestURI("http://login.example.com" + loginsec.LoginRoutePath)

	var recordedWait time.Duration

	fixedNow := time.Unix(1_700_000_000, 0)
	gate := loginsec.NewDelayGateWith(
		func() time.Time { return fixedNow },
		func(d time.Duration) { recordedWait = d },
	)

	delayer := &loginRouteDelayer{table: table, gate: gate, record: false}

	started := fixedNow.Add(-5 * time.Millisecond)
	successful := false
	delayer.Delay(mock.Ctx, started, &successful)

	assert.Equal(t, policy.DelayTarget-5*time.Millisecond, recordedWait)
}

// TestNewLoginRouteDelayer_RealGateSmoke ensures the production constructor
// wires a working real gate against a shortened target table.
func TestNewLoginRouteDelayer_RealGateSmoke(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	table := loginsec.NewRouteTable(loginsec.RoutePolicy{
		Method:      loginsec.LoginRouteMethod,
		Path:        loginsec.LoginRoutePath,
		Name:        "smoke",
		Template:    loginsec.CanonicalFailureTemplate(),
		DelayTarget: time.Millisecond,
	})

	mock.Ctx.Request.SetRequestURI("http://login.example.com" + loginsec.LoginRoutePath)

	delayer := NewLoginRouteDelayer(table)
	successful := false

	start := time.Now()
	delayer.Delay(mock.Ctx, start, &successful)

	assert.GreaterOrEqual(t, time.Since(start), time.Millisecond-500*time.Microsecond)
}

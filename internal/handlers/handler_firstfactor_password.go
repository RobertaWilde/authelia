// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"strings"
	"time"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/loginsec"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/regulation"
	"github.com/authelia/authelia/v4/internal/session"
)

// FirstFactorPasswordPOST is the handler performing the first factor authn with a password.
//
//nolint:gocyclo // TODO: Consider refactoring time permitting.
func FirstFactorPasswordPOST(delayer middlewares.Delayer) middlewares.RequestHandler {
	return FirstFactorPasswordPOSTWithLoginSecurity(delayer, loginsec.DefaultGuard())
}

// FirstFactorPasswordPOSTWithLoginSecurity is the first-factor password handler
// wired to a loginsec.Guard which provides the path -> response template -> delay
// target normalization table and enumeration detection. The delayer is expected
// to be the table-driven login route delayer in production wiring.
//
//nolint:gocyclo // TODO: Consider refactoring time permitting.
func FirstFactorPasswordPOSTWithLoginSecurity(delayer middlewares.Delayer, guard *loginsec.Guard) middlewares.RequestHandler {
	if guard == nil {
		guard = loginsec.DefaultGuard()
	}

	return func(ctx *middlewares.AutheliaCtx) {
		var successful bool

		requestTime := time.Now()

		if delayer != nil {
			defer delayer.Delay(ctx, requestTime, &successful)
		}

		bodyJSON := bodyFirstFactorRequest{}

		var (
			details  *authentication.UserDetails
			extended *authentication.UserDetailsExtended
			err      error
		)
		if err = ctx.ParseBody(&bodyJSON); err != nil {
			guard.WriteFailure(ctx)

			ctx.GetLogger().WithError(err).Errorf(logFmtErrParseRequestBody, regulation.AuthType1FA)

			return
		}

		tenant := strings.TrimSpace(bodyJSON.Tenant)

		observeLoginOutcome := func(outcome loginsec.Outcome) {
			guard.Observe(loginsec.Record{
				RemoteIP: ctx.RemoteIP().String(),
				Tenant:   tenant,
				Username: bodyJSON.Username,
				Outcome:  outcome,
			})
		}

		if !guard.TenantExists(ctx, tenant) {
			// Equalize the credential-verification cost before rejecting the tenant.
			guard.EqualizePasswordCost(bodyJSON.Password)

			doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(regulation.BanTypeUnknown, "", nil), regulation.AuthType1FA, nil)

			ctx.GetLogger().Warnf("Login attempt rejected because tenant scope '%s' does not exist for username input '%s'", tenant, bodyJSON.Username)

			guard.WriteFailure(ctx)
			observeLoginOutcome(loginsec.OutcomeUnknownTenant)

			return
		}

		if details, extended, err = getFirstFactorUserDetails(ctx, bodyJSON.Username); err != nil || details == nil {
			// Run the equal-cost dummy verification so the unknown-account path
			// spends the same bcrypt work as the existing-account wrong-password path.
			guard.EqualizePasswordCost(bodyJSON.Password)

			doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(regulation.BanTypeUnknown, "", nil), regulation.AuthType1FA, err)

			ctx.GetLogger().WithError(err).Errorf("Error occurred getting details for user with username input '%s' which usually indicates they do not exist", bodyJSON.Username)

			guard.WriteFailure(ctx)
			observeLoginOutcome(loginsec.OutcomeUnknownAccount)

			return
		}

		if ban, _, expires, err := ctx.Providers.Regulator.BanCheck(ctx, details.Username); err != nil {
			if errors.Is(err, regulation.ErrUserIsBanned) {
				// A banned account is rejected before credential verification; perform
				// the equal-cost dummy check to remove the timing distinction.
				guard.EqualizePasswordCost(bodyJSON.Password)

				doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(ban, details.Username, expires), regulation.AuthType1FA, nil)

				guard.WriteFailure(ctx)
				observeLoginOutcome(loginsec.OutcomeAccountLocked)

				return
			}

			ctx.GetLogger().WithError(err).Errorf(logFmtErrRegulationFail, regulation.AuthType1FA, details.Username)

			guard.WriteFailure(ctx)

			return
		}

		var changeRequired bool

		userPasswordOk, err := ctx.Providers.UserProvider.CheckUserPassword(details.Username, bodyJSON.Password)

		switch {
		case err == nil:
			break
		case errors.Is(err, authentication.ErrPasswordChangeRequired) && !ctx.Configuration.AuthenticationBackend.PasswordChange.Disable:
			userPasswordOk, changeRequired = true, true
		default:
			if isRegulatorSkippedErr(err) {
				ctx.GetLogger().WithError(err).Errorf("Unsuccessful %s authentication attempt by user '%s'", regulation.AuthType1FA, details.Username)
			} else {
				doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(regulation.BanTypeNone, details.Username, nil), regulation.AuthType1FA, err)
			}

			// A password verification error can co-occur with an account/backend
			// fault; classify it as the combined boundary but always emit the
			// same normalized response.
			guard.WriteFailure(ctx)
			observeLoginOutcome(loginsec.OutcomeCombinedAccountAndCredential)

			return
		}

		if !userPasswordOk {
			doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(regulation.BanTypeNone, details.Username, nil), regulation.AuthType1FA, nil)

			guard.WriteFailure(ctx)
			observeLoginOutcome(loginsec.OutcomeBadCredentials)

			return
		}

		doMarkAuthenticationAttempt(ctx, true, regulation.NewBan(regulation.BanTypeNone, details.Username, nil), regulation.AuthType1FA, nil)

		var provider session.Strategy

		if provider, err = ctx.GetSessionProvider(); err != nil {
			ctx.GetLogger().WithError(err).Error("Failed to get session provider during 1FA attempt")

			guard.WriteFailure(ctx)

			return
		}

		if err = provider.Destroy(ctx); err != nil {
			ctx.GetLogger().WithError(err).Trace("Failed to destroy session during 1FA attempt")
		}

		if err = provider.Regenerate(ctx); err != nil {
			ctx.GetLogger().WithError(err).Errorf(logFmtErrSessionRegenerate, regulation.AuthType1FA, details.Username)

			guard.WriteFailure(ctx)

			return
		}

		keepMeLoggedIn := !provider.GetConfig().DisableRememberMe && bodyJSON.KeepMeLoggedIn != nil && *bodyJSON.KeepMeLoggedIn

		ctx.GetLogger().Tracef(logFmtTraceProfileDetails, details.Username, details.Groups, details.Emails)

		if !changeRequired {
			if changeRequired, err = isPasswordChangeRequiredDetails(ctx, extended); err != nil {
				ctx.GetLogger().WithError(err).WithFields(map[string]any{"username": details.Username}).
					Error("Error occurred determining if a password change is required")

				guard.WriteFailure(ctx)

				return
			}
		}

		if changeRequired {
			userSession := setPasswordChangeRequiredSession(ctx, provider, details.Username)

			if err = provider.Save(ctx, &userSession); err != nil {
				ctx.GetLogger().WithError(err).Errorf(logFmtErrSessionSave, "password change required", regulation.AuthType1FA, logFmtActionAuthentication, details.Username)

				guard.WriteFailure(ctx)

				return
			}

			successful = true

			ctx.ReplyOK()

			return
		}

		userSession := provider.New(details.Username)

		userSession.SetOneFactorPassword(ctx.GetClock().Now(), keepMeLoggedIn)

		if ctx.Configuration.AuthenticationBackend.RefreshInterval.Update() {
			userSession.RefreshTTL = ctx.GetClock().Now().Add(ctx.Configuration.AuthenticationBackend.RefreshInterval.Value())
		}

		if err = provider.Save(ctx, &userSession); err != nil {
			ctx.GetLogger().WithError(err).Errorf(logFmtErrSessionSave, "updated profile", regulation.AuthType1FA, logFmtActionAuthentication, details.Username)

			guard.WriteFailure(ctx)

			return
		}

		successful = true

		if len(bodyJSON.Flow) > 0 {
			handleFlowResponse(ctx, &userSession, details, bodyJSON.FlowID, bodyJSON.Flow, bodyJSON.SubFlow, bodyJSON.UserCode)
		} else {
			Handle1FAResponse(ctx, bodyJSON.TargetURL, bodyJSON.RequestMethod, userSession.Username, details.Groups)
		}
	}
}

// FirstFactorReauthenticatePOST is a specialized handler which checks the currently logged in users current password
// and updates their last authenticated time.
func FirstFactorReauthenticatePOST(delayer middlewares.Delayer) middlewares.RequestHandler {
	return func(ctx *middlewares.AutheliaCtx) {
		var successful bool

		requestTime := time.Now()

		if delayer != nil {
			defer delayer.Delay(ctx, requestTime, &successful)
		}

		bodyJSON := bodyFirstFactorReauthenticateRequest{}

		var err error
		if err = ctx.ParseBody(&bodyJSON); err != nil {
			ctx.Logger.WithError(err).Errorf(logFmtErrParseRequestBody, regulation.AuthType1FA)

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		var (
			provider    session.Strategy
			userSession session.UserSession
		)

		if provider, err = ctx.GetSessionProvider(); err != nil {
			ctx.Logger.WithError(err).Error("Failed to get session provider during 1FA attempt")

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		var current *session.UserSession

		if current, err = provider.Get(ctx); err != nil {
			ctx.Logger.WithError(err).Errorf("Error occurred attempting to load session.")

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		userSession = *current

		var (
			ban     regulation.BanType
			value   string
			expires *time.Time
		)

		if ban, value, expires, err = ctx.Providers.Regulator.BanCheck(ctx, userSession.Username); err != nil {
			if errors.Is(err, regulation.ErrUserIsBanned) {
				doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(ban, value, expires), regulation.AuthType1FA, nil)

				respondUnauthorized(ctx, messageAuthenticationFailed)

				return
			}

			ctx.Logger.WithError(err).Errorf(logFmtErrRegulationFail, regulation.AuthType1FA, userSession.Username)

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		userPasswordOk, err := ctx.Providers.UserProvider.CheckUserPassword(userSession.Username, bodyJSON.Password)
		if err != nil {
			doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(regulation.BanTypeNone, userSession.Username, nil), regulation.AuthType1FA, err)

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		if !userPasswordOk {
			doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(regulation.BanTypeNone, userSession.Username, nil), regulation.AuthType1FA, nil)

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		doMarkAuthenticationAttempt(ctx, true, regulation.NewBan(regulation.BanTypeNone, userSession.Username, nil), regulation.AuthType1FA, nil)

		if err = ctx.RegenerateSession(); err != nil {
			ctx.Logger.WithError(err).Errorf(logFmtErrSessionRegenerate, regulation.AuthType1FA, userSession.Username)

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		var (
			details *authentication.UserDetails
		)

		if details, err = ctx.Providers.UserProvider.GetDetails(userSession.Username); err != nil {
			ctx.Logger.WithError(err).Errorf(logFmtErrObtainProfileDetails, regulation.AuthType1FA, userSession.Username)

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		ctx.Logger.Tracef(logFmtTraceProfileDetails, userSession.Username, details.Groups, details.Emails)

		userSession.SetOneFactorReauthenticate(ctx.GetClock().Now())

		if ctx.Configuration.AuthenticationBackend.RefreshInterval.Update() {
			userSession.RefreshTTL = ctx.GetClock().Now().Add(ctx.Configuration.AuthenticationBackend.RefreshInterval.Value())
		}

		if err = ctx.SaveSession(&userSession); err != nil {
			ctx.Logger.WithError(err).Errorf(logFmtErrSessionSave, "updated profile", regulation.AuthType1FA, logFmtActionAuthentication, userSession.Username)

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		successful = true

		if len(bodyJSON.Flow) > 0 {
			handleFlowResponse(ctx, &userSession, details, bodyJSON.FlowID, bodyJSON.Flow, bodyJSON.SubFlow, bodyJSON.UserCode)
		} else {
			Handle1FAResponse(ctx, bodyJSON.TargetURL, bodyJSON.RequestMethod, userSession.Username, details.Groups)
		}
	}
}

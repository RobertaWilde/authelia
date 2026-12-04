// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/stepup"
	"github.com/authelia/authelia/v4/internal/stepup/compat"
)

// BodyGETUserSessionStepUp is the response body of the step-up status endpoint.
type BodyGETUserSessionStepUp struct {
	// State is the current step-up state of the session.
	State string `json:"state"`
	// BaseStrength is the strength established by the underlying login.
	BaseStrength string `json:"base_strength"`
	// Strength is the monotonic high-water authenticated strength.
	Strength string `json:"strength"`
	// EffectiveStrength is the strength currently governing decisions.
	EffectiveStrength string `json:"effective_strength"`
	// CoveredOperations is the valid set of operations covered by upgrades.
	CoveredOperations []string `json:"covered_operations"`
	// PendingChallenge is the outstanding single-flight challenge, if any.
	PendingChallenge *stepup.Challenge `json:"pending_challenge,omitempty"`
	// Operation is the optionally evaluated operation key.
	Operation string `json:"operation,omitempty"`
	// Decision is the evaluation result for Operation when provided.
	Decision *stepup.Decision `json:"decision,omitempty"`
}

// UserSessionStepUpGET returns the sensitivity step-up state of the current
// session. When an "operation" query parameter is supplied it also evaluates
// that operation read-only (it does not create a challenge); clients use the
// 403 payload of a guarded route or the challenge flow to trigger an upgrade.
func UserSessionStepUpGET(ctx *middlewares.AutheliaCtx) {
	userSession, err := ctx.GetSession()
	if err != nil {
		ctx.GetLogger().WithError(err).Errorf("Error occurred retrieving the user session step-up state: %s", errStrUserSessionData)

		ctx.SetJSONError(messageOperationFailed)
		ctx.SetStatusCode(fasthttp.StatusForbidden)

		return
	}

	if userSession.IsAnonymous() {
		ctx.GetLogger().WithError(errUserAnonymous).Error("Error occurred retrieving the user session step-up state")

		ctx.SetJSONError(messageOperationFailed)
		ctx.SetStatusCode(fasthttp.StatusForbidden)

		return
	}

	manager := ctx.Providers.StepUp
	if manager == nil {
		ctx.GetLogger().Error("The step-up state machine provider is not configured")

		ctx.SetJSONError(messageOperationFailed)
		ctx.SetStatusCode(fasthttp.StatusInternalServerError)

		return
	}

	now := ctx.GetClock().Now()
	remoteIP := ctx.RemoteIP().String()

	if _, err = compat.BindUserSession(manager, userSession, ctx.Configuration.WebAuthn.EnablePasskey2FA, now, remoteIP); err != nil {
		ctx.GetLogger().WithError(err).Error("Error binding the user session to the step-up state machine")

		ctx.SetJSONError(messageOperationFailed)
		ctx.SetStatusCode(fasthttp.StatusForbidden)

		return
	}

	body := BodyGETUserSessionStepUp{
		CoveredOperations: manager.Coverage().ValidOperations(userSession.PublicID, now),
	}

	if record, ok := manager.Strengths().Get(userSession.PublicID); ok {
		body.Strength = record.Strength.String()
	}

	base := compat.StrengthFromAuthenticationLevel(userSession.AuthenticationLevel(ctx.Configuration.WebAuthn.EnablePasskey2FA))
	body.BaseStrength = base.String()

	if sessionRecord, ok := manager.Sessions().Get(userSession.PublicID); ok {
		body.BaseStrength = sessionRecord.BaseStrength.String()
	}

	effective, _, state := manager.EffectiveStrength(userSession.PublicID, now)
	body.EffectiveStrength = effective.String()
	body.State = state.String()

	operation := string(ctx.QueryArgs().Peek("operation"))
	if operation != "" {
		body.Operation = operation
		decision := manager.Evaluate(stepup.DecisionRequest{
			SessionID: userSession.PublicID,
			Operation: operation,
			Now:       now,
			RemoteIP:  remoteIP,
		})
		body.Decision = &decision

		if challenge := manager.PendingChallenge(userSession.PublicID, operation, now); challenge != nil {
			body.PendingChallenge = challenge
		}
	}

	if err = ctx.ReplyJSON(middlewares.OKResponse{Status: "OK", Data: body}, fasthttp.StatusOK); err != nil {
		ctx.GetLogger().WithError(err).Errorf("Error occurred encoding the user session step-up state response: %s", errStrRespBody)

		ctx.SetJSONError(messageOperationFailed)
		ctx.SetStatusCode(fasthttp.StatusForbidden)
	}
}

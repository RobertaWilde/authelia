// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package middlewares

import (
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/stepup"
	"github.com/authelia/authelia/v4/internal/stepup/compat"
)

// StepUpForbiddenResponse is the JSON payload returned by the step-up
// authorization middleware when an operation is not reachable at the
// session's current authenticated strength. It mirrors the shape of
// ElevatedForbiddenResponse used by the existing elevation flow and adds the
// operation-specific strength and challenge details.
type StepUpForbiddenResponse struct {
	// FirstFactor is true when the request has no usable primary session.
	FirstFactor bool `json:"first_factor,omitempty"`
	// Elevation is true when a step-up/elevation is required.
	Elevation bool `json:"elevation"`
	// StepUp is true for the sensitivity-driven state machine outcome.
	StepUp bool `json:"step_up"`
	// Operation is the operation key that was evaluated.
	Operation string `json:"operation,omitempty"`
	// RequiredStrength is the minimum strength tier the operation requires.
	RequiredStrength string `json:"required_strength,omitempty"`
	// CurrentStrength is the effective strength the session currently holds.
	CurrentStrength string `json:"current_strength,omitempty"`
	// ChallengeID is the single-flight challenge the client completes to
	// upgrade the session.
	ChallengeID string `json:"challenge_id,omitempty"`
	// ChallengeExpiresAt is the unix timestamp at which the challenge expires.
	ChallengeExpiresAt int64 `json:"challenge_expires_at,omitempty"`
}

// RequireStepUp returns a middleware factory that guards next with the
// sensitivity-driven step-up state machine for the given operation key. The
// current Authelia session is bound/synced into the manager using its public
// identifier and authentication level, so every upgrade result stays bound to
// the session. When manager is nil the shared Providers.StepUp manager is
// used.
//
// On DecisionAllow the next handler runs. On DecisionStepUp the client receives
// HTTP 403 with a StepUpForbiddenResponse carrying the coalesced challenge;
// the existing re-authentication/elevation flows feed
// Manager.CompleteUpgrade/GrantUpgrade and the next request re-evaluates.
func RequireStepUp(manager *stepup.Manager, operation string) func(RequestHandler) RequestHandler {
	return func(next RequestHandler) RequestHandler {
		return func(ctx *AutheliaCtx) {
			stepUpAuthorize(ctx, manager, operation, next)
		}
	}
}

// RequireStepUpOperation is the route-builder friendly form which resolves the
// shared manager from the context providers.
func RequireStepUpOperation(operation string) func(RequestHandler) RequestHandler {
	return func(next RequestHandler) RequestHandler {
		return func(ctx *AutheliaCtx) {
			stepUpAuthorize(ctx, ctx.Providers.StepUp, operation, next)
		}
	}
}

func stepUpAuthorize(ctx *AutheliaCtx, manager *stepup.Manager, operation string, next RequestHandler) {
	if manager == nil {
		ctx.Logger.Error("Step-up authorization invoked without a configured step-up manager")

		ctx.ReplyForbidden()

		return
	}

	userSession, err := ctx.GetSession()
	if err != nil {
		ctx.Logger.WithError(err).Error("Error occurred looking up the session during a step-up authorization check")

		replyStepUpForbidden(ctx, StepUpForbiddenResponse{FirstFactor: true})

		return
	}

	if userSession.IsAnonymous() {
		ctx.Logger.Warnf("An anonymous user attempted to access the step-up protected operation %q", operation)

		replyStepUpForbidden(ctx, StepUpForbiddenResponse{FirstFactor: true})

		return
	}

	now := ctx.GetClock().Now()
	remoteIP := ctx.RemoteIP().String()

	if _, err = compat.BindUserSession(manager, userSession, ctx.Configuration.WebAuthn.EnablePasskey2FA, now, remoteIP); err != nil {
		ctx.Logger.WithError(err).WithField("operation", operation).Error("Error binding the session to the step-up state machine")

		ctx.ReplyForbidden()

		return
	}

	decision := manager.Decide(stepup.DecisionRequest{
		SessionID: userSession.PublicID,
		Operation: operation,
		Now:       now,
		RemoteIP:  remoteIP,
	})

	switch decision.Status {
	case stepup.DecisionAllow:
		ctx.Logger.WithFields(map[string]any{
			"user":      userSession.Username,
			"operation": operation,
			"strength":  decision.Current.String(),
		}).Trace("Step-up authorization allowed the operation")

		next(ctx)

	case stepup.DecisionStepUp:
		payload := stepUpPayload(operation, decision)

		ctx.Logger.WithFields(map[string]any{
			"user":      userSession.Username,
			"operation": operation,
			"required":  decision.Required.String(),
			"current":   decision.Current.String(),
		}).Info("Step-up authorization requires an upgraded authentication strength")

		replyStepUpForbidden(ctx, payload)

	case stepup.DecisionUnauthenticated:
		replyStepUpForbidden(ctx, StepUpForbiddenResponse{FirstFactor: true, Operation: operation})

	default:
		ctx.Logger.WithFields(map[string]any{
			"user":      userSession.Username,
			"operation": operation,
			"reason":    decision.Reason,
		}).Warn("Step-up authorization denied the operation")

		replyStepUpForbidden(ctx, stepUpPayload(operation, decision))
	}
}

func stepUpPayload(operation string, decision stepup.Decision) StepUpForbiddenResponse {
	payload := StepUpForbiddenResponse{
		Elevation:        true,
		StepUp:           true,
		Operation:        operation,
		RequiredStrength: decision.Required.String(),
		CurrentStrength:  decision.Current.String(),
	}

	if decision.Challenge != nil {
		payload.ChallengeID = decision.Challenge.ID
		payload.ChallengeExpiresAt = decision.Challenge.ExpiresAt.Unix()
	}

	return payload
}

func replyStepUpForbidden(ctx *AutheliaCtx, data StepUpForbiddenResponse) {
	if err := ctx.ReplyJSON(OKResponse{Status: "KO", Data: data}, fasthttp.StatusForbidden); err != nil {
		ctx.Logger.WithError(err).Error("Error occurred encoding the step-up forbidden response")
	}
}

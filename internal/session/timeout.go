// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"fmt"
	"time"
)

// TimeoutReason values describe which limit caused, or will cause, a session to expire.
const (
	TimeoutReasonNone                = "none"
	TimeoutReasonIdle                = "idle"
	TimeoutReasonAbsolute            = "absolute"
	TimeoutReasonAnonymousExpiration = "anonymous_expiration"
	TimeoutReasonUnavailable         = "unavailable"
)

// SessionTimeout is the explainable result of evaluating the idle and absolute timeouts of a session. IdleTimeout and
// AbsoluteTimeout are the configured limits which currently apply to the session. IdleExpires and AbsoluteExpires are
// the instants those limits are reached, and Expires is the next instant the session becomes invalid. A TimedOut value
// is true when the session has already reached one of the limits.
type SessionTimeout struct {
	Reason          string        `json:"reason"`
	TimedOut        bool          `json:"timed_out"`
	IdleTimeout     time.Duration `json:"idle_timeout"`
	IdleExpires     time.Time     `json:"idle_expires_at,omitempty"`
	AbsoluteTimeout time.Duration `json:"absolute_timeout"`
	AbsoluteExpires time.Time     `json:"absolute_expires_at,omitempty"`
	Expires         time.Time     `json:"expires_at,omitempty"`
	Remaining       time.Duration `json:"remaining"`
	Explanation     string        `json:"explanation"`
}

// String returns a human readable explanation of the timeout decision.
func (t SessionTimeout) String() (explanation string) {
	if t.Explanation != "" {
		return t.Explanation
	}

	return "session timeout could not be determined"
}

func (p *DefaultStrategy) evaluateTimeout(session *UserSession, ttl time.Duration) (result SessionTimeout) {
	if session == nil {
		result.Reason = TimeoutReasonNone
		result.Explanation = "the request has no session"

		return result
	}

	now := p.clock.Now()

	var (
		idle, idleOK = p.getInactivity(*session)
		absolute     = p.getAbsolute(*session)
	)

	if idleOK {
		result.IdleTimeout = idle
	}

	if absolute > 0 {
		result.AbsoluteTimeout = absolute
	}

	absoluteDeadline := p.getAbsoluteDeadline(*session, now)
	if !absoluteDeadline.IsZero() {
		result.AbsoluteExpires = absoluteDeadline.UTC()
	}

	if idleOK {
		switch {
		case ttl > 0:
			result.IdleExpires = now.Add(ttl).UTC()
		case session.LastActivity > 0:
			result.IdleExpires = time.Unix(session.LastActivity, 0).Add(idle).UTC()
		default:
			result.IdleExpires = now.Add(idle).UTC()
		}

		if !absoluteDeadline.IsZero() && result.IdleExpires.After(absoluteDeadline) {
			result.IdleExpires = absoluteDeadline.UTC()
		}
	}

	switch {
	case !absoluteDeadline.IsZero() && !now.Before(absoluteDeadline):
		result.Reason = TimeoutReasonAbsolute
		result.TimedOut = true
		result.Expires = absoluteDeadline.UTC()
		result.Remaining = 0
	case ttl > 0:
		result.Expires = now.Add(ttl).UTC()
		result.Remaining = ttl

		if !absoluteDeadline.IsZero() && result.Expires.After(absoluteDeadline) {
			result.Expires = absoluteDeadline.UTC()
			result.Remaining = absoluteDeadline.Sub(now)
		}

		switch {
		case idleOK && (!absoluteDeadline.IsZero() && result.Expires.Before(absoluteDeadline) || absoluteDeadline.IsZero()):
			result.Reason = TimeoutReasonIdle
		default:
			result.Reason = TimeoutReasonAbsolute
		}
	case !absoluteDeadline.IsZero():
		result.Reason = TimeoutReasonAbsolute
		result.Expires = absoluteDeadline.UTC()
		result.Remaining = absoluteDeadline.Sub(now)
	default:
		result.Reason = TimeoutReasonNone
	}

	switch {
	case result.Reason == TimeoutReasonNone:
		result.Explanation = "session is valid and has no idle or absolute timeout"
	case result.TimedOut:
		result.Explanation = fmt.Sprintf("session has exceeded the %s timeout which expired at %s", result.Reason, formatTimeoutTime(result.Expires))
	case session.IsAnonymous():
		result.Reason = TimeoutReasonAnonymousExpiration
		result.Explanation = fmt.Sprintf("anonymized session expires at %s (%s remaining) by the %s timeout", formatTimeoutTime(result.Expires), result.Remaining, result.Reason)
	default:
		result.Explanation = explainTimeout(result)
	}

	return result
}

func explainTimeout(result SessionTimeout) (explanation string) {
	explanation = fmt.Sprintf("session is valid; next timeout is %s at %s (%s remaining)", result.Reason, formatTimeoutTime(result.Expires), result.Remaining)

	if result.IdleTimeout > 0 {
		explanation += fmt.Sprintf("; idle timeout is %s at %s", result.IdleTimeout, formatTimeoutTime(result.IdleExpires))
	} else {
		explanation += "; idle timeout is disabled"
	}

	if result.AbsoluteTimeout > 0 {
		explanation += fmt.Sprintf("; absolute timeout is %s at %s", result.AbsoluteTimeout, formatTimeoutTime(result.AbsoluteExpires))
	} else {
		explanation += "; absolute timeout is disabled"
	}

	return explanation
}

func formatTimeoutTime(value time.Time) string {
	if value.IsZero() {
		return "never"
	}

	return value.UTC().Format(time.RFC3339)
}

// GetTimeout returns the explainable idle and absolute timeout decision for the session of the request. It does not
// record activity, so asking for the decision never renews the idle timeout.
func (p *DefaultStrategy) GetTimeout(ctx Context) (timeout SessionTimeout, err error) {
	if ctx.IsAuthzEndpointRequest() {
		return p.authz.GetTimeout(ctx)
	}

	_, session, record, err := p.load(ctx, false, false)
	if err != nil {
		return SessionTimeout{}, err
	}

	var ttl time.Duration

	if record != nil {
		ttl = record.GetSessionTTL()
	}

	return p.evaluateTimeout(session, ttl), nil
}

// GetTimeout returns the explainable idle and absolute timeout decision for the session the authz cookie of the
// request is linked to. It does not record activity.
func (a *DefaultAuthzStrategy) GetTimeout(ctx Context) (timeout SessionTimeout, err error) {
	if !ctx.IsAuthzEndpointRequest() {
		session := a.base.NewDefault()

		return a.base.evaluateTimeout(&session, 0), nil
	}

	_, _, session, record, err := a.resolveRecord(ctx, false)
	if err != nil {
		return SessionTimeout{}, err
	}

	var ttl time.Duration

	if record != nil {
		ttl = record.GetSessionTTL()
	}

	if session == nil {
		session = new(UserSession)
	}

	return a.base.evaluateTimeout(session, ttl), nil
}

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import "time"

func (p *DefaultStrategy) getExpiration(userSession UserSession) (expiration time.Duration) {
	switch {
	case userSession.Username == "" && p.config.AnonymousExpiration > 0:
		return p.config.AnonymousExpiration
	case userSession.KeepMeLoggedIn && !p.config.DisableRememberMe:
		return p.config.RememberMe
	}

	return p.config.Expiration
}

// getAbsolute returns the duration of the absolute timeout which applies to the session. The explicitly configured
// absolute timeout takes precedence over the legacy expiration and remember_me options, which remain the fallback so
// existing configuration retains its meaning. A zero duration means there is no absolute timeout.
func (p *DefaultStrategy) getAbsolute(userSession UserSession) (absolute time.Duration) {
	if p.config.Absolute > 0 {
		return p.config.Absolute
	}

	return p.getExpiration(userSession)
}

// getAbsoluteDeadline returns the instant the session must be destroyed regardless of activity. The first save of a
// session establishes this deadline and every later save or activity renewal preserves it, so renewing a session can
// never move the absolute deadline. Reauthentication clears the expiry, which is the only operation allowed to
// establish a new absolute window.
func (p *DefaultStrategy) getAbsoluteDeadline(userSession UserSession, now time.Time) (deadline time.Time) {
	absolute := p.getAbsolute(userSession)
	if absolute <= 0 {
		return time.Time{}
	}

	if userSession.Expires > 0 {
		return time.Unix(userSession.Expires, 0)
	}

	return now.Add(absolute)
}

func (p *DefaultStrategy) isAbsoluteExpired(userSession UserSession, now time.Time) (expired bool) {
	deadline := p.getAbsoluteDeadline(userSession, now)

	return !deadline.IsZero() && !now.Before(deadline)
}

func (p *DefaultStrategy) getExpiresAt(expiration time.Duration) (expires int64) {
	if expiration == 0 {
		return 0
	}

	return p.clock.Now().Add(expiration).Unix()
}

func (p *DefaultStrategy) getRemaining(session UserSession) (remaining time.Duration, ok bool) {
	deadline := p.getAbsoluteDeadline(session, p.clock.Now())
	if deadline.IsZero() {
		return 0, true
	}

	remaining = deadline.Sub(p.clock.Now())

	return remaining, remaining > 0
}

func (p *DefaultStrategy) getInactivity(session UserSession) (inactivity time.Duration, ok bool) {
	if session.IsAnonymous() {
		return 0, false
	}

	if p.config.Idle > 0 {
		return p.config.Idle, true
	}

	if p.config.Inactivity <= 0 || (session.KeepMeLoggedIn && !p.config.DisableRememberMe) {
		return 0, false
	}

	return p.config.Inactivity, true
}

func (p *DefaultStrategy) getRetention(session UserSession, remaining time.Duration) (retention time.Duration) {
	inactivity, ok := p.getInactivity(session)

	switch {
	case !ok:
		return remaining
	case remaining <= 0:
		return inactivity
	default:
		return min(inactivity, remaining)
	}
}

func (p *DefaultStrategy) getTouchInterval(inactivity time.Duration) (interval time.Duration) {
	if p.config.Absolute > 0 {
		inactivity = min(inactivity, p.config.Absolute)
	} else if p.config.Expiration > 0 {
		inactivity = min(inactivity, p.config.Expiration)
	}

	return min(max(inactivity/sessionTouchDivisor, time.Second), inactivity/2)
}

func (p *DefaultStrategy) touch(ctx Context, sid string, record Record, session *UserSession) {
	inactivity, ok := p.getInactivity(*session)
	if !ok || record.GetSessionTTL() <= 0 {
		return
	}

	if session.Expires == 0 && p.getAbsolute(*session) != 0 {
		return
	}

	remaining, ok := p.getRemaining(*session)
	if !ok {
		logContext(ctx).WithFields(map[string]any{
			"session_id": session.PublicID,
			"expires":    session.Expires,
			"reason":     TimeoutReasonAbsolute,
		}).Debug("Session cannot be renewed for activity as it has exceeded the absolute timeout")

		return
	}

	retention := p.getRetention(*session, remaining)

	if retention-record.GetSessionTTL() < p.getTouchInterval(inactivity) {
		session.LastActivity = p.clock.Now().Unix()

		return
	}

	if err := p.repository.Touch(ctx, p.issuer, sid, session.PublicID, session.Username, retention); err != nil {
		logContext(ctx).WithError(err).Error("Error occurred extending the session for activity")

		return
	}

	session.LastActivity = p.clock.Now().Unix()
}

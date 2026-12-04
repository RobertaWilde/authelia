// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package stepup

import "time"

// Clock provides the current time. It is injectable so expiry and renewal
// behavior can be tested deterministically.
type Clock interface {
	Now() time.Time
}

// SystemClock reads the wall clock.
type SystemClock struct{}

// Now returns the current UTC time.
func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}

// ClockFunc adapts a function to the Clock interface.
type ClockFunc func() time.Time

// Now invokes the wrapped function.
func (f ClockFunc) Now() time.Time {
	return f()
}

// MutableClock is a test clock whose time can be advanced explicitly.
type MutableClock struct {
	current time.Time
}

// NewMutableClock returns a MutableClock set to t.
func NewMutableClock(t time.Time) *MutableClock {
	return &MutableClock{current: t.UTC()}
}

// Now returns the clock's current time.
func (c *MutableClock) Now() time.Time {
	return c.current
}

// Advance moves the clock forward by d.
func (c *MutableClock) Advance(d time.Duration) {
	c.current = c.current.Add(d)
}

// Set sets the clock to t.
func (c *MutableClock) Set(t time.Time) {
	c.current = t.UTC()
}

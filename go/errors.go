// Package passgate provides reusable, framework-agnostic authentication for Go
// applications: Email+OTP login, WebAuthn passkeys, Device Bound Session
// Credentials (DBSC), short-lived cookies with idle & absolute expiration,
// session rotation, and user-verified passkey step-up.
package passgate

import "errors"

var (
	ErrInvalidConfig   = errors.New("passgate: invalid configuration")
	ErrInvalidInput    = errors.New("passgate: invalid input")
	ErrUnauthenticated = errors.New("passgate: unauthenticated")
	ErrForbidden       = errors.New("passgate: forbidden")
	ErrStepUpRequired  = errors.New("passgate: passkey step-up verification required")
	ErrNotFound        = errors.New("passgate: not found")
	ErrConflict        = errors.New("passgate: already exists")
	ErrRateLimited     = errors.New("passgate: too many requests")
	ErrCodeExpired     = errors.New("passgate: code expired")
	ErrInvalidCode     = errors.New("passgate: invalid code")
	ErrDBSCFailed      = errors.New("passgate: dbsc verification failed")
	ErrWebAuthn        = errors.New("passgate: webauthn verification failed")
)

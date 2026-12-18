// Package authgate provides reusable, framework-agnostic authentication for Go
// applications: Email+OTP login, WebAuthn passkeys, Device Bound Session
// Credentials (DBSC), short-lived cookies with idle & absolute expiration,
// session rotation, and user-verified passkey step-up.
package authgate

import "errors"

var (
	ErrInvalidConfig   = errors.New("authgate: invalid configuration")
	ErrInvalidInput    = errors.New("authgate: invalid input")
	ErrUnauthenticated = errors.New("authgate: unauthenticated")
	ErrForbidden       = errors.New("authgate: forbidden")
	ErrStepUpRequired  = errors.New("authgate: passkey step-up verification required")
	ErrNotFound        = errors.New("authgate: not found")
	ErrConflict        = errors.New("authgate: already exists")
	ErrRateLimited     = errors.New("authgate: too many requests")
	ErrCodeExpired     = errors.New("authgate: code expired")
	ErrInvalidCode     = errors.New("authgate: invalid code")
	ErrDBSCFailed      = errors.New("authgate: dbsc verification failed")
	ErrWebAuthn        = errors.New("authgate: webauthn verification failed")
)

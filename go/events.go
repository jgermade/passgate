package passgate

import "context"

// EventKind says what an Event tells of.
type EventKind string

const (
	// EventSignedIn: a sign-in finished and a session was started (SessionID,
	// Factors: the primary first, then the second factor if one was asked for; Bearer).
	EventSignedIn EventKind = "signed_in"
	// EventSignInFailed: a known user's sign-in was refused at Factor (a wrong
	// password or code). Attempts at accounts that do not exist are not reported.
	EventSignInFailed EventKind = "sign_in_failed"
	// EventSessionEnded: one of the user's sessions ended before its time (SessionID,
	// Reason). A session replaced by a new sign-in from the same browser, or traded
	// for a bearer one, is not reported.
	EventSessionEnded EventKind = "session_ended"
	// EventCredentialChanged: a credential was added, changed, removed or used up
	// (Credential, Change; CredentialID for a passkey or an API key).
	EventCredentialChanged EventKind = "credential_changed"
	// EventSteppedUp: the user proved themselves again with Factor (step-up) in the
	// session SessionID (the rotated one, which the step-up token is bound to).
	EventSteppedUp EventKind = "stepped_up"
)

// SessionEnd is why a session ended (EventSessionEnded).
type SessionEnd string

const (
	// SessionSignedOut: its own user signed out of it (RevokeSession, the bundled sign-out).
	SessionSignedOut SessionEnd = "signed_out"
	// SessionRevoked: revoked from elsewhere: the user's list of sessions, "everywhere
	// else", or every session at once (RevokeAllSessions, as when the application
	// disables someone).
	SessionRevoked SessionEnd = "revoked"
	// SessionDeviceProofFailed: a device-bound session (DBSC) whose device could not
	// prove its key, ended for safety.
	SessionDeviceProofFailed SessionEnd = "device_proof_failed"
)

// Credential names a credential (EventCredentialChanged).
type Credential string

const (
	CredentialPassword Credential = "password"
	CredentialTOTP     Credential = "totp"
	// CredentialRecoveryCode: a TOTP recovery code (used up when it signs someone in).
	CredentialRecoveryCode Credential = "recovery_code"
	CredentialPasskey      Credential = "passkey"
	// CredentialEmail: the account's email address (changed with a code to the new one).
	CredentialEmail Credential = "email"
	// CredentialAPIKey: an API key (Service.CreateAPIKey).
	CredentialAPIKey Credential = "api_key"
)

// CredentialChange is what happened to a credential (EventCredentialChanged).
type CredentialChange string

const (
	CredentialAdded   CredentialChange = "added"
	CredentialChanged CredentialChange = "changed"
	CredentialRemoved CredentialChange = "removed"
	// CredentialUsed: spent; a recovery code works once.
	CredentialUsed CredentialChange = "used"
)

// Event is something passgate did for a user, as the hook given to WithEventHook
// receives it. Kind says which fields are set. As JSON its kind is under "event",
// as the Rust crate's AuthEvent.
type Event struct {
	Kind         EventKind        `json:"event"`
	UserID       int64            `json:"user_id"`
	SessionID    string           `json:"session_id,omitempty"`
	Factors      []Factor         `json:"factors,omitempty"`
	Factor       Factor           `json:"factor,omitempty"`
	Bearer       bool             `json:"bearer,omitempty"`
	Reason       SessionEnd       `json:"reason,omitempty"`
	Credential   Credential       `json:"credential,omitempty"`
	Change       CredentialChange `json:"change,omitempty"`
	CredentialID int64            `json:"credential_id,omitempty"`
}

// WithEventHook tells the application what happens, as it happens: every Event
// (sign-ins, failed attempts, sessions ended, credentials changed, step-ups) goes
// to hook, inline, once the change is stored and before the call returns. An
// audit log, a "new sign-in" email or an alert are the application's to build on
// it. Keep it quick (hand slow work to a goroutine); it cannot fail the call.
func WithEventHook(hook func(ctx context.Context, event Event)) Option {
	return func(s *Service) {
		if hook != nil {
			s.hook = hook
		}
	}
}

func (s *Service) emit(ctx context.Context, e Event) {
	if s.hook != nil {
		s.hook(ctx, e)
	}
}

func (s *Service) credentialChanged(ctx context.Context, userID int64, c Credential, ch CredentialChange, credentialID int64) {
	s.emit(ctx, Event{Kind: EventCredentialChanged, UserID: userID, Credential: c, Change: ch, CredentialID: credentialID})
}

func (s *Service) signInFailed(ctx context.Context, userID int64, f Factor) {
	s.emit(ctx, Event{Kind: EventSignInFailed, UserID: userID, Factor: f})
}

func (s *Service) steppedUp(ctx context.Context, res *StepUpResult, f Factor) {
	s.emit(ctx, Event{Kind: EventSteppedUp, UserID: res.Session.UserID, SessionID: res.Session.ID, Factor: f})
}

// signIn starts the session a sign-in ends in, telling of it with the factors that made it.
func (s *Service) signIn(ctx context.Context, user *User, prevSessionToken string, factors ...Factor) (*StartedSession, error) {
	started, err := s.StartSession(ctx, user, prevSessionToken)
	if err != nil {
		return nil, err
	}
	s.emit(ctx, Event{Kind: EventSignedIn, UserID: user.ID, SessionID: started.Session.ID, Factors: factors, Bearer: started.Session.Bearer})
	return started, nil
}

// endSession revokes a session and tells why.
func (s *Service) endSession(ctx context.Context, sess *Session, reason SessionEnd) error {
	if sess == nil {
		return nil
	}
	err := s.dropSession(ctx, sess)
	if err == nil {
		s.emit(ctx, Event{Kind: EventSessionEnded, UserID: sess.UserID, SessionID: sess.ID, Reason: reason})
	}
	return err
}

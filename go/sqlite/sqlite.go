// Package sqlite provides a pure-Go SQLite implementation of passgate.Store
// backed by modernc.org/sqlite (no CGO required).
package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	passgate "github.com/jgermade/passgate/go"
)

// Store is a SQLite-backed passgate.Store with automatic migrations, WAL mode,
// and foreign-key cascades (deleting a session or user atomically removes any
// bound DBSC public key).
type Store struct {
	db *sql.DB
}

var migrations = []string{
	`CREATE TABLE users (
		id            INTEGER PRIMARY KEY,
		email         TEXT NOT NULL UNIQUE,
		webauthn_id   BLOB NOT NULL UNIQUE,
		disabled      INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL,
		last_login_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE passkeys (
		id            INTEGER PRIMARY KEY,
		user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		credential_id BLOB NOT NULL UNIQUE,
		name          TEXT NOT NULL,
		credential    BLOB NOT NULL,
		created_at    INTEGER NOT NULL,
		last_used_at  INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX passkeys_user ON passkeys(user_id);
	CREATE TABLE sessions (
		id                  TEXT PRIMARY KEY,
		token_hash          BLOB NOT NULL UNIQUE,
		user_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		csrf_token          TEXT NOT NULL,
		created_at          INTEGER NOT NULL,
		expires_at          INTEGER NOT NULL,
		idle_expires_at     INTEGER NOT NULL,
		absolute_expires_at INTEGER NOT NULL,
		dbsc_id             TEXT,
		dbsc_public_key     BLOB,
		dbsc_alg            TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX sessions_user ON sessions(user_id);
	CREATE UNIQUE INDEX sessions_dbsc_id ON sessions(dbsc_id) WHERE dbsc_id IS NOT NULL;`,
	`ALTER TABLE sessions ADD COLUMN prev_token_hash BLOB;
	ALTER TABLE sessions ADD COLUMN prev_token_expires_at INTEGER NOT NULL DEFAULT 0;
	CREATE INDEX sessions_prev_token ON sessions(prev_token_hash) WHERE prev_token_hash IS NOT NULL;`,
	`CREATE TABLE users_v3 (
		id                INTEGER PRIMARY KEY,
		email             TEXT NOT NULL DEFAULT '',
		username          TEXT NOT NULL DEFAULT '',
		webauthn_id       BLOB NOT NULL UNIQUE,
		disabled          INTEGER NOT NULL DEFAULT 0,
		created_at        INTEGER NOT NULL,
		last_login_at     INTEGER NOT NULL DEFAULT 0,
		email_verified_at INTEGER NOT NULL DEFAULT 0,
		password_hash     TEXT NOT NULL DEFAULT ''
	);
	INSERT INTO users_v3 (id, email, username, webauthn_id, disabled, created_at, last_login_at, email_verified_at, password_hash)
		SELECT id, email, '', webauthn_id, disabled, created_at, last_login_at,
		       CASE WHEN email != '' THEN created_at ELSE 0 END, ''
		FROM users;
	DROP TABLE users;
	ALTER TABLE users_v3 RENAME TO users;
	CREATE UNIQUE INDEX users_email ON users(email) WHERE email != '';
	CREATE UNIQUE INDEX users_username ON users(username) WHERE username != '';
	CREATE TABLE user_totp (
		user_id         INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
		secret_enc      BLOB NOT NULL,
		confirmed_at    INTEGER NOT NULL DEFAULT 0,
		last_step       INTEGER NOT NULL DEFAULT 0,
		recovery_hashes TEXT NOT NULL DEFAULT '[]'
	);`,
}

// Open opens (creating if needed) a SQLite database at path and runs migrations.
func Open(path string) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	return openDSN("file:" + path + "?" + q.Encode())
}

// OpenInMemory opens an isolated in-memory SQLite database (useful for tests).
func OpenInMemory() (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	s, err := openDSN("file::memory:?" + q.Encode())
	if err != nil {
		return nil, err
	}
	s.db.SetMaxOpenConns(1)
	return s, nil
}

func openDSN(dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	var version int
	if err := conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version >= len(migrations) {
		return nil
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`) }()
	for i := version; i < len(migrations); i++ {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE
}

func mapNotFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return passgate.ErrNotFound
	}
	return err
}

func fromUnix(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0)
}

func clampTime(t, limit time.Time) time.Time {
	if t.After(limit) {
		return limit
	}
	return t
}

func newWebAuthnID() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("passgate/sqlite: crypto/rand failed: " + err.Error())
	}
	return b
}

type scanner interface{ Scan(dest ...any) error }

const userSelectCols = `
	u.id, u.email, u.username, u.webauthn_id, u.disabled, u.created_at, u.last_login_at,
	u.email_verified_at, (u.password_hash != ''), COALESCE(t.confirmed_at > 0, 0) `

const userFrom = `
	FROM users u
	LEFT JOIN user_totp t ON t.user_id = u.id `

func scanUser(row scanner) (*passgate.User, error) {
	var u passgate.User
	var created, lastLogin int64
	if err := row.Scan(
		&u.ID, &u.Email, &u.Username, &u.WebAuthnID, &u.Disabled,
		&created, &lastLogin, &u.EmailVerifiedAt, &u.HasPassword, &u.TOTPEnabled,
	); err != nil {
		return nil, mapNotFound(err)
	}
	u.CreatedAt, u.LastLoginAt = fromUnix(created), fromUnix(lastLogin)
	return &u, nil
}

func scanTOTP(row scanner) (*passgate.TOTPRecord, error) {
	var rec passgate.TOTPRecord
	var recJSON string
	if err := row.Scan(&rec.UserID, &rec.SecretEnc, &rec.ConfirmedAt, &rec.LastStep, &recJSON); err != nil {
		return nil, mapNotFound(err)
	}
	_ = json.Unmarshal([]byte(recJSON), &rec.RecoveryHashes)
	return &rec, nil
}

const sessionUserSelect = `
	SELECT s.id, s.user_id, s.csrf_token, s.created_at, s.expires_at,
	       s.idle_expires_at, s.absolute_expires_at, s.dbsc_id, s.dbsc_public_key, s.dbsc_alg,
	       u.id, u.email, u.username, u.webauthn_id, u.disabled, u.created_at, u.last_login_at,
	       u.email_verified_at, (u.password_hash != ''), COALESCE(t.confirmed_at > 0, 0)
	FROM sessions s
	JOIN users u ON u.id = s.user_id
	LEFT JOIN user_totp t ON t.user_id = u.id `

func scanSessionUser(row scanner) (*passgate.Session, *passgate.User, error) {
	var sess passgate.Session
	var u passgate.User
	var sCreated, sExp, sIdle, sAbs, uCreated, uLogin int64
	var dbscID sql.NullString
	if err := row.Scan(
		&sess.ID, &sess.UserID, &sess.CSRFToken, &sCreated, &sExp,
		&sIdle, &sAbs, &dbscID, &sess.DBSCPublicKey, &sess.DBSCAlg,
		&u.ID, &u.Email, &u.Username, &u.WebAuthnID, &u.Disabled,
		&uCreated, &uLogin, &u.EmailVerifiedAt, &u.HasPassword, &u.TOTPEnabled,
	); err != nil {
		return nil, nil, mapNotFound(err)
	}
	sess.CreatedAt = fromUnix(sCreated)
	sess.ExpiresAt = fromUnix(sExp)
	sess.IdleExpiresAt = fromUnix(sIdle)
	sess.AbsoluteExpiresAt = fromUnix(sAbs)
	if dbscID.Valid {
		sess.DBSCID = dbscID.String
	}
	u.CreatedAt, u.LastLoginAt = fromUnix(uCreated), fromUnix(uLogin)
	return &sess, &u, nil
}

func (s *Store) EnsureUser(ctx context.Context, rawEmail string, now time.Time) (*passgate.User, error) {
	email := passgate.NormalizeEmail(rawEmail)
	if u, err := s.UserByEmail(ctx, email); err == nil {
		if u.EmailVerifiedAt == 0 {
			return s.MarkEmailVerified(ctx, u.ID, now)
		}
		return u, nil
	} else if !errors.Is(err, passgate.ErrNotFound) {
		return nil, err
	}
	ts := now.Truncate(time.Second).Unix()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (email, webauthn_id, created_at, email_verified_at)
		VALUES (?, ?, ?, ?)`,
		email, newWebAuthnID(), ts, ts)
	if isUniqueViolation(err) {
		return s.UserByEmail(ctx, email)
	}
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

func (s *Store) CreateUser(ctx context.Context, rawEmail, rawUsername, passwordHash string, emailVerifiedAt int64, now time.Time) (*passgate.User, error) {
	email := passgate.NormalizeEmail(rawEmail)
	username := passgate.NormalizeUsername(rawUsername)
	if email == "" && username == "" {
		return nil, passgate.ErrInvalidInput
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (email, username, webauthn_id, created_at, email_verified_at, password_hash)
		VALUES (?, ?, ?, ?, ?, ?)`,
		email, username, newWebAuthnID(), now.Truncate(time.Second).Unix(), emailVerifiedAt, passwordHash)
	if isUniqueViolation(err) {
		return nil, passgate.ErrConflict
	}
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

func (s *Store) UserByID(ctx context.Context, id int64) (*passgate.User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userSelectCols+userFrom+` WHERE u.id = ?`, id))
}

func (s *Store) UserByEmail(ctx context.Context, rawEmail string) (*passgate.User, error) {
	email := passgate.NormalizeEmail(rawEmail)
	if email == "" {
		return nil, passgate.ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userSelectCols+userFrom+` WHERE u.email = ?`, email))
}

func (s *Store) UserByUsername(ctx context.Context, rawUsername string) (*passgate.User, error) {
	username := passgate.NormalizeUsername(rawUsername)
	if username == "" {
		return nil, passgate.ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userSelectCols+userFrom+` WHERE u.username = ?`, username))
}

func (s *Store) UserByWebAuthnID(ctx context.Context, webAuthnID []byte) (*passgate.User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userSelectCols+userFrom+` WHERE u.webauthn_id = ?`, webAuthnID))
}

func (s *Store) UserPasswordHash(ctx context.Context, userID int64) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, userID).Scan(&hash)
	if err != nil {
		return "", mapNotFound(err)
	}
	return hash, nil
}

func (s *Store) SetUserPassword(ctx context.Context, userID int64, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

func (s *Store) MarkEmailVerified(ctx context.Context, userID int64, now time.Time) (*passgate.User, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET email_verified_at = CASE WHEN email_verified_at = 0 THEN ? ELSE email_verified_at END WHERE id = ?`,
		now.Unix(), userID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, passgate.ErrNotFound
	}
	return s.UserByID(ctx, userID)
}

func (s *Store) SetUserDisabled(ctx context.Context, userID int64, disabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ? WHERE id = ?`, disabled, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteUser(ctx context.Context, userID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

func (s *Store) SetTOTPPending(ctx context.Context, userID int64, secretEnc []byte) error {
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ?`, userID).Scan(&id); err != nil {
		return mapNotFound(err)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_totp (user_id, secret_enc, confirmed_at, last_step, recovery_hashes)
		VALUES (?, ?, 0, 0, '[]')
		ON CONFLICT(user_id) DO UPDATE SET
			secret_enc = excluded.secret_enc,
			confirmed_at = 0,
			last_step = 0,
			recovery_hashes = '[]'`,
		userID, secretEnc)
	return err
}

func (s *Store) ConfirmTOTP(ctx context.Context, userID int64, confirmedAt, lastStep int64, recoveryHashes []string) error {
	if recoveryHashes == nil {
		recoveryHashes = []string{}
	}
	recJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_totp SET confirmed_at = ?, last_step = ?, recovery_hashes = ? WHERE user_id = ?`,
		confirmedAt, lastStep, string(recJSON), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

func (s *Store) TOTPByUser(ctx context.Context, userID int64) (*passgate.TOTPRecord, error) {
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ?`, userID).Scan(&id); err != nil {
		return nil, mapNotFound(err)
	}
	rec, err := scanTOTP(s.db.QueryRowContext(ctx,
		`SELECT user_id, secret_enc, confirmed_at, last_step, recovery_hashes FROM user_totp WHERE user_id = ?`, userID))
	if errors.Is(err, passgate.ErrNotFound) {
		return nil, nil
	}
	return rec, err
}

func (s *Store) ListConfirmedTOTPs(ctx context.Context) ([]passgate.ConfirmedTOTP, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+userSelectCols+`, t.user_id, t.secret_enc, t.confirmed_at, t.last_step, t.recovery_hashes
		FROM user_totp t
		JOIN users u ON u.id = t.user_id
		WHERE t.confirmed_at > 0 AND u.disabled = 0`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []passgate.ConfirmedTOTP
	for rows.Next() {
		var u passgate.User
		var rec passgate.TOTPRecord
		var created, lastLogin int64
		var recJSON string
		if err := rows.Scan(
			&u.ID, &u.Email, &u.Username, &u.WebAuthnID, &u.Disabled,
			&created, &lastLogin, &u.EmailVerifiedAt, &u.HasPassword, &u.TOTPEnabled,
			&rec.UserID, &rec.SecretEnc, &rec.ConfirmedAt, &rec.LastStep, &recJSON,
		); err != nil {
			return nil, err
		}
		u.CreatedAt, u.LastLoginAt = fromUnix(created), fromUnix(lastLogin)
		_ = json.Unmarshal([]byte(recJSON), &rec.RecoveryHashes)
		out = append(out, passgate.ConfirmedTOTP{User: &u, Record: &rec})
	}
	return out, rows.Err()
}

func (s *Store) UpdateTOTPStep(ctx context.Context, userID int64, lastStep int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_totp SET last_step = MAX(last_step, ?) WHERE user_id = ?`,
		lastStep, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

func (s *Store) ConsumeTOTPRecovery(ctx context.Context, userID int64, codeHash string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var confirmedAt int64
	var recJSON string
	err = tx.QueryRowContext(ctx,
		`SELECT confirmed_at, recovery_hashes FROM user_totp WHERE user_id = ?`, userID).
		Scan(&confirmedAt, &recJSON)
	if errors.Is(err, sql.ErrNoRows) || confirmedAt <= 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var hashes []string
	_ = json.Unmarshal([]byte(recJSON), &hashes)
	kept := hashes[:0]
	found := false
	for _, h := range hashes {
		if h == codeHash && !found {
			found = true
			continue
		}
		kept = append(kept, h)
	}
	if !found {
		return false, nil
	}
	updated, err := json.Marshal(kept)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_totp SET recovery_hashes = ? WHERE user_id = ?`, string(updated), userID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) DeleteTOTP(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = ?`, userID)
	return err
}

func (s *Store) AddPasskey(ctx context.Context, userID int64, name string, credentialID, credentialJSON []byte, now time.Time) (*passgate.PasskeyRecord, error) {
	created := now.Truncate(time.Second)
	rec := &passgate.PasskeyRecord{
		UserID:         userID,
		CredentialID:   append([]byte(nil), credentialID...),
		Name:           name,
		CredentialJSON: append([]byte(nil), credentialJSON...),
		CreatedAt:      created,
	}
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO passkeys (user_id, credential_id, name, credential, created_at)
		VALUES (?, ?, ?, ?, ?) RETURNING id`,
		userID, credentialID, name, credentialJSON, created.Unix()).Scan(&rec.ID)
	if isUniqueViolation(err) {
		return nil, passgate.ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *Store) PasskeysByUser(ctx context.Context, userID int64) ([]*passgate.PasskeyRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, credential_id, name, credential, created_at, last_used_at
		FROM passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*passgate.PasskeyRecord
	for rows.Next() {
		var p passgate.PasskeyRecord
		var created, used int64
		if err := rows.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.Name, &p.CredentialJSON, &created, &used); err != nil {
			return nil, err
		}
		p.CreatedAt, p.LastUsedAt = fromUnix(created), fromUnix(used)
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (s *Store) UpdatePasskey(ctx context.Context, credentialID, credentialJSON []byte, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE passkeys SET credential = ?, last_used_at = ? WHERE credential_id = ?`,
		credentialJSON, now.Truncate(time.Second).Unix(), credentialID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

func (s *Store) DeletePasskey(ctx context.Context, userID, passkeyID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, passkeyID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

func (s *Store) CreateSession(ctx context.Context, userID int64, now time.Time, cookieTTL, idleTTL, maxTTL time.Duration) (string, *passgate.Session, error) {
	now = now.Truncate(time.Second)
	absExp := now.Add(maxTTL)
	idleExp := clampTime(now.Add(idleTTL), absExp)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	token := passgate.RandomToken(32)
	h := passgate.HashToken(token)
	sess := &passgate.Session{
		ID:                passgate.RandomToken(16),
		UserID:            userID,
		CSRFToken:         passgate.RandomToken(32),
		CreatedAt:         now,
		ExpiresAt:         cookieExp,
		IdleExpiresAt:     idleExp,
		AbsoluteExpiresAt: absExp,
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO sessions (id, token_hash, user_id, csrf_token, created_at, expires_at, idle_expires_at, absolute_expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, h[:], userID, sess.CSRFToken,
		sess.CreatedAt.Unix(), sess.ExpiresAt.Unix(), sess.IdleExpiresAt.Unix(), sess.AbsoluteExpiresAt.Unix()); err != nil {
		return "", nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, now.Unix(), userID); err != nil {
		return "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	return token, sess, nil
}

func (s *Store) SessionByToken(ctx context.Context, token string, now time.Time) (*passgate.Session, *passgate.User, error) {
	h := passgate.HashToken(token)
	sess, u, err := scanSessionUser(s.db.QueryRowContext(ctx, sessionUserSelect+`WHERE s.token_hash = ?`, h[:]))
	if err == nil {
		if u.Disabled || !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
			return nil, nil, passgate.ErrNotFound
		}
		return sess, u, nil
	}
	if !errors.Is(err, passgate.ErrNotFound) {
		return nil, nil, err
	}
	sess, u, err = scanSessionUser(s.db.QueryRowContext(ctx,
		sessionUserSelect+`WHERE s.prev_token_hash = ? AND s.prev_token_expires_at > ?`, h[:], now.Unix()))
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return nil, nil, passgate.ErrNotFound
	}
	sess.PrevTokenUsed = true
	return sess, u, nil
}

func (s *Store) SessionByID(ctx context.Context, id string, now time.Time) (*passgate.Session, *passgate.User, error) {
	sess, u, err := scanSessionUser(s.db.QueryRowContext(ctx, sessionUserSelect+`WHERE s.id = ?`, id))
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return nil, nil, passgate.ErrNotFound
	}
	if !sess.DeviceBound() && !now.Before(sess.ExpiresAt) {
		return nil, nil, passgate.ErrNotFound
	}
	return sess, u, nil
}

func (s *Store) SessionByDBSCID(ctx context.Context, dbscID string, now time.Time) (*passgate.Session, *passgate.User, error) {
	if dbscID == "" {
		return nil, nil, passgate.ErrNotFound
	}
	sess, u, err := scanSessionUser(s.db.QueryRowContext(ctx, sessionUserSelect+`WHERE s.dbsc_id = ?`, dbscID))
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled || !sess.DeviceBound() || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return nil, nil, passgate.ErrNotFound
	}
	return sess, u, nil
}

func (s *Store) BindSessionDBSC(ctx context.Context, sessionID, alg string, pubKeyJWK []byte, now time.Time, cookieTTL, idleTTL time.Duration) (string, *passgate.Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	sess, u, err := scanSessionUser(tx.QueryRowContext(ctx, sessionUserSelect+`WHERE s.id = ?`, sessionID))
	if err != nil {
		return "", nil, err
	}
	now = now.Truncate(time.Second)
	if u.Disabled || !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return "", nil, passgate.ErrNotFound
	}
	if sess.DeviceBound() {
		return "", nil, passgate.ErrConflict
	}
	newToken := passgate.RandomToken(32)
	h := passgate.HashToken(newToken)
	dbscID := passgate.RandomToken(16)
	idleExp := clampTime(now.Add(idleTTL), sess.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)
	prevExp := clampTime(now.Add(passgate.DBSCRotationGrace), clampTime(sess.ExpiresAt, idleExp))

	res, err := tx.ExecContext(ctx, `
		UPDATE sessions
		SET prev_token_hash = token_hash, prev_token_expires_at = ?,
		    token_hash = ?, expires_at = ?, idle_expires_at = ?, dbsc_id = ?, dbsc_public_key = ?, dbsc_alg = ?
		WHERE id = ? AND dbsc_public_key IS NULL`,
		prevExp.Unix(), h[:], cookieExp.Unix(), idleExp.Unix(), dbscID, pubKeyJWK, alg, sessionID)
	if err != nil {
		return "", nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", nil, passgate.ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	sess.ExpiresAt = cookieExp
	sess.IdleExpiresAt = idleExp
	sess.DBSCID = dbscID
	sess.DBSCPublicKey = append([]byte(nil), pubKeyJWK...)
	sess.DBSCAlg = alg
	return newToken, sess, nil
}

func (s *Store) RefreshSessionDBSC(ctx context.Context, sessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *passgate.Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	sess, u, err := scanSessionUser(tx.QueryRowContext(ctx, sessionUserSelect+`WHERE s.id = ?`, sessionID))
	if err != nil {
		return "", nil, err
	}
	now = now.Truncate(time.Second)
	if !sess.DeviceBound() || u.Disabled || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return "", nil, passgate.ErrNotFound
	}
	newToken := passgate.RandomToken(32)
	h := passgate.HashToken(newToken)
	idleExp := clampTime(now.Add(idleTTL), sess.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	var res sql.Result
	if now.Before(sess.ExpiresAt) {
		prevExp := clampTime(now.Add(passgate.DBSCRotationGrace), clampTime(sess.ExpiresAt, idleExp))
		res, err = tx.ExecContext(ctx, `
			UPDATE sessions
			SET prev_token_hash = token_hash, prev_token_expires_at = ?,
			    token_hash = ?, expires_at = ?, idle_expires_at = ?
			WHERE id = ? AND dbsc_public_key IS NOT NULL`,
			prevExp.Unix(), h[:], cookieExp.Unix(), idleExp.Unix(), sessionID)
	} else {
		res, err = tx.ExecContext(ctx, `
			UPDATE sessions
			SET prev_token_hash = NULL, prev_token_expires_at = 0,
			    token_hash = ?, expires_at = ?, idle_expires_at = ?
			WHERE id = ? AND dbsc_public_key IS NOT NULL`,
			h[:], cookieExp.Unix(), idleExp.Unix(), sessionID)
	}
	if err != nil {
		return "", nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", nil, passgate.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	sess.ExpiresAt = cookieExp
	sess.IdleExpiresAt = idleExp
	return newToken, sess, nil
}

func (s *Store) RotateSession(ctx context.Context, oldSessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *passgate.Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	sess, u, err := scanSessionUser(tx.QueryRowContext(ctx, sessionUserSelect+`WHERE s.id = ?`, oldSessionID))
	if err != nil {
		return "", nil, err
	}
	now = now.Truncate(time.Second)
	if u.Disabled || !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return "", nil, passgate.ErrNotFound
	}
	newID := passgate.RandomToken(16)
	newToken := passgate.RandomToken(32)
	h := passgate.HashToken(newToken)
	newCSRF := passgate.RandomToken(32)
	idleExp := clampTime(now.Add(idleTTL), sess.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	res, err := tx.ExecContext(ctx, `
		UPDATE sessions
		SET id = ?, token_hash = ?, prev_token_hash = NULL, prev_token_expires_at = 0,
		    csrf_token = ?, expires_at = ?, idle_expires_at = ?
		WHERE id = ?`,
		newID, h[:], newCSRF, cookieExp.Unix(), idleExp.Unix(), oldSessionID)
	if err != nil {
		return "", nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", nil, passgate.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	sess.ID = newID
	sess.CSRFToken = newCSRF
	sess.ExpiresAt = cookieExp
	sess.IdleExpiresAt = idleExp
	return newToken, sess, nil
}

func (s *Store) ExtendUnboundSession(ctx context.Context, sessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (time.Time, bool, error) {
	now = now.Truncate(time.Second)
	nowU := now.Unix()
	newIdle := now.Add(idleTTL).Unix()
	newCookie := now.Add(cookieTTL).Unix()
	var outExp int64
	err := s.db.QueryRowContext(ctx, `
		UPDATE sessions
		SET idle_expires_at = CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END,
		    expires_at = CASE
		        WHEN ? < (CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END) THEN ?
		        ELSE (CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END)
		    END
		WHERE id = ? AND dbsc_public_key IS NULL
		  AND expires_at > ? AND idle_expires_at > ? AND absolute_expires_at > ?
		RETURNING expires_at`,
		newIdle, newIdle,
		newCookie, newIdle, newIdle, newCookie, newIdle, newIdle,
		sessionID, nowU, nowU, nowU,
	).Scan(&outExp)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return fromUnix(outExp), true, nil
}

func (s *Store) TouchSessionIdle(ctx context.Context, sessionID string, now time.Time, idleTTL time.Duration) error {
	now = now.Truncate(time.Second)
	newIdle := now.Add(idleTTL).Unix()
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions
		SET idle_expires_at = CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END
		WHERE id = ? AND idle_expires_at > ? AND absolute_expires_at > ?`,
		newIdle, newIdle, sessionID, now.Unix(), now.Unix())
	return err
}

func (s *Store) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, sessionID)
	return err
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error) {
	nowU := now.Unix()
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM sessions
		WHERE absolute_expires_at <= ?
		   OR idle_expires_at <= ?
		   OR (dbsc_public_key IS NULL AND expires_at <= ?)`,
		nowU, nowU, nowU)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

var _ passgate.Store = (*Store)(nil)

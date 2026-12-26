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
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	passgate "github.com/jgermade/passgate/go"
)

// Store keeps passgate's credentials and sessions in SQLite (a
// passgate.CredentialStore and passgate.SessionStore), with automatic migrations.
// Users are the application's: join them with passgate.Stores{UserStore: myUsers,
// CredentialStore: store, SessionStore: store}.
//
// It can keep a database of its own (Open, OpenInMemory, WAL mode) or live in the
// application's (New), its tables named with a prefix beside the application's. A
// users table from passgate 0.2 is left in place for the application to take its
// people from (dropped if empty); its password hashes and WebAuthn handles move to
// passgate's own tables.
type Store struct {
	db     *sql.DB
	prefix string
	owned  bool
}

var migrations = []string{
	`CREATE TABLE PFX_users (
		id            INTEGER PRIMARY KEY,
		email         TEXT NOT NULL UNIQUE,
		webauthn_id   BLOB NOT NULL UNIQUE,
		disabled      INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL,
		last_login_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE PFX_passkeys (
		id            INTEGER PRIMARY KEY,
		user_id       INTEGER NOT NULL REFERENCES PFX_users(id) ON DELETE CASCADE,
		credential_id BLOB NOT NULL UNIQUE,
		name          TEXT NOT NULL,
		credential    BLOB NOT NULL,
		created_at    INTEGER NOT NULL,
		last_used_at  INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX PFX_passkeys_user ON PFX_passkeys(user_id);
	CREATE TABLE PFX_sessions (
		id                  TEXT PRIMARY KEY,
		token_hash          BLOB NOT NULL UNIQUE,
		user_id             INTEGER NOT NULL REFERENCES PFX_users(id) ON DELETE CASCADE,
		csrf_token          TEXT NOT NULL,
		created_at          INTEGER NOT NULL,
		expires_at          INTEGER NOT NULL,
		idle_expires_at     INTEGER NOT NULL,
		absolute_expires_at INTEGER NOT NULL,
		dbsc_id             TEXT,
		dbsc_public_key     BLOB,
		dbsc_alg            TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX PFX_sessions_user ON PFX_sessions(user_id);
	CREATE UNIQUE INDEX PFX_sessions_dbsc_id ON PFX_sessions(dbsc_id) WHERE dbsc_id IS NOT NULL;`,
	`ALTER TABLE PFX_sessions ADD COLUMN prev_token_hash BLOB;
	ALTER TABLE PFX_sessions ADD COLUMN prev_token_expires_at INTEGER NOT NULL DEFAULT 0;
	CREATE INDEX PFX_sessions_prev_token ON PFX_sessions(prev_token_hash) WHERE prev_token_hash IS NOT NULL;`,
	`CREATE TABLE PFX_users_v3 (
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
	INSERT INTO PFX_users_v3 (id, email, username, webauthn_id, disabled, created_at, last_login_at, email_verified_at, password_hash)
		SELECT id, email, '', webauthn_id, disabled, created_at, last_login_at,
		       CASE WHEN email != '' THEN created_at ELSE 0 END, ''
		FROM PFX_users;
	DROP TABLE PFX_users;
	ALTER TABLE PFX_users_v3 RENAME TO PFX_users;
	CREATE UNIQUE INDEX PFX_users_email ON PFX_users(email) WHERE email != '';
	CREATE UNIQUE INDEX PFX_users_username ON PFX_users(username) WHERE username != '';
	CREATE TABLE PFX_user_totp (
		user_id         INTEGER PRIMARY KEY REFERENCES PFX_users(id) ON DELETE CASCADE,
		secret_enc      BLOB NOT NULL,
		confirmed_at    INTEGER NOT NULL DEFAULT 0,
		last_step       INTEGER NOT NULL DEFAULT 0,
		recovery_hashes TEXT NOT NULL DEFAULT '[]'
	);`,
	`ALTER TABLE PFX_sessions ADD COLUMN bearer INTEGER NOT NULL DEFAULT 0;`,
	// Sessions and credentials without a foreign key to users: they can serve users kept
	// elsewhere; Service.DeleteUser removes them itself.
	`CREATE TABLE PFX_passkeys_v5 (
		id            INTEGER PRIMARY KEY,
		user_id       INTEGER NOT NULL,
		credential_id BLOB NOT NULL UNIQUE,
		name          TEXT NOT NULL,
		credential    BLOB NOT NULL,
		created_at    INTEGER NOT NULL,
		last_used_at  INTEGER NOT NULL DEFAULT 0
	);
	INSERT INTO PFX_passkeys_v5 SELECT id, user_id, credential_id, name, credential, created_at, last_used_at FROM PFX_passkeys;
	DROP TABLE PFX_passkeys;
	ALTER TABLE PFX_passkeys_v5 RENAME TO PFX_passkeys;
	CREATE INDEX PFX_passkeys_user ON PFX_passkeys(user_id);
	CREATE TABLE PFX_sessions_v5 (
		id                    TEXT PRIMARY KEY,
		token_hash            BLOB NOT NULL UNIQUE,
		user_id               INTEGER NOT NULL,
		csrf_token            TEXT NOT NULL,
		created_at            INTEGER NOT NULL,
		expires_at            INTEGER NOT NULL,
		idle_expires_at       INTEGER NOT NULL,
		absolute_expires_at   INTEGER NOT NULL,
		dbsc_id               TEXT,
		dbsc_public_key       BLOB,
		dbsc_alg              TEXT NOT NULL DEFAULT '',
		prev_token_hash       BLOB,
		prev_token_expires_at INTEGER NOT NULL DEFAULT 0,
		bearer                INTEGER NOT NULL DEFAULT 0
	);
	INSERT INTO PFX_sessions_v5 SELECT id, token_hash, user_id, csrf_token, created_at, expires_at, idle_expires_at,
		absolute_expires_at, dbsc_id, dbsc_public_key, dbsc_alg, prev_token_hash, prev_token_expires_at, bearer FROM PFX_sessions;
	DROP TABLE PFX_sessions;
	ALTER TABLE PFX_sessions_v5 RENAME TO PFX_sessions;
	CREATE INDEX PFX_sessions_user ON PFX_sessions(user_id);
	CREATE UNIQUE INDEX PFX_sessions_dbsc_id ON PFX_sessions(dbsc_id) WHERE dbsc_id IS NOT NULL;
	CREATE INDEX PFX_sessions_prev_token ON PFX_sessions(prev_token_hash) WHERE prev_token_hash IS NOT NULL;
	CREATE TABLE PFX_user_totp_v5 (
		user_id         INTEGER PRIMARY KEY,
		secret_enc      BLOB NOT NULL,
		confirmed_at    INTEGER NOT NULL DEFAULT 0,
		last_step       INTEGER NOT NULL DEFAULT 0,
		recovery_hashes TEXT NOT NULL DEFAULT '[]'
	);
	INSERT INTO PFX_user_totp_v5 SELECT user_id, secret_enc, confirmed_at, last_step, recovery_hashes FROM PFX_user_totp;
	DROP TABLE PFX_user_totp;
	ALTER TABLE PFX_user_totp_v5 RENAME TO PFX_user_totp;`,
	`ALTER TABLE PFX_sessions ADD COLUMN last_used_at INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE PFX_sessions ADD COLUMN client_ip TEXT;
	ALTER TABLE PFX_sessions ADD COLUMN user_agent TEXT;
	UPDATE PFX_sessions SET last_used_at = created_at;`,
	// Users belong to the application: passgate keeps password hashes and WebAuthn
	// user handles by user ID. A users table from before is left to the
	// application (dropped if empty).
	`CREATE TABLE PFX_passwords (
		user_id INTEGER PRIMARY KEY,
		hash    TEXT NOT NULL
	);
	INSERT INTO PFX_passwords (user_id, hash)
		SELECT id, password_hash FROM PFX_users WHERE password_hash != '';
	CREATE TABLE PFX_webauthn_handles (
		user_id INTEGER PRIMARY KEY,
		handle  BLOB NOT NULL UNIQUE
	);
	INSERT INTO PFX_webauthn_handles (user_id, handle) SELECT id, webauthn_id FROM PFX_users;`,
	// API keys: their SHA-256, never the key; scopes as a JSON array.
	`CREATE TABLE PFX_api_keys (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id      INTEGER NOT NULL,
		name         TEXT NOT NULL,
		hint         TEXT NOT NULL,
		key_hash     BLOB NOT NULL UNIQUE,
		scopes       TEXT NOT NULL DEFAULT '[]',
		created_at   INTEGER NOT NULL,
		last_used_at INTEGER NOT NULL DEFAULT 0,
		expires_at   INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX PFX_api_keys_user ON PFX_api_keys (user_id);`,
	// Short-lived state shared by every instance (passgate.EphemeralStore): values taken once,
	// and hits. Times in milliseconds.
	`CREATE TABLE PFX_ephemeral (
		key        TEXT PRIMARY KEY,
		value      BLOB NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX PFX_ephemeral_expiry ON PFX_ephemeral (expires_at);
	CREATE TABLE PFX_ephemeral_hits (
		key TEXT NOT NULL,
		at  INTEGER NOT NULL
	);
	CREATE INDEX PFX_ephemeral_hits_key ON PFX_ephemeral_hits (key, at);`,
}

// usersMovedOut is the migration that moved users out: once it has run, an empty
// users table is dropped.
const usersMovedOut = 7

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
	s := &Store{db: db, owned: true}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// New keeps passgate's tables in the application's own database, each named with prefix (say
// "auth_"; letters, digits and underscores), and runs passgate's migrations there, recorded in
// {prefix}migrations. Close leaves db open: it is the application's. A database of passgate's
// own from before the migrations table (prefix "", schema counted by PRAGMA user_version) is
// taken up where it was.
func New(ctx context.Context, db *sql.DB, prefix string) (*Store, error) {
	for _, r := range prefix {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return nil, fmt.Errorf("passgate/sqlite: table prefix %q: use letters, digits and underscores", prefix)
		}
	}
	s := &Store{db: db, prefix: prefix}
	if err := s.migrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// DB returns the underlying database.
func (s *Store) DB() *sql.DB { return s.db }

// TablePrefix returns the prefix of passgate's table names.
func (s *Store) TablePrefix() string { return s.prefix }

// Close closes the database the Store opened (Open, OpenInMemory); a database given to New is
// left open.
func (s *Store) Close() error {
	if !s.owned {
		return nil
	}
	return s.db.Close()
}

// q names passgate's tables in a statement: PFX_ becomes the prefix.
func (s *Store) q(query string) string { return strings.ReplaceAll(query, "PFX_", s.prefix) }

func (s *Store) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, s.q(query), args...)
}

func (s *Store) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, s.q(query), args...)
}

func (s *Store) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, s.q(query), args...)
}

// tx is a transaction whose statements name passgate's tables as Store.q does.
type tx struct {
	*sql.Tx
	s *Store
}

func (s *Store) begin(ctx context.Context) (*tx, error) {
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &tx{t, s}, nil
}

func (t *tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.Tx.ExecContext(ctx, t.s.q(query), args...)
}

func (t *tx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return t.Tx.QueryRowContext(ctx, t.s.q(query), args...)
}

func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	q := s.q

	if _, err := conn.ExecContext(ctx, q(`CREATE TABLE IF NOT EXISTS PFX_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`)); err != nil {
		return fmt.Errorf("create migrations table: %w", err)
	}
	var done int
	if err := conn.QueryRowContext(ctx, q(`SELECT COALESCE(MAX(version), 0) FROM PFX_migrations`)).Scan(&done); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	// A database of its own from before the migrations table: PRAGMA user_version counted them.
	if done == 0 && s.prefix == "" {
		var legacy, users int
		if err := conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&legacy); err != nil {
			return fmt.Errorf("read schema version: %w", err)
		}
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'`).Scan(&users); err != nil {
			return err
		}
		if legacy > 0 && users > 0 {
			done = min(legacy, len(migrations))
			now := time.Now().Unix()
			for v := 1; v <= done; v++ {
				if _, err := conn.ExecContext(ctx, q(`INSERT OR IGNORE INTO PFX_migrations (version, applied_at) VALUES (?, ?)`), v, now); err != nil {
					return err
				}
			}
		}
	}
	if done >= len(migrations) {
		return nil
	}
	// Tables are rebuilt with foreign keys off; they are put back as they were.
	var fk int
	if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA foreign_keys = %d`, fk)) }()
	for i := done; i < len(migrations); i++ {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, q(migrations[i])); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, q(`INSERT INTO PFX_migrations (version, applied_at) VALUES (?, ?)`), i+1, time.Now().Unix()); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	if done < usersMovedOut {
		var any int
		if err := conn.QueryRowContext(ctx, q(`SELECT EXISTS (SELECT 1 FROM PFX_users)`)).Scan(&any); err != nil {
			return err
		}
		if any == 0 {
			if _, err := conn.ExecContext(ctx, q(`DROP TABLE PFX_users`)); err != nil {
				return err
			}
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

func scanTOTP(row scanner) (*passgate.TOTPRecord, error) {
	var rec passgate.TOTPRecord
	var recJSON string
	if err := row.Scan(&rec.UserID, &rec.SecretEnc, &rec.ConfirmedAt, &rec.LastStep, &recJSON); err != nil {
		return nil, mapNotFound(err)
	}
	_ = json.Unmarshal([]byte(recJSON), &rec.RecoveryHashes)
	return &rec, nil
}

const sessionSelect = `
	SELECT id, user_id, csrf_token, created_at, expires_at,
	       idle_expires_at, absolute_expires_at, dbsc_id, dbsc_public_key, dbsc_alg, bearer,
	       last_used_at, client_ip, user_agent
	FROM PFX_sessions `

func scanSession(row scanner) (*passgate.Session, error) {
	var sess passgate.Session
	var sCreated, sExp, sIdle, sAbs, sUsed int64
	var dbscID, clientIP, userAgent sql.NullString
	if err := row.Scan(
		&sess.ID, &sess.UserID, &sess.CSRFToken, &sCreated, &sExp,
		&sIdle, &sAbs, &dbscID, &sess.DBSCPublicKey, &sess.DBSCAlg, &sess.Bearer,
		&sUsed, &clientIP, &userAgent,
	); err != nil {
		return nil, mapNotFound(err)
	}
	sess.CreatedAt = fromUnix(sCreated)
	sess.ExpiresAt = fromUnix(sExp)
	sess.IdleExpiresAt = fromUnix(sIdle)
	sess.AbsoluteExpiresAt = fromUnix(sAbs)
	sess.LastUsedAt = fromUnix(sUsed)
	sess.ClientIP = clientIP.String
	sess.UserAgent = userAgent.String
	if dbscID.Valid {
		sess.DBSCID = dbscID.String
	}
	return &sess, nil
}

func (s *Store) PasswordHash(ctx context.Context, userID int64) (string, error) {
	var hash string
	err := s.queryRow(ctx, `SELECT hash FROM PFX_passwords WHERE user_id = ?`, userID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return hash, err
}

func (s *Store) SetPasswordHash(ctx context.Context, userID int64, passwordHash string) error {
	if passwordHash == "" {
		_, err := s.exec(ctx, `DELETE FROM PFX_passwords WHERE user_id = ?`, userID)
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO PFX_passwords (user_id, hash) VALUES (?, ?)
		ON CONFLICT (user_id) DO UPDATE SET hash = excluded.hash`, userID, passwordHash)
	return err
}

func (s *Store) WebAuthnHandle(ctx context.Context, userID int64) ([]byte, error) {
	var h []byte
	err := s.queryRow(ctx, `SELECT handle FROM PFX_webauthn_handles WHERE user_id = ?`, userID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return h, err
}

func (s *Store) SetWebAuthnHandle(ctx context.Context, userID int64, handle []byte) error {
	_, err := s.exec(ctx, `INSERT INTO PFX_webauthn_handles (user_id, handle) VALUES (?, ?)
		ON CONFLICT (user_id) DO NOTHING`, userID, handle)
	if isUniqueViolation(err) {
		return passgate.ErrConflict
	}
	return err
}

func (s *Store) UserIDByWebAuthnHandle(ctx context.Context, handle []byte) (int64, error) {
	var id int64
	err := s.queryRow(ctx, `SELECT user_id FROM PFX_webauthn_handles WHERE handle = ?`, handle).Scan(&id)
	return id, mapNotFound(err)
}

func (s *Store) SetTOTPPending(ctx context.Context, userID int64, secretEnc []byte) error {
	res, err := s.exec(ctx, `
		INSERT INTO PFX_user_totp (user_id, secret_enc, confirmed_at, last_step, recovery_hashes)
		VALUES (?, ?, 0, 0, '[]')
		ON CONFLICT(user_id) DO UPDATE SET
			secret_enc = excluded.secret_enc,
			confirmed_at = 0,
			last_step = 0,
			recovery_hashes = '[]'
		WHERE PFX_user_totp.confirmed_at = 0`,
		userID, secretEnc)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrConflict
	}
	return nil
}

func (s *Store) ConfirmTOTP(ctx context.Context, userID int64, confirmedAt, lastStep int64, recoveryHashes []string) error {
	if recoveryHashes == nil {
		recoveryHashes = []string{}
	}
	recJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	res, err := s.exec(ctx,
		`UPDATE PFX_user_totp SET confirmed_at = ?, last_step = ?, recovery_hashes = ? WHERE user_id = ?`,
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
	rec, err := scanTOTP(s.queryRow(ctx,
		`SELECT user_id, secret_enc, confirmed_at, last_step, recovery_hashes FROM PFX_user_totp WHERE user_id = ?`, userID))
	if errors.Is(err, passgate.ErrNotFound) {
		return nil, nil
	}
	return rec, err
}

func (s *Store) ListConfirmedTOTPs(ctx context.Context) ([]*passgate.TOTPRecord, error) {
	rows, err := s.query(ctx, `
		SELECT user_id, secret_enc, confirmed_at, last_step, recovery_hashes
		FROM PFX_user_totp WHERE confirmed_at > 0`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*passgate.TOTPRecord
	for rows.Next() {
		rec, err := scanTOTP(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) UpdateTOTPStep(ctx context.Context, userID int64, lastStep int64) error {
	res, err := s.exec(ctx,
		`UPDATE PFX_user_totp SET last_step = MAX(last_step, ?) WHERE user_id = ?`,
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
	tx, err := s.begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var confirmedAt int64
	var recJSON string
	err = tx.QueryRowContext(ctx,
		`SELECT confirmed_at, recovery_hashes FROM PFX_user_totp WHERE user_id = ?`, userID).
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
	if _, err := tx.ExecContext(ctx, `UPDATE PFX_user_totp SET recovery_hashes = ? WHERE user_id = ?`, string(updated), userID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) DeleteTOTP(ctx context.Context, userID int64) error {
	_, err := s.exec(ctx, `DELETE FROM PFX_user_totp WHERE user_id = ?`, userID)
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
	err := s.queryRow(ctx, `
		INSERT INTO PFX_passkeys (user_id, credential_id, name, credential, created_at)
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
	rows, err := s.query(ctx, `
		SELECT id, user_id, credential_id, name, credential, created_at, last_used_at
		FROM PFX_passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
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
	res, err := s.exec(ctx,
		`UPDATE PFX_passkeys SET credential = ?, last_used_at = ? WHERE credential_id = ?`,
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
	res, err := s.exec(ctx, `DELETE FROM PFX_passkeys WHERE id = ? AND user_id = ?`, passkeyID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteUserCredentials(ctx context.Context, userID int64) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM PFX_user_totp WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, table := range []string{"PFX_passkeys", "PFX_passwords", "PFX_webauthn_handles", "PFX_api_keys"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE user_id = ?`, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CreateSession(ctx context.Context, userID int64, now time.Time, cookieTTL, idleTTL, maxTTL time.Duration, bearer bool) (string, *passgate.Session, error) {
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
		Bearer:            bearer,
		LastUsedAt:        now,
	}
	if _, err := s.exec(ctx, `
		INSERT INTO PFX_sessions (id, token_hash, user_id, csrf_token, created_at, expires_at, idle_expires_at, absolute_expires_at, bearer, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, h[:], userID, sess.CSRFToken,
		sess.CreatedAt.Unix(), sess.ExpiresAt.Unix(), sess.IdleExpiresAt.Unix(), sess.AbsoluteExpiresAt.Unix(), bearer, now.Unix()); err != nil {
		return "", nil, err
	}
	return token, sess, nil
}

func (s *Store) SessionByToken(ctx context.Context, token string, now time.Time) (*passgate.Session, error) {
	h := passgate.HashToken(token)
	sess, err := scanSession(s.queryRow(ctx, sessionSelect+`WHERE token_hash = ?`, h[:]))
	if err == nil {
		if !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
			return nil, passgate.ErrNotFound
		}
		return sess, nil
	}
	if !errors.Is(err, passgate.ErrNotFound) {
		return nil, err
	}
	sess, err = scanSession(s.queryRow(ctx,
		sessionSelect+`WHERE prev_token_hash = ? AND prev_token_expires_at > ?`, h[:], now.Unix()))
	if err != nil {
		return nil, err
	}
	if !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return nil, passgate.ErrNotFound
	}
	sess.PrevTokenUsed = true
	return sess, nil
}

func (s *Store) SessionByID(ctx context.Context, id string, now time.Time) (*passgate.Session, error) {
	sess, err := scanSession(s.queryRow(ctx, sessionSelect+`WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	if !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return nil, passgate.ErrNotFound
	}
	if !sess.DeviceBound() && !now.Before(sess.ExpiresAt) {
		return nil, passgate.ErrNotFound
	}
	return sess, nil
}

func (s *Store) SessionByDBSCID(ctx context.Context, dbscID string, now time.Time) (*passgate.Session, error) {
	if dbscID == "" {
		return nil, passgate.ErrNotFound
	}
	sess, err := scanSession(s.queryRow(ctx, sessionSelect+`WHERE dbsc_id = ?`, dbscID))
	if err != nil {
		return nil, err
	}
	if !sess.DeviceBound() || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return nil, passgate.ErrNotFound
	}
	return sess, nil
}

func (s *Store) BindSessionDBSC(ctx context.Context, sessionID, alg string, pubKeyJWK []byte, now time.Time, cookieTTL, idleTTL time.Duration) (string, *passgate.Session, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	sess, err := scanSession(tx.QueryRowContext(ctx, sessionSelect+`WHERE id = ?`, sessionID))
	if err != nil {
		return "", nil, err
	}
	now = now.Truncate(time.Second)
	if !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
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
		UPDATE PFX_sessions
		SET prev_token_hash = token_hash, prev_token_expires_at = ?,
		    token_hash = ?, expires_at = ?, idle_expires_at = ?, dbsc_id = ?, dbsc_public_key = ?, dbsc_alg = ?, last_used_at = ?
		WHERE id = ? AND dbsc_public_key IS NULL`,
		prevExp.Unix(), h[:], cookieExp.Unix(), idleExp.Unix(), dbscID, pubKeyJWK, alg, now.Unix(), sessionID)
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
	tx, err := s.begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	sess, err := scanSession(tx.QueryRowContext(ctx, sessionSelect+`WHERE id = ?`, sessionID))
	if err != nil {
		return "", nil, err
	}
	now = now.Truncate(time.Second)
	if !sess.DeviceBound() || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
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
			UPDATE PFX_sessions
			SET prev_token_hash = token_hash, prev_token_expires_at = ?,
			    token_hash = ?, expires_at = ?, idle_expires_at = ?, last_used_at = ?
			WHERE id = ? AND dbsc_public_key IS NOT NULL`,
			prevExp.Unix(), h[:], cookieExp.Unix(), idleExp.Unix(), now.Unix(), sessionID)
	} else {
		res, err = tx.ExecContext(ctx, `
			UPDATE PFX_sessions
			SET prev_token_hash = NULL, prev_token_expires_at = 0,
			    token_hash = ?, expires_at = ?, idle_expires_at = ?, last_used_at = ?
			WHERE id = ? AND dbsc_public_key IS NOT NULL`,
			h[:], cookieExp.Unix(), idleExp.Unix(), now.Unix(), sessionID)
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
	tx, err := s.begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	sess, err := scanSession(tx.QueryRowContext(ctx, sessionSelect+`WHERE id = ?`, oldSessionID))
	if err != nil {
		return "", nil, err
	}
	now = now.Truncate(time.Second)
	if !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return "", nil, passgate.ErrNotFound
	}
	newID := passgate.RandomToken(16)
	newToken := passgate.RandomToken(32)
	h := passgate.HashToken(newToken)
	newCSRF := passgate.RandomToken(32)
	idleExp := clampTime(now.Add(idleTTL), sess.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	res, err := tx.ExecContext(ctx, `
		UPDATE PFX_sessions
		SET id = ?, token_hash = ?, prev_token_hash = NULL, prev_token_expires_at = 0,
		    csrf_token = ?, expires_at = ?, idle_expires_at = ?, last_used_at = ?
		WHERE id = ?`,
		newID, h[:], newCSRF, cookieExp.Unix(), idleExp.Unix(), now.Unix(), oldSessionID)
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
	err := s.queryRow(ctx, `
		UPDATE PFX_sessions
		SET idle_expires_at = CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END,
		    expires_at = CASE
		        WHEN ? < (CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END) THEN ?
		        ELSE (CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END)
		    END,
		    last_used_at = ?
		WHERE id = ? AND dbsc_public_key IS NULL
		  AND expires_at > ? AND idle_expires_at > ? AND absolute_expires_at > ?
		RETURNING expires_at`,
		newIdle, newIdle,
		newCookie, newIdle, newIdle, newCookie, newIdle, newIdle,
		nowU,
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
	_, err := s.exec(ctx, `
		UPDATE PFX_sessions
		SET idle_expires_at = CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END,
		    last_used_at = ?
		WHERE id = ? AND idle_expires_at > ? AND absolute_expires_at > ?`,
		newIdle, newIdle, now.Unix(), sessionID, now.Unix(), now.Unix())
	return err
}

func (s *Store) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := s.exec(ctx, `DELETE FROM PFX_sessions WHERE id = ?`, sessionID)
	return err
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error) {
	nowU := now.Unix()
	res, err := s.exec(ctx, `
		DELETE FROM PFX_sessions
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

func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) (int, error) {
	res, err := s.exec(ctx, `DELETE FROM PFX_sessions WHERE user_id = ?`, userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) SessionsByUser(ctx context.Context, userID int64, now time.Time) ([]*passgate.Session, error) {
	nowU := now.Unix()
	rows, err := s.query(ctx, sessionSelect+`
		WHERE user_id = ? AND idle_expires_at > ? AND absolute_expires_at > ?
		  AND (dbsc_public_key IS NOT NULL OR expires_at > ?)
		ORDER BY created_at DESC, id`, userID, nowU, nowU, nowU)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*passgate.Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *Store) SetSessionClient(ctx context.Context, sessionID, clientIP, userAgent string) error {
	_, err := s.exec(ctx, `UPDATE PFX_sessions SET client_ip = NULLIF(?, ''), user_agent = NULLIF(?, '') WHERE id = ?`,
		clientIP, userAgent, sessionID)
	return err
}

var (
	_ passgate.CredentialStore = (*Store)(nil)
	_ passgate.SessionStore    = (*Store)(nil)
)

func toUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func (s *Store) AddAPIKey(ctx context.Context, key passgate.NewAPIKey) (*passgate.APIKeyRecord, error) {
	scopes := key.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	raw, err := json.Marshal(scopes)
	if err != nil {
		return nil, err
	}
	rec := &passgate.APIKeyRecord{
		UserID:    key.UserID,
		Name:      key.Name,
		Hint:      key.Hint,
		Scopes:    append([]string{}, scopes...),
		CreatedAt: key.CreatedAt.Truncate(time.Second),
		ExpiresAt: fromUnix(toUnix(key.ExpiresAt)),
	}
	err = s.queryRow(ctx, `
		INSERT INTO PFX_api_keys (user_id, name, hint, key_hash, scopes, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		key.UserID, key.Name, key.Hint, key.KeyHash[:], string(raw), rec.CreatedAt.Unix(), toUnix(key.ExpiresAt)).Scan(&rec.ID)
	if isUniqueViolation(err) {
		return nil, passgate.ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

const apiKeyColumns = `SELECT id, user_id, name, hint, scopes, created_at, last_used_at, expires_at FROM PFX_api_keys`

func scanAPIKey(row scanner) (*passgate.APIKeyRecord, error) {
	var k passgate.APIKeyRecord
	var scopes string
	var created, used, expires int64
	if err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.Hint, &scopes, &created, &used, &expires); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(scopes), &k.Scopes); err != nil || k.Scopes == nil {
		k.Scopes = []string{}
	}
	k.CreatedAt, k.LastUsedAt, k.ExpiresAt = fromUnix(created), fromUnix(used), fromUnix(expires)
	return &k, nil
}

func (s *Store) APIKeyByHash(ctx context.Context, keyHash [32]byte) (*passgate.APIKeyRecord, error) {
	k, err := scanAPIKey(s.queryRow(ctx, apiKeyColumns+` WHERE key_hash = ?`, keyHash[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, passgate.ErrNotFound
	}
	return k, err
}

func (s *Store) APIKeysByUser(ctx context.Context, userID int64) ([]*passgate.APIKeyRecord, error) {
	rows, err := s.query(ctx, apiKeyColumns+` WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*passgate.APIKeyRecord
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) TouchAPIKey(ctx context.Context, id int64, now time.Time) error {
	_, err := s.exec(ctx, `UPDATE PFX_api_keys SET last_used_at = ? WHERE id = ?`, now.Truncate(time.Second).Unix(), id)
	return err
}

func (s *Store) DeleteAPIKey(ctx context.Context, userID, id int64) error {
	res, err := s.exec(ctx, `DELETE FROM PFX_api_keys WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return passgate.ErrNotFound
	}
	return nil
}

// hitsKept is how long hits are kept at most, whatever window asks for them.
const hitsKept = 24 * time.Hour

var (
	_ passgate.EphemeralStore = (*Store)(nil)
	_ passgate.HitReleaser    = (*Store)(nil)
)

// sweepEphemeral drops what has expired, now and then (one write in 256).
func (s *Store) sweepEphemeral(ctx context.Context, now time.Time) error {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil || b[0] != 0 {
		return nil
	}
	if _, err := s.exec(ctx, `DELETE FROM PFX_ephemeral WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return err
	}
	_, err := s.exec(ctx, `DELETE FROM PFX_ephemeral_hits WHERE at <= ?`, now.Add(-hitsKept).UnixMilli())
	return err
}

// Put keeps value under key until expires (passgate.EphemeralStore).
func (s *Store) Put(ctx context.Context, key string, value []byte, now, expires time.Time) error {
	if err := s.sweepEphemeral(ctx, now); err != nil {
		return err
	}
	if value == nil {
		value = []byte{}
	}
	_, err := s.exec(ctx, `INSERT INTO PFX_ephemeral (key, value, expires_at) VALUES (?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at`,
		key, value, expires.UnixMilli())
	return err
}

// PutNew keeps value under key only if no live value is there (passgate.EphemeralStore).
func (s *Store) PutNew(ctx context.Context, key string, value []byte, now, expires time.Time) (bool, error) {
	if err := s.sweepEphemeral(ctx, now); err != nil {
		return false, err
	}
	if value == nil {
		value = []byte{}
	}
	res, err := s.exec(ctx, `INSERT INTO PFX_ephemeral (key, value, expires_at) VALUES (?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
		WHERE PFX_ephemeral.expires_at <= ?`,
		key, value, expires.UnixMilli(), now.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Take removes the value under key and returns it if live (passgate.EphemeralStore).
func (s *Store) Take(ctx context.Context, key string, now time.Time) ([]byte, bool, error) {
	var value []byte
	var expires int64
	err := s.queryRow(ctx, `DELETE FROM PFX_ephemeral WHERE key = ? RETURNING value, expires_at`, key).Scan(&value, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if now.UnixMilli() >= expires {
		return nil, false, nil
	}
	return value, true, nil
}

// Hits counts key's hits in the last window (passgate.EphemeralStore).
func (s *Store) Hits(ctx context.Context, key string, now time.Time, window time.Duration) (int, error) {
	var n int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM PFX_ephemeral_hits WHERE key = ? AND at > ?`,
		key, now.Add(-window).UnixMilli()).Scan(&n)
	return n, err
}

// Hit counts a hit for key if it had fewer than max in the last window (passgate.EphemeralStore).
func (s *Store) Hit(ctx context.Context, key string, now time.Time, window time.Duration, max int) (bool, error) {
	if err := s.sweepEphemeral(ctx, now); err != nil {
		return false, err
	}
	cutoff := now.Add(-window).UnixMilli()
	if _, err := s.exec(ctx, `DELETE FROM PFX_ephemeral_hits WHERE key = ? AND at <= ?`,
		key, min(cutoff, now.Add(-hitsKept).UnixMilli())); err != nil {
		return false, err
	}
	res, err := s.exec(ctx, `INSERT INTO PFX_ephemeral_hits (key, at)
		SELECT ?, ? WHERE (SELECT COUNT(*) FROM PFX_ephemeral_hits WHERE key = ? AND at > ?) < ?`,
		key, now.UnixMilli(), key, cutoff, max)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Unhit gives back key's latest hit (passgate.HitReleaser).
func (s *Store) Unhit(ctx context.Context, key string) error {
	_, err := s.exec(ctx, `DELETE FROM PFX_ephemeral_hits WHERE rowid =
		(SELECT rowid FROM PFX_ephemeral_hits WHERE key = ? ORDER BY at DESC LIMIT 1)`, key)
	return err
}

// Clear forgets the value and the hits under key (passgate.EphemeralStore).
func (s *Store) Clear(ctx context.Context, key string) error {
	if _, err := s.exec(ctx, `DELETE FROM PFX_ephemeral WHERE key = ?`, key); err != nil {
		return err
	}
	_, err := s.exec(ctx, `DELETE FROM PFX_ephemeral_hits WHERE key = ?`, key)
	return err
}

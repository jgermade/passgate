use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use uuid::Uuid;

use crate::crypto::{hash_token, random_token};
use crate::error::{AuthError, Result};
use crate::store::{
    AuthStore, DBSC_ROTATION_GRACE_SECS, PasskeyRecord, Session, User, normalize_email,
};

/// SQLite-backed [`AuthStore`] with automatic migrations, foreign keys, and WAL mode.
///
/// DBSC public keys live directly on the `sessions` table, so revoking or purging
/// a session (or disabling/deleting its user) atomically removes the bound key.
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

const MIGRATIONS: &[&str] = &[
    r#"
    CREATE TABLE users (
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
        credential    TEXT NOT NULL,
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
        dbsc_alg            TEXT
    );
    CREATE INDEX sessions_user ON sessions(user_id);
    CREATE UNIQUE INDEX sessions_dbsc_id ON sessions(dbsc_id) WHERE dbsc_id IS NOT NULL;
    "#,
    r#"
    ALTER TABLE sessions ADD COLUMN prev_token_hash BLOB;
    ALTER TABLE sessions ADD COLUMN prev_token_expires_at INTEGER NOT NULL DEFAULT 0;
    CREATE INDEX sessions_prev_token ON sessions(prev_token_hash) WHERE prev_token_hash IS NOT NULL;
    "#,
];

fn map_err(err: rusqlite::Error) -> AuthError {
    if let rusqlite::Error::SqliteFailure(ref f, _) = err
        && f.code == ErrorCode::ConstraintViolation
    {
        return AuthError::Conflict;
    }
    AuthError::Store(err.to_string())
}

impl SqliteStore {
    /// Open (or create) a SQLite database at `path` and run pending migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path).map_err(map_err)?;
        Self::init(conn)
    }

    /// Open an in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(map_err)?;
        Self::init(conn)
    }

    fn init(mut conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;",
        )
        .map_err(map_err)?;

        let version: usize = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(map_err)?;
        for (idx, sql) in MIGRATIONS.iter().enumerate().skip(version) {
            let tx = conn.transaction().map_err(map_err)?;
            tx.execute_batch(sql).map_err(map_err)?;
            tx.execute_batch(&format!("PRAGMA user_version = {};", idx + 1))
                .map_err(map_err)?;
            tx.commit().map_err(map_err)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

fn scan_user(row: &Row<'_>, offset: usize) -> rusqlite::Result<User> {
    let raw_uuid: Vec<u8> = row.get(offset + 2)?;
    let webauthn_id = Uuid::from_slice(&raw_uuid).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            offset + 2,
            rusqlite::types::Type::Blob,
            Box::new(e),
        )
    })?;
    let disabled_int: i64 = row.get(offset + 3)?;
    Ok(User {
        id: row.get(offset)?,
        email: row.get(offset + 1)?,
        webauthn_id,
        disabled: disabled_int != 0,
        created_at: row.get(offset + 4)?,
        last_login_at: row.get(offset + 5)?,
    })
}

const SESSION_USER_SELECT: &str = "
    SELECT s.id, s.user_id, s.csrf_token, s.created_at, s.expires_at,
           s.idle_expires_at, s.absolute_expires_at, s.dbsc_id, s.dbsc_public_key, s.dbsc_alg,
           u.id, u.email, u.webauthn_id, u.disabled, u.created_at, u.last_login_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id ";

fn scan_session_user(row: &Row<'_>) -> rusqlite::Result<(Session, User)> {
    let sess = Session {
        id: row.get(0)?,
        user_id: row.get(1)?,
        csrf_token: row.get(2)?,
        created_at: row.get(3)?,
        expires_at: row.get(4)?,
        idle_expires_at: row.get(5)?,
        absolute_expires_at: row.get(6)?,
        dbsc_id: row.get(7)?,
        dbsc_public_key: row.get(8)?,
        dbsc_alg: row.get(9)?,
        prev_token_used: false,
        cookie_extended: false,
    };
    let user = scan_user(row, 10)?;
    Ok((sess, user))
}

#[async_trait]
impl AuthStore for SqliteStore {
    async fn ensure_user(&self, email: &str, now_unix: i64) -> Result<User> {
        let email = normalize_email(email);
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        if let Some(u) = conn
            .query_row(
                "SELECT id, email, webauthn_id, disabled, created_at, last_login_at FROM users WHERE email = ?1",
                params![email],
                |r| scan_user(r, 0),
            )
            .optional()
            .map_err(map_err)?
        {
            return Ok(u);
        }
        let webauthn_id = Uuid::new_v4();
        let res = conn.query_row(
            "INSERT INTO users (email, webauthn_id, created_at) VALUES (?1, ?2, ?3)
             RETURNING id, email, webauthn_id, disabled, created_at, last_login_at",
            params![email, webauthn_id.as_bytes().as_slice(), now_unix],
            |r| scan_user(r, 0),
        );
        match res {
            Ok(u) => Ok(u),
            Err(err) => match map_err(err) {
                AuthError::Conflict => conn
                    .query_row(
                        "SELECT id, email, webauthn_id, disabled, created_at, last_login_at FROM users WHERE email = ?1",
                        params![email],
                        |r| scan_user(r, 0),
                    )
                    .map_err(map_err),
                other => Err(other),
            },
        }
    }

    async fn user_by_id(&self, id: i64) -> Result<User> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            "SELECT id, email, webauthn_id, disabled, created_at, last_login_at FROM users WHERE id = ?1",
            params![id],
            |r| scan_user(r, 0),
        )
        .optional()
        .map_err(map_err)?
        .ok_or(AuthError::NotFound)
    }

    async fn user_by_email(&self, email: &str) -> Result<User> {
        let email = normalize_email(email);
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            "SELECT id, email, webauthn_id, disabled, created_at, last_login_at FROM users WHERE email = ?1",
            params![email],
            |r| scan_user(r, 0),
        )
        .optional()
        .map_err(map_err)?
        .ok_or(AuthError::NotFound)
    }

    async fn user_by_webauthn_id(&self, webauthn_id: Uuid) -> Result<User> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            "SELECT id, email, webauthn_id, disabled, created_at, last_login_at FROM users WHERE webauthn_id = ?1",
            params![webauthn_id.as_bytes().as_slice()],
            |r| scan_user(r, 0),
        )
        .optional()
        .map_err(map_err)?
        .ok_or(AuthError::NotFound)
    }

    async fn set_user_disabled(&self, user_id: i64, disabled: bool) -> Result<()> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        let n = tx
            .execute(
                "UPDATE users SET disabled = ?1 WHERE id = ?2",
                params![i64::from(disabled), user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        if disabled {
            tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])
                .map_err(map_err)?;
        }
        tx.commit().map_err(map_err)?;
        Ok(())
    }

    async fn delete_user(&self, user_id: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute("DELETE FROM users WHERE id = ?1", params![user_id])
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn add_passkey(
        &self,
        user_id: i64,
        name: &str,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<PasskeyRecord> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let id: i64 = conn
            .query_row(
                "INSERT INTO passkeys (user_id, credential_id, name, credential, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5) RETURNING id",
                params![user_id, credential_id, name, credential_json, now_unix],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        Ok(PasskeyRecord {
            id,
            user_id,
            credential_id: credential_id.to_vec(),
            name: name.to_string(),
            credential_json: credential_json.to_string(),
            created_at: now_unix,
            last_used_at: 0,
        })
    }

    async fn passkeys_by_user(&self, user_id: i64) -> Result<Vec<PasskeyRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn
            .prepare(
                "SELECT id, user_id, credential_id, name, credential, created_at, last_used_at
                 FROM passkeys WHERE user_id = ?1 ORDER BY created_at, id",
            )
            .map_err(map_err)?;
        let rows = stmt
            .query_map(params![user_id], |r| {
                Ok(PasskeyRecord {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    credential_id: r.get(2)?,
                    name: r.get(3)?,
                    credential_json: r.get(4)?,
                    created_at: r.get(5)?,
                    last_used_at: r.get(6)?,
                })
            })
            .map_err(map_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_err)?);
        }
        Ok(out)
    }

    async fn update_passkey(
        &self,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                "UPDATE passkeys SET credential = ?1, last_used_at = ?2 WHERE credential_id = ?3",
                params![credential_json, now_unix, credential_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn delete_passkey(&self, user_id: i64, passkey_id: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2",
                params![passkey_id, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
        max_ttl: Duration,
    ) -> Result<(String, Session)> {
        let abs_exp = now_unix + max_ttl.as_secs() as i64;
        let idle_exp = (now_unix + idle_ttl.as_secs() as i64).min(abs_exp);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);

        let token = random_token(32);
        let tok_hash = hash_token(&token);
        let sess = Session {
            id: random_token(16),
            user_id,
            csrf_token: random_token(32),
            created_at: now_unix,
            expires_at: cookie_exp,
            idle_expires_at: idle_exp,
            absolute_expires_at: abs_exp,
            dbsc_id: None,
            dbsc_public_key: None,
            dbsc_alg: None,
            prev_token_used: false,
            cookie_extended: false,
        };
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        tx.execute(
            "INSERT INTO sessions (id, token_hash, user_id, csrf_token, created_at, expires_at, idle_expires_at, absolute_expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                sess.id,
                tok_hash.as_slice(),
                sess.user_id,
                sess.csrf_token,
                sess.created_at,
                sess.expires_at,
                sess.idle_expires_at,
                sess.absolute_expires_at
            ],
        )
        .map_err(map_err)?;
        tx.execute(
            "UPDATE users SET last_login_at = ?1 WHERE id = ?2",
            params![now_unix, user_id],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok((token, sess))
    }

    async fn session_by_token(&self, token: &str, now_unix: i64) -> Result<(Session, User)> {
        let tok_hash = hash_token(token);
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        if let Some((sess, user)) = conn
            .query_row(
                &format!("{SESSION_USER_SELECT} WHERE s.token_hash = ?1"),
                params![tok_hash.as_slice()],
                scan_session_user,
            )
            .optional()
            .map_err(map_err)?
        {
            if user.disabled
                || now_unix >= sess.expires_at
                || now_unix >= sess.idle_expires_at
                || now_unix >= sess.absolute_expires_at
            {
                return Err(AuthError::NotFound);
            }
            return Ok((sess, user));
        }
        let (mut sess, user) = conn
            .query_row(
                &format!(
                    "{SESSION_USER_SELECT} WHERE s.prev_token_hash = ?1 AND s.prev_token_expires_at > ?2"
                ),
                params![tok_hash.as_slice(), now_unix],
                scan_session_user,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if user.disabled || now_unix >= sess.idle_expires_at || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        sess.prev_token_used = true;
        Ok((sess, user))
    }

    async fn session_by_id(&self, id: &str, now_unix: i64) -> Result<(Session, User)> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let (sess, user) = conn
            .query_row(
                &format!("{SESSION_USER_SELECT} WHERE s.id = ?1"),
                params![id],
                scan_session_user,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if user.disabled
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
            || (!sess.is_device_bound() && now_unix >= sess.expires_at)
        {
            return Err(AuthError::NotFound);
        }
        Ok((sess, user))
    }

    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> Result<(Session, User)> {
        if dbsc_id.is_empty() {
            return Err(AuthError::NotFound);
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let (sess, user) = conn
            .query_row(
                &format!("{SESSION_USER_SELECT} WHERE s.dbsc_id = ?1"),
                params![dbsc_id],
                scan_session_user,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if user.disabled
            || !sess.is_device_bound()
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        Ok((sess, user))
    }

    async fn bind_session_dbsc(
        &self,
        session_id: &str,
        alg: &str,
        pub_key_jwk: &[u8],
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        let (mut sess, user) = tx
            .query_row(
                &format!("{SESSION_USER_SELECT} WHERE s.id = ?1"),
                params![session_id],
                scan_session_user,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if user.disabled
            || now_unix >= sess.expires_at
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        if sess.is_device_bound() {
            return Err(AuthError::Conflict);
        }
        let new_token = random_token(32);
        let tok_hash = hash_token(&new_token);
        let dbsc_id = random_token(16);
        let idle_exp = (now_unix + idle_ttl.as_secs() as i64).min(sess.absolute_expires_at);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);
        let prev_exp = (now_unix + DBSC_ROTATION_GRACE_SECS)
            .min(sess.expires_at)
            .min(idle_exp);

        let n = tx
            .execute(
                "UPDATE sessions
                 SET prev_token_hash = token_hash, prev_token_expires_at = ?1,
                     token_hash = ?2, expires_at = ?3, idle_expires_at = ?4,
                     dbsc_id = ?5, dbsc_public_key = ?6, dbsc_alg = ?7
                 WHERE id = ?8 AND dbsc_public_key IS NULL",
                params![
                    prev_exp,
                    tok_hash.as_slice(),
                    cookie_exp,
                    idle_exp,
                    dbsc_id,
                    pub_key_jwk,
                    alg,
                    session_id
                ],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::Conflict);
        }
        tx.commit().map_err(map_err)?;
        sess.expires_at = cookie_exp;
        sess.idle_expires_at = idle_exp;
        sess.dbsc_id = Some(dbsc_id);
        sess.dbsc_public_key = Some(pub_key_jwk.to_vec());
        sess.dbsc_alg = Some(alg.to_string());
        Ok((new_token, sess))
    }

    async fn refresh_session_dbsc(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        let (mut sess, user) = tx
            .query_row(
                &format!("{SESSION_USER_SELECT} WHERE s.id = ?1"),
                params![session_id],
                scan_session_user,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if user.disabled
            || !sess.is_device_bound()
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        let new_token = random_token(32);
        let tok_hash = hash_token(&new_token);
        let idle_exp = (now_unix + idle_ttl.as_secs() as i64).min(sess.absolute_expires_at);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);

        let n = if now_unix < sess.expires_at {
            let prev_exp = (now_unix + DBSC_ROTATION_GRACE_SECS)
                .min(sess.expires_at)
                .min(idle_exp);
            tx.execute(
                "UPDATE sessions
                 SET prev_token_hash = token_hash, prev_token_expires_at = ?1,
                     token_hash = ?2, expires_at = ?3, idle_expires_at = ?4
                 WHERE id = ?5 AND dbsc_public_key IS NOT NULL",
                params![
                    prev_exp,
                    tok_hash.as_slice(),
                    cookie_exp,
                    idle_exp,
                    session_id
                ],
            )
            .map_err(map_err)?
        } else {
            tx.execute(
                "UPDATE sessions
                 SET prev_token_hash = NULL, prev_token_expires_at = 0,
                     token_hash = ?1, expires_at = ?2, idle_expires_at = ?3
                 WHERE id = ?4 AND dbsc_public_key IS NOT NULL",
                params![tok_hash.as_slice(), cookie_exp, idle_exp, session_id],
            )
            .map_err(map_err)?
        };
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        tx.commit().map_err(map_err)?;
        sess.expires_at = cookie_exp;
        sess.idle_expires_at = idle_exp;
        Ok((new_token, sess))
    }

    async fn rotate_session(
        &self,
        old_session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        let (mut sess, user) = tx
            .query_row(
                &format!("{SESSION_USER_SELECT} WHERE s.id = ?1"),
                params![old_session_id],
                scan_session_user,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if user.disabled
            || now_unix >= sess.expires_at
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        let new_id = random_token(16);
        let new_token = random_token(32);
        let tok_hash = hash_token(&new_token);
        let new_csrf = random_token(32);
        let idle_exp = (now_unix + idle_ttl.as_secs() as i64).min(sess.absolute_expires_at);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);

        let n = tx
            .execute(
                "UPDATE sessions
                 SET id = ?1, token_hash = ?2, prev_token_hash = NULL, prev_token_expires_at = 0,
                     csrf_token = ?3, expires_at = ?4, idle_expires_at = ?5
                 WHERE id = ?6",
                params![
                    new_id,
                    tok_hash.as_slice(),
                    new_csrf,
                    cookie_exp,
                    idle_exp,
                    old_session_id
                ],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        tx.commit().map_err(map_err)?;
        sess.id = new_id;
        sess.csrf_token = new_csrf;
        sess.expires_at = cookie_exp;
        sess.idle_expires_at = idle_exp;
        Ok((new_token, sess))
    }

    async fn extend_unbound_session(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<Option<i64>> {
        let new_idle = now_unix + idle_ttl.as_secs() as i64;
        let new_cookie = now_unix + cookie_ttl.as_secs() as i64;
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let out: Option<i64> = conn
            .query_row(
                "UPDATE sessions
                 SET idle_expires_at = CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END,
                     expires_at = CASE
                         WHEN ?2 < (CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END) THEN ?2
                         ELSE (CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END)
                     END
                 WHERE id = ?3 AND dbsc_public_key IS NULL
                   AND expires_at > ?4 AND idle_expires_at > ?4 AND absolute_expires_at > ?4
                 RETURNING expires_at",
                params![new_idle, new_cookie, session_id, now_unix],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        Ok(out)
    }

    async fn touch_session_idle(
        &self,
        session_id: &str,
        now_unix: i64,
        idle_ttl: Duration,
    ) -> Result<()> {
        let new_idle = now_unix + idle_ttl.as_secs() as i64;
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "UPDATE sessions
             SET idle_expires_at = CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END
             WHERE id = ?2 AND idle_expires_at > ?3 AND absolute_expires_at > ?3",
            params![new_idle, session_id, now_unix],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn delete_session(&self, session_id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute("DELETE FROM sessions WHERE id = ?1", params![session_id])
            .map_err(map_err)?;
        Ok(())
    }

    async fn delete_expired_sessions(&self, now_unix: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                "DELETE FROM sessions
                 WHERE absolute_expires_at <= ?1
                    OR idle_expires_at <= ?1
                    OR (dbsc_public_key IS NULL AND expires_at <= ?1)",
                params![now_unix],
            )
            .map_err(map_err)?;
        Ok(n)
    }
}

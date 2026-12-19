use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use uuid::Uuid;

use crate::crypto::{hash_token, random_token};
use crate::error::{AuthError, Result};
use crate::store::{
    CredentialStore, DBSC_ROTATION_GRACE_SECS, PasskeyRecord, Session, SessionStore, TotpRecord,
    User, UserStore, normalize_email, normalize_username,
};

/// SQLite-backed [`AuthStore`] with versioned migrations, in a database of its own or in the
/// application's.
///
/// - [`SqliteStore::open`] / [`SqliteStore::open_in_memory`]: a database of its own (WAL mode,
///   foreign keys on).
/// - [`SqliteStore::from_connection`] / [`SqliteStore::shared`]: the application's database,
///   its connection handed over or shared, every table (and index) named with `table_prefix`
///   (`""` or e.g. `"auth_"`). No connection setting is changed but for the migrations' time.
///
/// Migrations are recorded in `{prefix}migrations` (a database from before, versioned with
/// `PRAGMA user_version`, is taken up where it was). Sessions and credentials keep no foreign
/// key to `{prefix}users`, so they can serve users kept elsewhere ([`crate::Stores`]).
///
/// DBSC public keys live directly on the `sessions` table, so revoking or purging a session
/// removes the bound key.
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    prefix: String,
}

const MIGRATIONS: &[&str] = &[
    r#"
    CREATE TABLE PFX_users (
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
        credential    TEXT NOT NULL,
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
        dbsc_alg            TEXT
    );
    CREATE INDEX PFX_sessions_user ON PFX_sessions(user_id);
    CREATE UNIQUE INDEX PFX_sessions_dbsc_id ON PFX_sessions(dbsc_id) WHERE dbsc_id IS NOT NULL;
    "#,
    r#"
    ALTER TABLE PFX_sessions ADD COLUMN prev_token_hash BLOB;
    ALTER TABLE PFX_sessions ADD COLUMN prev_token_expires_at INTEGER NOT NULL DEFAULT 0;
    CREATE INDEX PFX_sessions_prev_token ON PFX_sessions(prev_token_hash) WHERE prev_token_hash IS NOT NULL;
    "#,
    r#"
    CREATE TABLE PFX_users_v3 (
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
    );
    "#,
    r#"
    ALTER TABLE PFX_sessions ADD COLUMN bearer INTEGER NOT NULL DEFAULT 0;
    "#,
    // Sessions and credentials without a foreign key to users: they can serve users kept
    // elsewhere; `PassGate::delete_user` removes them itself.
    r#"
    CREATE TABLE PFX_passkeys_v5 (
        id            INTEGER PRIMARY KEY,
        user_id       INTEGER NOT NULL,
        credential_id BLOB NOT NULL UNIQUE,
        name          TEXT NOT NULL,
        credential    TEXT NOT NULL,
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
        dbsc_alg              TEXT,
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
    ALTER TABLE PFX_user_totp_v5 RENAME TO PFX_user_totp;
    "#,
    r#"
    ALTER TABLE PFX_sessions ADD COLUMN last_used_at INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE PFX_sessions ADD COLUMN client_ip TEXT;
    ALTER TABLE PFX_sessions ADD COLUMN user_agent TEXT;
    UPDATE PFX_sessions SET last_used_at = created_at;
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
    /// Open (or create) a SQLite database of its own at `path` and run pending migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path).map_err(map_err)?;
        Self::own(conn)
    }

    /// Open an in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(map_err)?;
        Self::own(conn)
    }

    fn own(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(map_err)?;
        Self::shared(Arc::new(Mutex::new(conn)), "")
    }

    /// Keep `passgate`'s tables in the application's database, on a connection handed over:
    /// every table and index named with `table_prefix` (letters, digits and `_`; may be empty).
    pub fn from_connection(conn: Connection, table_prefix: &str) -> Result<Self> {
        Self::shared(Arc::new(Mutex::new(conn)), table_prefix)
    }

    /// As [`Self::from_connection`], on a connection the application goes on using (take the
    /// lock for as short as you can: the store takes it for each of its calls).
    pub fn shared(conn: Arc<Mutex<Connection>>, table_prefix: &str) -> Result<Self> {
        if !table_prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(AuthError::InvalidConfig(
                "table_prefix may only hold letters, digits and '_'".into(),
            ));
        }
        {
            let mut guard = conn.lock().expect("sqlite lock poisoned");
            migrate(&mut guard, table_prefix)?;
        }
        Ok(Self {
            conn,
            prefix: table_prefix.to_string(),
        })
    }

    /// The connection the store works on (shared with the application's own queries).
    pub fn connection(&self) -> Arc<Mutex<Connection>> {
        self.conn.clone()
    }

    /// The table prefix, `""` for none.
    pub fn table_prefix(&self) -> &str {
        &self.prefix
    }

    /// A statement with its tables' names prefixed.
    fn q(&self, sql: &str) -> String {
        sql.replace("PFX_", &self.prefix)
    }
}

/// Run the migrations `{prefix}migrations` does not list yet, each in its own transaction, with
/// foreign keys off meanwhile (as SQLite asks of a table's rebuild) and restored after.
fn migrate(conn: &mut Connection, prefix: &str) -> Result<()> {
    let q = |sql: &str| sql.replace("PFX_", prefix);
    conn.execute_batch(&q("CREATE TABLE IF NOT EXISTS PFX_migrations (
            version    INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );"))
        .map_err(map_err)?;
    let mut done: i64 = conn
        .query_row(
            &q("SELECT COALESCE(MAX(version), 0) FROM PFX_migrations"),
            [],
            |r| r.get(0),
        )
        .map_err(map_err)?;
    // A database of its own from before the migrations table: `PRAGMA user_version` counted them.
    if done == 0 && prefix.is_empty() {
        let legacy: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(map_err)?;
        let has_users: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users')",
                [],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        if legacy > 0 && has_users {
            for version in 1..=legacy.min(MIGRATIONS.len() as i64) {
                conn.execute(
                    "INSERT INTO migrations (version, applied_at) VALUES (?1, 0)",
                    params![version],
                )
                .map_err(map_err)?;
            }
            done = legacy.min(MIGRATIONS.len() as i64);
        }
    }
    let done = usize::try_from(done).unwrap_or(0);
    if done >= MIGRATIONS.len() {
        return Ok(());
    }
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .map_err(map_err)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(map_err)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let run = (|| -> Result<()> {
        for (idx, sql) in MIGRATIONS.iter().enumerate().skip(done) {
            let tx = conn.transaction().map_err(map_err)?;
            tx.execute_batch(&q(sql)).map_err(map_err)?;
            tx.execute(
                &q("INSERT INTO PFX_migrations (version, applied_at) VALUES (?1, ?2)"),
                params![idx as i64 + 1, now],
            )
            .map_err(map_err)?;
            tx.commit().map_err(map_err)?;
        }
        Ok(())
    })();
    conn.execute_batch(&format!("PRAGMA foreign_keys = {foreign_keys};"))
        .map_err(map_err)?;
    run
}

const USER_SELECT_COLS: &str = "
    u.id, u.email, u.username, u.webauthn_id, u.disabled, u.created_at, u.last_login_at,
    u.email_verified_at, (u.password_hash != ''), COALESCE(t.confirmed_at > 0, 0) ";

const USER_FROM: &str = "
    FROM PFX_users u
    LEFT JOIN PFX_user_totp t ON t.user_id = u.id ";

fn scan_user(row: &Row<'_>, offset: usize) -> rusqlite::Result<User> {
    let raw_uuid: Vec<u8> = row.get(offset + 3)?;
    let webauthn_id = Uuid::from_slice(&raw_uuid).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            offset + 3,
            rusqlite::types::Type::Blob,
            Box::new(e),
        )
    })?;
    let username_raw: String = row.get(offset + 2)?;
    let disabled_int: i64 = row.get(offset + 4)?;
    let has_pw_int: i64 = row.get(offset + 8)?;
    let totp_int: i64 = row.get(offset + 9)?;
    Ok(User {
        id: row.get(offset)?,
        email: row.get(offset + 1)?,
        username: if username_raw.is_empty() {
            None
        } else {
            Some(username_raw)
        },
        webauthn_id,
        disabled: disabled_int != 0,
        created_at: row.get(offset + 5)?,
        last_login_at: row.get(offset + 6)?,
        email_verified_at: row.get(offset + 7)?,
        has_password: has_pw_int != 0,
        totp_enabled: totp_int != 0,
    })
}

fn scan_totp(row: &Row<'_>, offset: usize) -> rusqlite::Result<TotpRecord> {
    let rec_json: String = row.get(offset + 4)?;
    let recovery_hashes: Vec<String> = serde_json::from_str(&rec_json).unwrap_or_default();
    Ok(TotpRecord {
        user_id: row.get(offset)?,
        secret_enc: row.get(offset + 1)?,
        confirmed_at: row.get(offset + 2)?,
        last_step: row.get(offset + 3)?,
        recovery_hashes,
    })
}

const SESSION_SELECT: &str = "
    SELECT s.id, s.user_id, s.csrf_token, s.created_at, s.expires_at,
           s.idle_expires_at, s.absolute_expires_at, s.dbsc_id, s.dbsc_public_key, s.dbsc_alg,
           s.bearer, s.last_used_at, s.client_ip, s.user_agent
    FROM PFX_sessions s ";

fn scan_session(row: &Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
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
        bearer: row.get::<_, i64>(10)? != 0,
        last_used_at: row.get(11)?,
        client_ip: row.get(12)?,
        user_agent: row.get(13)?,
        prev_token_used: false,
        cookie_extended: false,
    })
}

fn query_user_by_id(conn: &Connection, prefix: &str, id: i64) -> Result<User> {
    let sql =
        format!("SELECT {USER_SELECT_COLS} {USER_FROM} WHERE u.id = ?1").replace("PFX_", prefix);
    conn.query_row(&sql, params![id], |r| scan_user(r, 0))
        .optional()
        .map_err(map_err)?
        .ok_or(AuthError::NotFound)
}

#[async_trait]
impl UserStore for SqliteStore {
    async fn ensure_user(&self, email: &str, now_unix: i64) -> Result<User> {
        let email = normalize_email(email);
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sel = self.q(&format!(
            "SELECT {USER_SELECT_COLS} {USER_FROM} WHERE u.email = ?1"
        ));
        if let Some(mut u) = conn
            .query_row(&sel, params![email], |r| scan_user(r, 0))
            .optional()
            .map_err(map_err)?
        {
            if u.email_verified_at == 0 {
                conn.execute(
                    &self.q("UPDATE PFX_users SET email_verified_at = ?1 WHERE id = ?2"),
                    params![now_unix, u.id],
                )
                .map_err(map_err)?;
                u.email_verified_at = now_unix;
            }
            return Ok(u);
        }
        let webauthn_id = Uuid::new_v4();
        let res = conn.execute(
            &self.q(
                "INSERT INTO PFX_users (email, webauthn_id, created_at, email_verified_at)
             VALUES (?1, ?2, ?3, ?3)",
            ),
            params![email, webauthn_id.as_bytes().as_slice(), now_unix],
        );
        match res {
            Ok(_) => {
                let id = conn.last_insert_rowid();
                query_user_by_id(&conn, &self.prefix, id)
            }
            Err(err) => match map_err(err) {
                AuthError::Conflict => conn
                    .query_row(&sel, params![email], |r| scan_user(r, 0))
                    .map_err(map_err),
                other => Err(other),
            },
        }
    }

    async fn create_user(
        &self,
        email: Option<&str>,
        username: Option<&str>,
        password_hash: Option<&str>,
        email_verified_at: i64,
        now_unix: i64,
    ) -> Result<User> {
        let email_norm = email.map(normalize_email).unwrap_or_default();
        let username_norm = username.map(normalize_username).unwrap_or_default();
        if email_norm.is_empty() && username_norm.is_empty() {
            return Err(AuthError::InvalidInput(
                "email or username is required".into(),
            ));
        }
        let pw_hash = password_hash.unwrap_or_default();
        let webauthn_id = Uuid::new_v4();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("INSERT INTO PFX_users (email, username, webauthn_id, created_at, email_verified_at, password_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)"),
            params![
                email_norm,
                username_norm,
                webauthn_id.as_bytes().as_slice(),
                now_unix,
                email_verified_at,
                pw_hash
            ],
        )
        .map_err(map_err)?;
        let id = conn.last_insert_rowid();
        query_user_by_id(&conn, &self.prefix, id)
    }

    async fn user_by_id(&self, id: i64) -> Result<User> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        query_user_by_id(&conn, &self.prefix, id)
    }

    async fn user_by_email(&self, email: &str) -> Result<User> {
        let email = normalize_email(email);
        if email.is_empty() {
            return Err(AuthError::NotFound);
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sql = self.q(&format!(
            "SELECT {USER_SELECT_COLS} {USER_FROM} WHERE u.email = ?1"
        ));
        conn.query_row(&sql, params![email], |r| scan_user(r, 0))
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)
    }

    async fn user_by_username(&self, username: &str) -> Result<User> {
        let username = normalize_username(username);
        if username.is_empty() {
            return Err(AuthError::NotFound);
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sql = self.q(&format!(
            "SELECT {USER_SELECT_COLS} {USER_FROM} WHERE u.username = ?1"
        ));
        conn.query_row(&sql, params![username], |r| scan_user(r, 0))
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)
    }

    async fn user_by_webauthn_id(&self, webauthn_id: Uuid) -> Result<User> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sql = self.q(&format!(
            "SELECT {USER_SELECT_COLS} {USER_FROM} WHERE u.webauthn_id = ?1"
        ));
        conn.query_row(&sql, params![webauthn_id.as_bytes().as_slice()], |r| {
            scan_user(r, 0)
        })
        .optional()
        .map_err(map_err)?
        .ok_or(AuthError::NotFound)
    }

    async fn user_password_hash(&self, user_id: i64) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let raw: String = conn
            .query_row(
                &self.q("SELECT password_hash FROM PFX_users WHERE id = ?1"),
                params![user_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        Ok(if raw.is_empty() { None } else { Some(raw) })
    }

    async fn set_user_password(&self, user_id: i64, password_hash: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q("UPDATE PFX_users SET password_hash = ?1 WHERE id = ?2"),
                params![password_hash, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn mark_email_verified(&self, user_id: i64, now_unix: i64) -> Result<User> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q("UPDATE PFX_users SET email_verified_at = CASE WHEN email_verified_at = 0 THEN ?1 ELSE email_verified_at END WHERE id = ?2"),
                params![now_unix, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        query_user_by_id(&conn, &self.prefix, user_id)
    }

    async fn set_user_email(&self, user_id: i64, email: &str, verified_at: i64) -> Result<User> {
        let email = normalize_email(email);
        if email.is_empty() {
            return Err(AuthError::InvalidInput("email is required".into()));
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q("UPDATE PFX_users SET email = ?1, email_verified_at = ?2 WHERE id = ?3"),
                params![email, verified_at, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        query_user_by_id(&conn, &self.prefix, user_id)
    }

    async fn set_user_disabled(&self, user_id: i64, disabled: bool) -> Result<()> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        let n = tx
            .execute(
                &self.q("UPDATE PFX_users SET disabled = ?1 WHERE id = ?2"),
                params![i64::from(disabled), user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        if disabled {
            tx.execute(
                &self.q("DELETE FROM PFX_sessions WHERE user_id = ?1"),
                params![user_id],
            )
            .map_err(map_err)?;
        }
        tx.commit().map_err(map_err)?;
        Ok(())
    }

    async fn delete_user(&self, user_id: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q("DELETE FROM PFX_users WHERE id = ?1"),
                params![user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn record_login(&self, user_id: i64, now_unix: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("UPDATE PFX_users SET last_login_at = ?1 WHERE id = ?2"),
            params![now_unix, user_id],
        )
        .map_err(map_err)?;
        Ok(())
    }
}

#[async_trait]
impl CredentialStore for SqliteStore {
    async fn set_totp_pending(&self, user_id: i64, secret_enc: &[u8]) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("INSERT INTO PFX_user_totp (user_id, secret_enc, confirmed_at, last_step, recovery_hashes)
             VALUES (?1, ?2, 0, 0, '[]')
             ON CONFLICT(user_id) DO UPDATE SET
               secret_enc = excluded.secret_enc,
               confirmed_at = 0,
               last_step = 0,
               recovery_hashes = '[]'"),
            params![user_id, secret_enc],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn confirm_totp(
        &self,
        user_id: i64,
        confirmed_at: i64,
        last_step: i64,
        recovery_hashes: &[String],
    ) -> Result<()> {
        let rec_json = serde_json::to_string(recovery_hashes)
            .map_err(|e| AuthError::Store(format!("encode recovery hashes: {e}")))?;
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q("UPDATE PFX_user_totp SET confirmed_at = ?1, last_step = ?2, recovery_hashes = ?3 WHERE user_id = ?4"),
                params![confirmed_at, last_step, rec_json, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn totp_by_user(&self, user_id: i64) -> Result<Option<TotpRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            &self.q("SELECT user_id, secret_enc, confirmed_at, last_step, recovery_hashes FROM PFX_user_totp WHERE user_id = ?1"),
            params![user_id],
            |r| scan_totp(r, 0),
        )
        .optional()
        .map_err(map_err)
    }

    async fn list_confirmed_totps(&self) -> Result<Vec<TotpRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn
            .prepare(&self.q(
                "SELECT t.user_id, t.secret_enc, t.confirmed_at, t.last_step, t.recovery_hashes
                 FROM PFX_user_totp t WHERE t.confirmed_at > 0",
            ))
            .map_err(map_err)?;
        let rows = stmt.query_map([], |r| scan_totp(r, 0)).map_err(map_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_err)?);
        }
        Ok(out)
    }

    async fn update_totp_step(&self, user_id: i64, last_step: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q(
                    "UPDATE PFX_user_totp SET last_step = MAX(last_step, ?1) WHERE user_id = ?2",
                ),
                params![last_step, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn consume_totp_recovery(&self, user_id: i64, code_hash: &str) -> Result<bool> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        let row: Option<(i64, String)> = tx
            .query_row(
                &self.q(
                    "SELECT confirmed_at, recovery_hashes FROM PFX_user_totp WHERE user_id = ?1",
                ),
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_err)?;
        let Some((confirmed_at, rec_json)) = row else {
            return Ok(false);
        };
        if confirmed_at <= 0 {
            return Ok(false);
        }
        let mut hashes: Vec<String> = serde_json::from_str(&rec_json).unwrap_or_default();
        let before = hashes.len();
        hashes.retain(|h| h != code_hash);
        if hashes.len() == before {
            return Ok(false);
        }
        let updated = serde_json::to_string(&hashes)
            .map_err(|e| AuthError::Store(format!("encode recovery hashes: {e}")))?;
        tx.execute(
            &self.q("UPDATE PFX_user_totp SET recovery_hashes = ?1 WHERE user_id = ?2"),
            params![updated, user_id],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(true)
    }

    async fn delete_totp(&self, user_id: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("DELETE FROM PFX_user_totp WHERE user_id = ?1"),
            params![user_id],
        )
        .map_err(map_err)?;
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
                &self.q("INSERT INTO PFX_passkeys (user_id, credential_id, name, credential, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5) RETURNING id"),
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
            .prepare(&self.q(
                "SELECT id, user_id, credential_id, name, credential, created_at, last_used_at
                 FROM PFX_passkeys WHERE user_id = ?1 ORDER BY created_at, id",
            ))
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
                &self.q("UPDATE PFX_passkeys SET credential = ?1, last_used_at = ?2 WHERE credential_id = ?3"),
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
                &self.q("DELETE FROM PFX_passkeys WHERE id = ?1 AND user_id = ?2"),
                params![passkey_id, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn delete_user_credentials(&self, user_id: i64) -> Result<()> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        tx.execute(
            &self.q("DELETE FROM PFX_user_totp WHERE user_id = ?1"),
            params![user_id],
        )
        .map_err(map_err)?;
        tx.execute(
            &self.q("DELETE FROM PFX_passkeys WHERE user_id = ?1"),
            params![user_id],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)
    }
}

#[async_trait]
impl SessionStore for SqliteStore {
    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
        max_ttl: Duration,
        bearer: bool,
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
            bearer,
            last_used_at: now_unix,
            client_ip: None,
            user_agent: None,
            prev_token_used: false,
            cookie_extended: false,
        };
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction().map_err(map_err)?;
        tx.execute(
            &self.q("INSERT INTO PFX_sessions (id, token_hash, user_id, csrf_token, created_at, expires_at, idle_expires_at, absolute_expires_at, bearer, last_used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?5)"),
            params![
                sess.id,
                tok_hash.as_slice(),
                sess.user_id,
                sess.csrf_token,
                sess.created_at,
                sess.expires_at,
                sess.idle_expires_at,
                sess.absolute_expires_at,
                i64::from(sess.bearer)
            ],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok((token, sess))
    }

    async fn session_by_token(&self, token: &str, now_unix: i64) -> Result<Session> {
        let tok_hash = hash_token(token);
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        if let Some(sess) = conn
            .query_row(
                &self.q(&format!("{SESSION_SELECT} WHERE s.token_hash = ?1")),
                params![tok_hash.as_slice()],
                scan_session,
            )
            .optional()
            .map_err(map_err)?
        {
            if now_unix >= sess.expires_at
                || now_unix >= sess.idle_expires_at
                || now_unix >= sess.absolute_expires_at
            {
                return Err(AuthError::NotFound);
            }
            return Ok(sess);
        }
        let mut sess = conn
            .query_row(
                &self.q(&format!(
                    "{SESSION_SELECT} WHERE s.prev_token_hash = ?1 AND s.prev_token_expires_at > ?2"
                )),
                params![tok_hash.as_slice(), now_unix],
                scan_session,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if now_unix >= sess.idle_expires_at || now_unix >= sess.absolute_expires_at {
            return Err(AuthError::NotFound);
        }
        sess.prev_token_used = true;
        Ok(sess)
    }

    async fn session_by_id(&self, id: &str, now_unix: i64) -> Result<Session> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sess = conn
            .query_row(
                &self.q(&format!("{SESSION_SELECT} WHERE s.id = ?1")),
                params![id],
                scan_session,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
            || (!sess.is_device_bound() && now_unix >= sess.expires_at)
        {
            return Err(AuthError::NotFound);
        }
        Ok(sess)
    }

    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> Result<Session> {
        if dbsc_id.is_empty() {
            return Err(AuthError::NotFound);
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sess = conn
            .query_row(
                &self.q(&format!("{SESSION_SELECT} WHERE s.dbsc_id = ?1")),
                params![dbsc_id],
                scan_session,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if !sess.is_device_bound()
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        Ok(sess)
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
        let mut sess = tx
            .query_row(
                &self.q(&format!("{SESSION_SELECT} WHERE s.id = ?1")),
                params![session_id],
                scan_session,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if now_unix >= sess.expires_at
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
                &self.q("UPDATE PFX_sessions
                 SET prev_token_hash = token_hash, prev_token_expires_at = ?1,
                     token_hash = ?2, expires_at = ?3, idle_expires_at = ?4,
                     dbsc_id = ?5, dbsc_public_key = ?6, dbsc_alg = ?7, last_used_at = ?9
                 WHERE id = ?8 AND dbsc_public_key IS NULL"),
                params![
                    prev_exp,
                    tok_hash.as_slice(),
                    cookie_exp,
                    idle_exp,
                    dbsc_id,
                    pub_key_jwk,
                    alg,
                    session_id,
                    now_unix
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
        let mut sess = tx
            .query_row(
                &self.q(&format!("{SESSION_SELECT} WHERE s.id = ?1")),
                params![session_id],
                scan_session,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if !sess.is_device_bound()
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
                &self.q("UPDATE PFX_sessions
                 SET prev_token_hash = token_hash, prev_token_expires_at = ?1,
                     token_hash = ?2, expires_at = ?3, idle_expires_at = ?4, last_used_at = ?6
                 WHERE id = ?5 AND dbsc_public_key IS NOT NULL"),
                params![
                    prev_exp,
                    tok_hash.as_slice(),
                    cookie_exp,
                    idle_exp,
                    session_id,
                    now_unix
                ],
            )
            .map_err(map_err)?
        } else {
            tx.execute(
                &self.q("UPDATE PFX_sessions
                 SET prev_token_hash = NULL, prev_token_expires_at = 0,
                     token_hash = ?1, expires_at = ?2, idle_expires_at = ?3, last_used_at = ?5
                 WHERE id = ?4 AND dbsc_public_key IS NOT NULL"),
                params![
                    tok_hash.as_slice(),
                    cookie_exp,
                    idle_exp,
                    session_id,
                    now_unix
                ],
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
        let mut sess = tx
            .query_row(
                &self.q(&format!("{SESSION_SELECT} WHERE s.id = ?1")),
                params![old_session_id],
                scan_session,
            )
            .optional()
            .map_err(map_err)?
            .ok_or(AuthError::NotFound)?;
        if now_unix >= sess.expires_at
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
                &self.q("UPDATE PFX_sessions
                 SET id = ?1, token_hash = ?2, prev_token_hash = NULL, prev_token_expires_at = 0,
                     csrf_token = ?3, expires_at = ?4, idle_expires_at = ?5, last_used_at = ?7
                 WHERE id = ?6"),
                params![
                    new_id,
                    tok_hash.as_slice(),
                    new_csrf,
                    cookie_exp,
                    idle_exp,
                    old_session_id,
                    now_unix
                ],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        tx.commit().map_err(map_err)?;
        sess.id = new_id;
        sess.csrf_token = new_csrf;
        sess.last_used_at = now_unix;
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
                &self.q("UPDATE PFX_sessions
                 SET idle_expires_at = CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END,
                     expires_at = CASE
                         WHEN ?2 < (CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END) THEN ?2
                         ELSE (CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END)
                     END,
                     last_used_at = ?4
                 WHERE id = ?3 AND dbsc_public_key IS NULL
                   AND expires_at > ?4 AND idle_expires_at > ?4 AND absolute_expires_at > ?4
                 RETURNING expires_at"),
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
            &self.q("UPDATE PFX_sessions
             SET idle_expires_at = CASE WHEN ?1 < absolute_expires_at THEN ?1 ELSE absolute_expires_at END,
                 last_used_at = ?3
             WHERE id = ?2 AND idle_expires_at > ?3 AND absolute_expires_at > ?3"),
            params![new_idle, session_id, now_unix],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn delete_session(&self, session_id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("DELETE FROM PFX_sessions WHERE id = ?1"),
            params![session_id],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn delete_expired_sessions(&self, now_unix: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q("DELETE FROM PFX_sessions
                 WHERE absolute_expires_at <= ?1
                    OR idle_expires_at <= ?1
                    OR (dbsc_public_key IS NULL AND expires_at <= ?1)"),
                params![now_unix],
            )
            .map_err(map_err)?;
        Ok(n)
    }

    async fn delete_user_sessions(&self, user_id: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("DELETE FROM PFX_sessions WHERE user_id = ?1"),
            params![user_id],
        )
        .map_err(map_err)
    }

    async fn sessions_by_user(&self, user_id: i64, now_unix: i64) -> Result<Vec<Session>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn
            .prepare(&self.q(&format!(
                "{SESSION_SELECT} WHERE s.user_id = ?1 AND s.idle_expires_at > ?2
                   AND s.absolute_expires_at > ?2
                   AND (s.dbsc_public_key IS NOT NULL OR s.expires_at > ?2)
                 ORDER BY s.created_at DESC, s.id"
            )))
            .map_err(map_err)?;
        let rows = stmt
            .query_map(params![user_id, now_unix], scan_session)
            .map_err(map_err)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(map_err)
    }

    async fn set_session_client(
        &self,
        session_id: &str,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("UPDATE PFX_sessions SET client_ip = NULLIF(?1, ''), user_agent = NULLIF(?2, '') WHERE id = ?3"),
            params![client_ip, user_agent, session_id],
        )
        .map_err(map_err)?;
        Ok(())
    }
}

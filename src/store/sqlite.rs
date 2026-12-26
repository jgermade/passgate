use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use uuid::Uuid;

use crate::crypto::{hash_token, random_token};
use crate::ephemeral::EphemeralStore;
use crate::error::{AuthError, Result};
use crate::store::{
    ApiKeyRecord, CredentialStore, DBSC_ROTATION_GRACE_SECS, NewApiKey, PasskeyRecord, Session,
    SessionStore, TotpRecord,
};

/// passgate's credentials and sessions in SQLite ([`CredentialStore`] and [`SessionStore`]),
/// with versioned migrations, in a database of its own or in the application's. Users are the
/// application's: join them with [`crate::Stores`], e.g.
/// `Stores::new(my_users, sqlite.clone(), sqlite)` (a clone shares the connection).
///
/// - [`SqliteStore::open`] / [`SqliteStore::open_in_memory`]: a database of its own (WAL mode,
///   foreign keys on).
/// - [`SqliteStore::from_connection`] / [`SqliteStore::shared`]: the application's database,
///   its connection handed over or shared, every table (and index) named with `table_prefix`
///   (`""` or e.g. `"auth_"`). No connection setting is changed but for the migrations' time.
///
/// Migrations are recorded in `{prefix}migrations` (a database from before, versioned with
/// `PRAGMA user_version`, is taken up where it was). A `{prefix}users` table from passgate 0.2
/// is left in place for the application to take its people from (dropped if empty); its
/// password hashes and WebAuthn handles move to passgate's own tables.
///
/// DBSC public keys live directly on the `sessions` table, so revoking or purging a session
/// removes the bound key.
#[derive(Clone)]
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
    // Users belong to the application: passgate keeps password hashes and WebAuthn user handles
    // by user id. A `users` table from before is left to the application (dropped if empty).
    r#"
    CREATE TABLE PFX_passwords (
        user_id INTEGER PRIMARY KEY,
        hash    TEXT NOT NULL
    );
    INSERT INTO PFX_passwords (user_id, hash)
        SELECT id, password_hash FROM PFX_users WHERE password_hash != '';
    CREATE TABLE PFX_webauthn_handles (
        user_id INTEGER PRIMARY KEY,
        handle  BLOB NOT NULL UNIQUE
    );
    INSERT INTO PFX_webauthn_handles (user_id, handle) SELECT id, webauthn_id FROM PFX_users;
    "#,
    // API keys: their SHA-256, never the key; scopes as a JSON array.
    r#"
    CREATE TABLE PFX_api_keys (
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
    CREATE INDEX PFX_api_keys_user ON PFX_api_keys (user_id);
    "#,
    // Short-lived state shared by every instance (`EphemeralStore`): values taken once, and hits.
    r#"
    CREATE TABLE PFX_ephemeral (
        key        TEXT PRIMARY KEY,
        value      BLOB NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE INDEX PFX_ephemeral_expiry ON PFX_ephemeral (expires_at);
    CREATE TABLE PFX_ephemeral_hits (
        key TEXT NOT NULL,
        at  INTEGER NOT NULL
    );
    CREATE INDEX PFX_ephemeral_hits_key ON PFX_ephemeral_hits (key, at);
    "#,
];

/// The migration that moved users out: once it has run, an empty `users` table is dropped.
const USERS_MOVED_OUT: usize = 7;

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
    run?;
    if done < USERS_MOVED_OUT {
        let empty: bool = conn
            .query_row(&q("SELECT NOT EXISTS (SELECT 1 FROM PFX_users)"), [], |r| {
                r.get(0)
            })
            .map_err(map_err)?;
        if empty {
            conn.execute_batch(&q("DROP TABLE PFX_users;"))
                .map_err(map_err)?;
        }
    }
    Ok(())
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

#[async_trait]
impl CredentialStore for SqliteStore {
    async fn password_hash(&self, user_id: i64) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            &self.q("SELECT hash FROM PFX_passwords WHERE user_id = ?1"),
            params![user_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_err)
    }

    async fn set_password_hash(&self, user_id: i64, password_hash: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        if password_hash.is_empty() {
            conn.execute(
                &self.q("DELETE FROM PFX_passwords WHERE user_id = ?1"),
                params![user_id],
            )
            .map_err(map_err)?;
            return Ok(());
        }
        conn.execute(
            &self.q("INSERT INTO PFX_passwords (user_id, hash) VALUES (?1, ?2)
                     ON CONFLICT (user_id) DO UPDATE SET hash = excluded.hash"),
            params![user_id, password_hash],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn webauthn_handle(&self, user_id: i64) -> Result<Option<Uuid>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let raw: Option<Vec<u8>> = conn
            .query_row(
                &self.q("SELECT handle FROM PFX_webauthn_handles WHERE user_id = ?1"),
                params![user_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        raw.map(|b| {
            Uuid::from_slice(&b).map_err(|e| AuthError::Store(format!("webauthn handle: {e}")))
        })
        .transpose()
    }

    async fn set_webauthn_handle(&self, user_id: i64, handle: Uuid) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q(
                "INSERT INTO PFX_webauthn_handles (user_id, handle) VALUES (?1, ?2)
                     ON CONFLICT (user_id) DO NOTHING",
            ),
            params![user_id, handle.as_bytes().as_slice()],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn user_id_by_webauthn_handle(&self, handle: Uuid) -> Result<i64> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            &self.q("SELECT user_id FROM PFX_webauthn_handles WHERE handle = ?1"),
            params![handle.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_err)?
        .ok_or(AuthError::NotFound)
    }

    async fn set_totp_pending(&self, user_id: i64, secret_enc: &[u8]) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn.execute(
            &self.q("INSERT INTO PFX_user_totp (user_id, secret_enc, confirmed_at, last_step, recovery_hashes)
             VALUES (?1, ?2, 0, 0, '[]')
             ON CONFLICT(user_id) DO UPDATE SET
               secret_enc = excluded.secret_enc,
               confirmed_at = 0,
               last_step = 0,
               recovery_hashes = '[]'
             WHERE PFX_user_totp.confirmed_at = 0"),
            params![user_id, secret_enc],
        )
        .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::Conflict);
        }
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
        for table in [
            "PFX_passkeys",
            "PFX_passwords",
            "PFX_webauthn_handles",
            "PFX_api_keys",
        ] {
            tx.execute(
                &self.q(&format!("DELETE FROM {table} WHERE user_id = ?1")),
                params![user_id],
            )
            .map_err(map_err)?;
        }
        tx.commit().map_err(map_err)
    }

    async fn add_api_key(&self, key: NewApiKey<'_>) -> Result<ApiKeyRecord> {
        let NewApiKey {
            user_id,
            name,
            hint,
            key_hash,
            scopes,
            created_at,
            expires_at,
        } = key;
        let scopes_json =
            serde_json::to_string(scopes).map_err(|e| AuthError::Store(e.to_string()))?;
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let id: i64 = conn
            .query_row(
                &self.q("INSERT INTO PFX_api_keys (user_id, name, hint, key_hash, scopes, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) RETURNING id"),
                params![user_id, name, hint, &key_hash[..], scopes_json, created_at, expires_at],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        Ok(ApiKeyRecord {
            id,
            user_id,
            name: name.to_string(),
            hint: hint.to_string(),
            scopes: scopes.to_vec(),
            created_at,
            last_used_at: 0,
            expires_at,
        })
    }

    async fn api_key_by_hash(&self, key_hash: &[u8; 32]) -> Result<ApiKeyRecord> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            &self.q(&format!("{API_KEY_COLUMNS} WHERE key_hash = ?1")),
            params![&key_hash[..]],
            api_key_row,
        )
        .optional()
        .map_err(map_err)?
        .ok_or(AuthError::NotFound)
    }

    async fn api_keys_by_user(&self, user_id: i64) -> Result<Vec<ApiKeyRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn
            .prepare(&self.q(&format!(
                "{API_KEY_COLUMNS} WHERE user_id = ?1 ORDER BY created_at, id"
            )))
            .map_err(map_err)?;
        let rows = stmt
            .query_map(params![user_id], api_key_row)
            .map_err(map_err)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_err)
    }

    async fn touch_api_key(&self, id: i64, now_unix: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("UPDATE PFX_api_keys SET last_used_at = ?2 WHERE id = ?1"),
            params![id, now_unix],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn delete_api_key(&self, user_id: i64, id: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn
            .execute(
                &self.q("DELETE FROM PFX_api_keys WHERE id = ?1 AND user_id = ?2"),
                params![id, user_id],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }
}

const API_KEY_COLUMNS: &str = "SELECT id, user_id, name, hint, scopes, created_at, last_used_at, expires_at FROM PFX_api_keys";

fn api_key_row(r: &Row<'_>) -> rusqlite::Result<ApiKeyRecord> {
    let scopes: String = r.get(4)?;
    Ok(ApiKeyRecord {
        id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        hint: r.get(3)?,
        scopes: serde_json::from_str(&scopes).unwrap_or_default(),
        created_at: r.get(5)?,
        last_used_at: r.get(6)?,
        expires_at: r.get(7)?,
    })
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

/// How long hits are kept at most, whatever window asks for them: a day.
const HITS_KEPT_SECS: i64 = 86_400;

impl SqliteStore {
    /// Now and then (one write in 256), drop what has expired.
    fn sweep_ephemeral(&self, conn: &Connection, now_unix: i64) -> Result<()> {
        if rand::random::<u8>() != 0 {
            return Ok(());
        }
        conn.execute(
            &self.q("DELETE FROM PFX_ephemeral WHERE expires_at <= ?1"),
            params![now_unix],
        )
        .map_err(map_err)?;
        conn.execute(
            &self.q("DELETE FROM PFX_ephemeral_hits WHERE at <= ?1"),
            params![now_unix - HITS_KEPT_SECS],
        )
        .map_err(map_err)?;
        Ok(())
    }
}

/// Short-lived state in the same database, so every instance using it shares it.
#[async_trait]
impl EphemeralStore for SqliteStore {
    async fn put(&self, key: &str, value: Vec<u8>, now_unix: i64, expires_unix: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        self.sweep_ephemeral(&conn, now_unix)?;
        conn.execute(
            &self.q(
                "INSERT INTO PFX_ephemeral (key, value, expires_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at",
            ),
            params![key, value, expires_unix],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn put_new(
        &self,
        key: &str,
        value: Vec<u8>,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        self.sweep_ephemeral(&conn, now_unix)?;
        let n = conn
            .execute(
                &self.q(
                    "INSERT INTO PFX_ephemeral (key, value, expires_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
                     WHERE PFX_ephemeral.expires_at <= ?4",
                ),
                params![key, value, expires_unix, now_unix],
            )
            .map_err(map_err)?;
        Ok(n == 1)
    }

    async fn take(&self, key: &str, now_unix: i64) -> Result<Option<Vec<u8>>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row: Option<(Vec<u8>, i64)> = conn
            .query_row(
                &self.q("DELETE FROM PFX_ephemeral WHERE key = ?1 RETURNING value, expires_at"),
                params![key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_err)?;
        Ok(row
            .filter(|(_, expires_at)| now_unix < *expires_at)
            .map(|(value, _)| value))
    }

    async fn hits(&self, key: &str, now_unix: i64, window_secs: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n: i64 = conn
            .query_row(
                &self.q("SELECT COUNT(*) FROM PFX_ephemeral_hits WHERE key = ?1 AND at > ?2"),
                params![key, now_unix - window_secs],
                |row| row.get(0),
            )
            .map_err(map_err)?;
        Ok(n as usize)
    }

    async fn hit(&self, key: &str, now_unix: i64, window_secs: i64, max: usize) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        self.sweep_ephemeral(&conn, now_unix)?;
        let cutoff = now_unix - window_secs;
        conn.execute(
            &self.q("DELETE FROM PFX_ephemeral_hits WHERE key = ?1 AND at <= ?2"),
            params![key, cutoff.min(now_unix - HITS_KEPT_SECS)],
        )
        .map_err(map_err)?;
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        let n = conn
            .execute(
                &self.q(
                    "INSERT INTO PFX_ephemeral_hits (key, at)
                     SELECT ?1, ?2 WHERE (SELECT COUNT(*) FROM PFX_ephemeral_hits WHERE key = ?1 AND at > ?3) < ?4",
                ),
                params![key, now_unix, cutoff, max],
            )
            .map_err(map_err)?;
        Ok(n == 1)
    }

    async fn clear(&self, key: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("DELETE FROM PFX_ephemeral WHERE key = ?1"),
            params![key],
        )
        .map_err(map_err)?;
        conn.execute(
            &self.q("DELETE FROM PFX_ephemeral_hits WHERE key = ?1"),
            params![key],
        )
        .map_err(map_err)?;
        Ok(())
    }

    async fn unhit(&self, key: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            &self.q("DELETE FROM PFX_ephemeral_hits WHERE rowid =
                 (SELECT rowid FROM PFX_ephemeral_hits WHERE key = ?1 ORDER BY at DESC LIMIT 1)"),
            params![key],
        )
        .map_err(map_err)?;
        Ok(())
    }
}

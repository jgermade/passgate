#![cfg(feature = "sqlite")]

// passgate's tables in the application's own database: a prefix, its migrations table, and
// sessions and credentials for users kept elsewhere.

use std::sync::{Arc, Mutex};

use passgate::{
    AuthConfig, CredentialStore, MemoryMailer, MemoryStore, MockClock, PassGate, SessionStore,
    SqliteStore, Stores, UserStore,
};
use rusqlite::Connection;

fn tables(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[tokio::test]
async fn prefixed_tables_beside_the_application_s() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE songs (id INTEGER PRIMARY KEY, title TEXT); PRAGMA user_version = 7;",
    )
    .unwrap();
    let conn = Arc::new(Mutex::new(conn));
    let store = SqliteStore::shared(conn.clone(), "auth_").unwrap();
    assert_eq!(store.table_prefix(), "auth_");

    // Credentials by the application's user ids: a password, a WebAuthn handle.
    store.set_password_hash(1, "$argon2id$demo").await.unwrap();
    assert_eq!(
        store.password_hash(1).await.unwrap().as_deref(),
        Some("$argon2id$demo")
    );
    let handle = uuid::Uuid::new_v4();
    store.set_webauthn_handle(1, handle).await.unwrap();
    assert_eq!(store.user_id_by_webauthn_handle(handle).await.unwrap(), 1);
    assert!(matches!(
        store.set_webauthn_handle(2, handle).await,
        Err(passgate::AuthError::Conflict)
    ));

    {
        let guard = conn.lock().unwrap();
        let names = tables(&guard);
        for name in [
            "auth_migrations",
            "auth_passkeys",
            "auth_api_keys",
            "auth_ephemeral",
            "auth_ephemeral_hits",
            "auth_passwords",
            "auth_sessions",
            "auth_user_totp",
            "auth_webauthn_handles",
            "songs",
        ] {
            assert!(names.contains(&name.to_string()), "{name} in {names:?}");
        }
        // No users of passgate's own.
        assert!(!names.iter().any(|n| n.ends_with("users")), "{names:?}");
        // The application's own setting is left as it was.
        let version: i64 = guard
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 7);
        let applied: i64 = guard
            .query_row("SELECT COUNT(*) FROM auth_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(applied, 9);
        guard
            .execute("INSERT INTO songs (title) VALUES ('Fiction')", [])
            .unwrap();
    }

    // Opened again on the same database: nothing to run, the data kept.
    let again = SqliteStore::shared(conn.clone(), "auth_").unwrap();
    assert!(again.password_hash(1).await.unwrap().is_some());

    // Another prefix in the same database stays apart.
    let other = SqliteStore::shared(conn, "other_").unwrap();
    assert!(other.password_hash(1).await.unwrap().is_none());

    assert!(
        SqliteStore::from_connection(Connection::open_in_memory().unwrap(), "bad-prefix").is_err()
    );
}

#[tokio::test]
async fn a_passgate_0_2_database_moves_its_users_credentials_over() {
    let dir = std::env::temp_dir().join(format!("passgate-legacy-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    drop(SqliteStore::open(&dir).unwrap());
    // As a database from passgate 0.2, before the migrations table: six migrations counted by
    // user_version, and its own users with a password hash and a WebAuthn id.
    let handle = uuid::Uuid::new_v4();
    {
        let conn = Connection::open(&dir).unwrap();
        conn.execute_batch(
            "DROP TABLE migrations; DROP TABLE passwords; DROP TABLE webauthn_handles;
             DROP TABLE api_keys; DROP TABLE ephemeral; DROP TABLE ephemeral_hits;
             CREATE TABLE users (
                 id INTEGER PRIMARY KEY, email TEXT NOT NULL DEFAULT '',
                 username TEXT NOT NULL DEFAULT '', webauthn_id BLOB NOT NULL UNIQUE,
                 disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
                 last_login_at INTEGER NOT NULL DEFAULT 0,
                 email_verified_at INTEGER NOT NULL DEFAULT 0,
                 password_hash TEXT NOT NULL DEFAULT '');
             PRAGMA user_version = 6;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO users (id, email, webauthn_id, created_at, password_hash)
             VALUES (5, 'old@example.com', ?1, 1, '$argon2id$old')",
            [handle.as_bytes().as_slice()],
        )
        .unwrap();
    }
    let store = SqliteStore::open(&dir).unwrap();
    assert_eq!(
        store.password_hash(5).await.unwrap().as_deref(),
        Some("$argon2id$old")
    );
    assert_eq!(store.user_id_by_webauthn_handle(handle).await.unwrap(), 5);
    let conn = store.connection();
    let guard = conn.lock().unwrap();
    let applied: i64 = guard
        .query_row("SELECT COUNT(*) FROM migrations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(applied, 9);
    // The users are left for the application to take.
    let kept: i64 = guard
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, 1);
    drop(guard);
    let _ = std::fs::remove_file(&dir);
}

#[tokio::test]
async fn sessions_and_credentials_for_users_kept_elsewhere() {
    let users = MemoryStore::new();
    let user = users
        .create_user(Some("zoe@example.com"), None, 1_700_000_000, 1_700_000_000)
        .await
        .unwrap();
    let sqlite =
        SqliteStore::from_connection(Connection::open_in_memory().unwrap(), "pg_").unwrap();
    sqlite.set_totp_pending(user.id, b"secret").await.unwrap();
    assert!(sqlite.totp_by_user(user.id).await.unwrap().is_some());

    let store = Arc::new(Stores::new(
        users,
        sqlite,
        SqliteStore::open_in_memory().unwrap(),
    ));
    let cfg = AuthConfig::new("https://app.example.com", "App", vec![9u8; 32]).unwrap();
    let auth = PassGate::new(cfg, store.clone(), Arc::new(MemoryMailer::default()))
        .unwrap()
        .with_clock(Arc::new(MockClock::from_unix(1_700_000_000)));
    let started = auth.start_session(&user, None).await.unwrap();
    let (_, signed_in) = auth
        .authenticate_cookie(&started.cookie_token)
        .await
        .unwrap();
    assert_eq!(signed_in.id, user.id);

    auth.forget_user(user.id).await.unwrap();
    assert!(
        store
            .credentials
            .totp_by_user(user.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.sessions.delete_user_sessions(user.id).await.unwrap(),
        0
    );
}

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

    let user = store.ensure_user("ana@example.com", 1).await.unwrap();
    assert_eq!(
        store.user_by_email("ana@example.com").await.unwrap().id,
        user.id
    );
    // The address moves, and another account's address is refused.
    let moved = store
        .set_user_email(user.id, "Ana@New.example", 5)
        .await
        .unwrap();
    assert_eq!(
        (moved.email.as_str(), moved.email_verified_at),
        ("ana@new.example", 5)
    );
    let other = store.ensure_user("bo@example.com", 1).await.unwrap();
    assert!(matches!(
        store.set_user_email(other.id, "ana@new.example", 6).await,
        Err(passgate::AuthError::Conflict)
    ));
    store
        .set_user_email(user.id, "ana@example.com", 1)
        .await
        .unwrap();

    {
        let guard = conn.lock().unwrap();
        let names = tables(&guard);
        for name in [
            "auth_migrations",
            "auth_passkeys",
            "auth_sessions",
            "auth_user_totp",
            "auth_users",
            "songs",
        ] {
            assert!(names.contains(&name.to_string()), "{name} in {names:?}");
        }
        assert!(!names.contains(&"users".to_string()));
        // The application's own setting is left as it was.
        let version: i64 = guard
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 7);
        let applied: i64 = guard
            .query_row("SELECT COUNT(*) FROM auth_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(applied, 6);
        guard
            .execute("INSERT INTO songs (title) VALUES ('Fiction')", [])
            .unwrap();
    }

    // Opened again on the same database: nothing to run, the data kept.
    let again = SqliteStore::shared(conn.clone(), "auth_").unwrap();
    assert_eq!(
        again.user_by_email("ana@example.com").await.unwrap().id,
        user.id
    );

    // Another prefix in the same database stays apart.
    let other = SqliteStore::shared(conn, "other_").unwrap();
    assert!(other.user_by_email("ana@example.com").await.is_err());

    assert!(
        SqliteStore::from_connection(Connection::open_in_memory().unwrap(), "bad-prefix").is_err()
    );
}

#[tokio::test]
async fn a_database_versioned_with_user_version_is_taken_up() {
    let dir = std::env::temp_dir().join(format!("passgate-legacy-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    {
        let store = SqliteStore::open(&dir).unwrap();
        store.ensure_user("old@example.com", 1).await.unwrap();
    }
    // As a database from before the migrations table: four migrations, counted by user_version.
    {
        let conn = Connection::open(&dir).unwrap();
        conn.execute_batch("DROP TABLE migrations; PRAGMA user_version = 4;")
            .unwrap();
    }
    let store = SqliteStore::open(&dir).unwrap();
    assert!(store.user_by_email("old@example.com").await.is_ok());
    let conn = store.connection();
    let guard = conn.lock().unwrap();
    let applied: i64 = guard
        .query_row("SELECT COUNT(*) FROM migrations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(applied, 6);
    drop(guard);
    let _ = std::fs::remove_file(&dir);
}

#[tokio::test]
async fn sessions_and_credentials_for_users_kept_elsewhere() {
    let users = MemoryStore::new();
    let user = users
        .ensure_user("zoe@example.com", 1_700_000_000)
        .await
        .unwrap();
    let sqlite =
        SqliteStore::from_connection(Connection::open_in_memory().unwrap(), "pg_").unwrap();
    // The user is not in the SQLite store's own users table.
    assert!(sqlite.user_by_id(user.id).await.is_err());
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

    auth.delete_user(user.id).await.unwrap();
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

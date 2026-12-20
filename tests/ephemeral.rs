#![cfg(feature = "sqlite")]
//! Short-lived state behind `EphemeralStore`: the same behaviour in memory and in SQLite, and two
//! instances sharing one store as if behind a load balancer.

use std::sync::Arc;
use std::time::Duration;

use passgate::{
    AuthConfig, AuthError, EphemeralStore, Factor, Limit, MemoryEphemeral, MemoryMailer,
    MemoryStore, MockClock, PassGate, SqliteStore, Stores, UserStore,
};

async fn behaves(e: &dyn EphemeralStore) {
    // Values: replaced by put, kept once by put_new, taken once, gone when expired.
    e.put("a", b"1".to_vec(), 0, 100).await.unwrap();
    e.put("a", b"2".to_vec(), 0, 100).await.unwrap();
    assert!(!e.put_new("a", b"3".to_vec(), 50, 100).await.unwrap());
    assert_eq!(e.take("a", 50).await.unwrap(), Some(b"2".to_vec()));
    assert_eq!(e.take("a", 50).await.unwrap(), None);
    assert!(e.put_new("a", b"4".to_vec(), 50, 100).await.unwrap());
    assert_eq!(e.take("a", 100).await.unwrap(), None, "expired");
    e.put("b", b"1".to_vec(), 0, 100).await.unwrap();
    assert!(
        e.put_new("b", b"2".to_vec(), 100, 200).await.unwrap(),
        "an expired key is free"
    );
    assert_eq!(e.take("b", 150).await.unwrap(), Some(b"2".to_vec()));

    // Hits: counted up to max over a sliding window, cleared.
    assert!(e.hit("h", 10, 60, 2).await.unwrap());
    assert!(e.hit("h", 20, 60, 2).await.unwrap());
    assert!(!e.hit("h", 30, 60, 2).await.unwrap());
    assert_eq!(e.hits("h", 30, 60).await.unwrap(), 2);
    assert_eq!(e.hits("h", 75, 60).await.unwrap(), 1, "the first slid out");
    assert!(e.hit("h", 75, 60, 2).await.unwrap());
    assert_eq!(e.hits("other", 75, 60).await.unwrap(), 0);
    e.put("h", b"v".to_vec(), 0, 1000).await.unwrap();
    e.clear("h").await.unwrap();
    assert_eq!(e.hits("h", 75, 60).await.unwrap(), 0);
    assert_eq!(e.take("h", 75).await.unwrap(), None);
}

#[tokio::test]
async fn memory_and_sqlite_behave_alike() {
    behaves(&MemoryEphemeral::new()).await;
    behaves(&SqliteStore::open_in_memory().unwrap()).await;
}

#[tokio::test]
async fn two_instances_share_codes_limits_and_step_ups() {
    let mut cfg = AuthConfig::new("https://app.example.com", "App", vec![7u8; 32]).unwrap();
    cfg.primary_factors = vec![Factor::EmailOtp];
    cfg.step_up_factors = vec![Factor::EmailOtp];
    cfg.rate_limits.codes_per_email = Limit::new(2, Duration::from_secs(60));
    // Users are the application's (in memory here); sessions and the short-lived state in one
    // SQLite database both instances use.
    let users = MemoryStore::new();
    users
        .create_user(Some("a@example.com"), None, 1, 1)
        .await
        .unwrap();
    let sqlite = SqliteStore::open_in_memory().unwrap();
    let store = Arc::new(Stores::new(users, sqlite.clone(), sqlite.clone()));
    let shared: Arc<dyn EphemeralStore> = Arc::new(sqlite);
    let mailer = Arc::new(MemoryMailer::new());
    let clock = Arc::new(MockClock::now());
    let instance = || {
        PassGate::new(cfg.clone(), store.clone(), mailer.clone())
            .unwrap()
            .with_clock(clock.clone())
            .with_ephemeral(shared.clone())
    };
    let (a, b) = (instance(), instance());

    // A code asked of one instance is checked by the other, once.
    let (_, flow) = a
        .start_email_login("a@example.com", "1.1.1.1", None)
        .await
        .unwrap();
    let code = mailer.last().unwrap().code;
    assert!(matches!(
        b.finish_email_login(&flow, "000000", None).await,
        Err(AuthError::InvalidCode)
    ));
    let started = b.finish_email_login(&flow, &code, None).await.unwrap();
    assert!(matches!(
        a.finish_email_login(&flow, &code, None).await,
        Err(AuthError::CodeExpired)
    ));

    // The limit on codes per address is counted across both: two, then none.
    b.start_email_login("a@example.com", "2.2.2.2", None)
        .await
        .unwrap();
    assert!(matches!(
        a.start_email_login("a@example.com", "3.3.3.3", None).await,
        Err(AuthError::RateLimited)
    ));

    // A step-up granted by one instance is accepted by the other, once.
    clock.advance(Duration::from_secs(61));
    let user = started.user.clone();
    let sess = started.session.clone();
    let (_, flow) = a
        .start_step_up_email(&sess, &user, "4.4.4.4", None)
        .await
        .unwrap();
    let code = mailer.last().unwrap().code;
    let done = b
        .finish_step_up_email(&sess, &user, &flow, &code)
        .await
        .unwrap();
    let token = done.step_up_token.clone();
    assert!(
        a.verify_step_up(&done.session, &user, Some(&token))
            .await
            .is_ok()
    );
    assert!(
        b.verify_step_up(&done.session, &user, Some(&token))
            .await
            .is_err()
    );
}

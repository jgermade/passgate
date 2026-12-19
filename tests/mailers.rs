// passgate hands each code to the application's Mailer, with what it is for and in which
// language; the included mailers only log, record or swap.

use std::sync::Arc;

use passgate::{AuthConfig, CodePurpose, EmailCode, LogMailer, Mailer, MemoryStore, PassGate};

#[tokio::test]
async fn log_mailer_prints_and_never_fails() {
    let msg = EmailCode::new(
        "a@example.com",
        "123456",
        std::time::Duration::from_secs(600),
        CodePurpose::SignIn,
    );
    LogMailer::new().send_code(msg).await.unwrap();
}

#[tokio::test]
async fn codes_carry_their_purpose_and_locale_and_the_mailer_swaps() {
    use passgate::{MemoryMailer, SwappableMailer};
    let first = Arc::new(MemoryMailer::new());
    let second = Arc::new(MemoryMailer::new());
    let mailer = Arc::new(SwappableMailer::new(first.clone()));
    let cfg = AuthConfig::new("https://app.example.com", "PassGate", vec![0x11; 32]).unwrap();
    let auth = PassGate::new(cfg, Arc::new(MemoryStore::new()), mailer.clone()).unwrap();

    auth.start_email_login("alice@example.com", "127.0.0.1", Some("es"))
        .await
        .unwrap();
    let sent = first.last().expect("sent by the first mailer");
    assert_eq!(sent.purpose, CodePurpose::SignIn);
    assert_eq!(sent.locale.as_deref(), Some("es"));
    assert_eq!(sent.user_id, None);

    mailer.set(second.clone());
    auth.start_email_login("bob@example.com", "127.0.0.2", None)
        .await
        .unwrap();
    assert_eq!(first.all().len(), 1);
    assert_eq!(
        second.last().expect("sent by the second").to,
        "bob@example.com"
    );
}

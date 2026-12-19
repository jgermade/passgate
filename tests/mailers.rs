use std::sync::Arc;
use std::time::Duration;

use passgate::{
    AuthConfig, CodePurpose, EmailCode, EmailTemplate, Mailer, MailerConfig, MemoryStore, PassGate,
    SendmailMailer,
};

#[test]
fn email_template_renders_and_escapes_html() {
    let tpl = EmailTemplate::new(
        "App <Prod> & Co",
        Some("https://app.example.com/?a=1&b=2".into()),
    );
    let rendered = tpl.render(&EmailCode::new(
        "alice@example.com",
        "482910",
        Duration::from_secs(600),
        CodePurpose::SignIn,
    ));
    assert!(rendered.subject.contains("482910"));
    assert!(rendered.text.contains("482910"));
    assert!(rendered.text.contains("10 minutes"));
    assert!(rendered.html.contains("App &lt;Prod&gt; &amp; Co"));
    assert!(rendered.html.contains("a=1&amp;b=2"));
    assert!(!rendered.html.contains("<Prod>"));
}

#[tokio::test]
async fn sendmail_mailer_pipes_rfc5322_message_and_blocks_header_injection() {
    let dir = tempfile::tempdir().unwrap();
    let out_file = dir.path().join("captured.eml");
    let args_file = dir.path().join("args.txt");
    let script_path = dir.path().join("fake-sendmail.sh");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = format!(
            "#!/bin/sh\necho \"$@\" > \"{}\"\ncat > \"{}\"\n",
            args_file.display(),
            out_file.display()
        );
        std::fs::write(&script_path, script).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let tpl = EmailTemplate::new("PassGate", Some("https://app.example.com".into()));
    // Header injection in `from` is rejected at construction time.
    assert!(
        SendmailMailer::new(
            "no-reply@example.com\r\nBcc: evil@attacker.com".into(),
            script_path.clone(),
            tpl.clone()
        )
        .is_err()
    );

    let cfg: MailerConfig = serde_json::from_value(serde_json::json!({
        "type": "sendmail",
        "from": "PassGate <no-reply@example.com>",
        "path": script_path,
    }))
    .unwrap();
    let mailer = cfg.build(tpl.clone()).unwrap();

    // Header injection in `to` is rejected at send time.
    assert!(
        mailer
            .send_code(EmailCode::new(
                "alice@example.com\nBcc: evil@attacker.com",
                "123456",
                Duration::from_secs(600),
                CodePurpose::SignIn
            ))
            .await
            .is_err()
    );

    // Valid send works through PassGate with Box<dyn Mailer>.
    let auth_cfg = AuthConfig::new("https://app.example.com", "PassGate", vec![0x11; 32]).unwrap();
    let auth = PassGate::new(auth_cfg, Arc::new(MemoryStore::new()), Arc::new(mailer)).unwrap();
    auth.start_email_login("alice@example.com", "127.0.0.1", None)
        .await
        .unwrap();

    let args = std::fs::read_to_string(&args_file).unwrap();
    assert_eq!(args.trim(), "-t -i");
    let eml = std::fs::read_to_string(&out_file).unwrap();
    assert!(eml.contains("From: PassGate <no-reply@example.com>\r\n"));
    assert!(eml.contains("To: alice@example.com\r\n"));
    assert!(eml.contains("Content-Type: multipart/alternative;"));
    assert!(eml.contains("Content-Type: text/plain; charset=utf-8"));
    assert!(eml.contains("Content-Type: text/html; charset=utf-8"));
}

#[tokio::test]
async fn log_mailer_builds_from_config() {
    let cfg: MailerConfig = serde_json::from_str(r#"{"type":"log"}"#).unwrap();
    let mailer = cfg.build(EmailTemplate::new("DevApp", None)).unwrap();
    mailer
        .send_code(EmailCode::new(
            "dev@example.com",
            "654321",
            Duration::from_secs(300),
            CodePurpose::SignIn,
        ))
        .await
        .unwrap();
}

#[cfg(feature = "smtp")]
#[tokio::test]
async fn smtp_mailer_sends_to_local_postfix_relay_and_defaults_ports() {
    use passgate::{SmtpConfig, SmtpMailer, SmtpTls};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    // Verify default ports per TLS mode.
    let c_starttls: SmtpConfig = serde_json::from_value(serde_json::json!({
        "host": "smtp.example.com",
        "from": "no-reply@example.com"
    }))
    .unwrap();
    assert_eq!(c_starttls.tls, SmtpTls::StartTls);
    assert_eq!(c_starttls.effective_port(), 587);

    let c_tls: SmtpConfig = serde_json::from_value(serde_json::json!({
        "host": "smtp.example.com",
        "tls": "tls",
        "from": "no-reply@example.com"
    }))
    .unwrap();
    assert_eq!(c_tls.effective_port(), 465);

    let c_none: SmtpConfig = serde_json::from_value(serde_json::json!({
        "host": "127.0.0.1",
        "tls": "none",
        "from": "no-reply@example.com"
    }))
    .unwrap();
    assert_eq!(c_none.effective_port(), 25);

    // Invalid config rejected.
    assert!(
        SmtpMailer::new(
            SmtpConfig {
                host: "".into(),
                port: None,
                tls: SmtpTls::StartTls,
                username: None,
                password: None,
                from: "no-reply@example.com".into(),
                timeout_secs: 5,
            },
            EmailTemplate::new("App", None)
        )
        .is_err()
    );

    // Minimal local SMTP server (simulating localhost Postfix on plain TCP).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader);
        writer
            .write_all(b"220 localhost ESMTP Postfix\r\n")
            .await
            .unwrap();

        let mut captured = String::new();
        let mut in_data = false;
        let mut line = String::new();
        loop {
            line.clear();
            let n = lines.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            if in_data {
                if line == ".\r\n" || line == ".\n" {
                    in_data = false;
                    writer.write_all(b"250 2.0.0 Ok: queued\r\n").await.unwrap();
                } else {
                    captured.push_str(&line);
                }
                continue;
            }
            let upper = line.to_uppercase();
            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                writer
                    .write_all(b"250-localhost\r\n250 8BITMIME\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("MAIL FROM:") || upper.starts_with("RCPT TO:") {
                writer.write_all(b"250 2.1.0 Ok\r\n").await.unwrap();
            } else if upper.starts_with("DATA") {
                in_data = true;
                writer
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("QUIT") {
                writer.write_all(b"221 2.0.0 Bye\r\n").await.unwrap();
                break;
            } else {
                writer.write_all(b"250 Ok\r\n").await.unwrap();
            }
        }
        captured
    });

    let cfg: MailerConfig = serde_json::from_value(serde_json::json!({
        "type": "smtp",
        "host": "127.0.0.1",
        "port": port,
        "tls": "none",
        "from": "PassGate <no-reply@example.com>"
    }))
    .unwrap();
    let mailer = cfg
        .build(EmailTemplate::new(
            "PassGate",
            Some("https://app.example.com".into()),
        ))
        .unwrap();
    mailer
        .send_code(EmailCode::new(
            "alice@example.com",
            "739201",
            Duration::from_secs(600),
            CodePurpose::SignIn,
        ))
        .await
        .unwrap();
    drop(mailer);

    let raw_eml = server.await.unwrap();
    assert!(raw_eml.contains("739201"));
    assert!(raw_eml.contains("alice@example.com"));
    assert!(raw_eml.contains("no-reply@example.com"));
}

#[cfg(feature = "mailgun")]
#[tokio::test]
async fn mailgun_mailer_supports_us_eu_and_sends_authenticated_form_request() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use passgate::{MailgunConfig, MailgunMailer, MailgunRegion};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Region endpoint selection (US and EU).
    let us = MailgunMailer::new(
        MailgunConfig {
            domain: "mg.example.com".into(),
            api_key: "key-us".into(),
            from: "no-reply@mg.example.com".into(),
            region: MailgunRegion::Us,
            base_url: None,
            timeout_secs: 5,
        },
        EmailTemplate::new("App", None),
    )
    .unwrap();
    assert_eq!(
        us.endpoint(),
        "https://api.mailgun.net/v3/mg.example.com/messages"
    );

    let eu = MailgunMailer::new(
        MailgunConfig {
            domain: "mg.example.eu".into(),
            api_key: "key-eu".into(),
            from: "no-reply@mg.example.eu".into(),
            region: MailgunRegion::Eu,
            base_url: None,
            timeout_secs: 5,
        },
        EmailTemplate::new("App", None),
    )
    .unwrap();
    assert_eq!(
        eu.endpoint(),
        "https://api.eu.mailgun.net/v3/mg.example.eu/messages"
    );

    // Local mock HTTP server capturing the Mailgun API request.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut captured = Vec::new();
        for status in ["200 OK", "401 Unauthorized"] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            captured.push(String::from_utf8_lossy(&buf[..n]).to_string());
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{{\"id\":\"<msg-1>\"}}"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        captured
    });

    let cfg: MailerConfig = serde_json::from_value(serde_json::json!({
        "type": "mailgun",
        "domain": "mg.example.com",
        "api_key": "key-secret123",
        "from": "PassGate <no-reply@mg.example.com>",
        "region": "eu",
        "base_url": format!("http://{addr}")
    }))
    .unwrap();
    let mailer = cfg
        .build(EmailTemplate::new(
            "PassGate",
            Some("https://app.example.com".into()),
        ))
        .unwrap();

    // First call succeeds (200 OK).
    mailer
        .send_code(EmailCode::new(
            "alice@example.com",
            "901827",
            Duration::from_secs(600),
            CodePurpose::SignIn,
        ))
        .await
        .unwrap();

    // Second call fails (401 Unauthorized -> AuthError::Mailer).
    assert!(
        mailer
            .send_code(EmailCode::new(
                "alice@example.com",
                "901827",
                Duration::from_secs(600),
                CodePurpose::SignIn
            ))
            .await
            .is_err()
    );

    let reqs = server.await.unwrap();
    let first = &reqs[0];
    let expected_auth = format!("Basic {}", STANDARD.encode("api:key-secret123"));
    assert!(first.starts_with("POST /v3/mg.example.com/messages HTTP/1.1"));
    assert!(
        first
            .to_lowercase()
            .contains(&format!("authorization: {}", expected_auth.to_lowercase())),
        "missing expected Basic Auth header in:\n{first}"
    );
    assert!(first.contains("to=alice%40example.com"));
    assert!(first.contains("901827"));
}

#[test]
fn each_purpose_is_worded_its_own_way() {
    let tpl = EmailTemplate::new("App", None);
    let code = |purpose| {
        tpl.render(&EmailCode::new(
            "a@example.com",
            "123456",
            Duration::from_secs(600),
            purpose,
        ))
    };
    assert!(code(CodePurpose::SignIn).subject.contains("sign-in code"));
    assert!(
        code(CodePurpose::VerifyEmail)
            .text
            .contains("verify your email address")
    );
    assert!(
        code(CodePurpose::ChangeEmail)
            .text
            .contains("confirm your new email address")
    );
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

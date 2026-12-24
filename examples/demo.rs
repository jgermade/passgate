//! A small passgate server for trying it out: sign in by email code at
//! http://localhost:3000, with the code printed in this terminal.
//!
//! ```sh
//! cargo run --example demo
//! curl -i -c jar -H 'Origin: http://localhost:3000' -H 'Content-Type: application/json' \
//!      -d '{"email":"you@example.com"}' http://localhost:3000/api/login/email
//! curl -i -b jar -c jar -H 'Origin: http://localhost:3000' -H 'Content-Type: application/json' \
//!      -d '{"code":"<the code>"}' http://localhost:3000/api/login/code
//! curl -b jar http://localhost:3000/api/account
//! ```
//!
//! passgate neither writes nor sends emails: the application gives it a [`Mailer`]. This
//! demo's writes each email, in English or Spanish by the request's language, and prints it
//! where a real one would hand it to SMTP, an email API or a queue.

use std::sync::Arc;

use async_trait::async_trait;
use passgate::{AuthConfig, CodePurpose, EmailCode, Mailer, MemoryStore, PassGate, Result};

/// The demo's mailer: writes the email and prints it.
struct TerminalMailer {
    app_name: String,
}

impl TerminalMailer {
    fn write(&self, msg: &EmailCode) -> (String, String) {
        let spanish = msg
            .locale
            .as_deref()
            .is_some_and(|l| l.to_ascii_lowercase().starts_with("es"));
        let mins = (msg.ttl.as_secs() / 60).max(1);
        let (app, code) = (&self.app_name, &msg.code);
        if spanish {
            let action = match msg.purpose {
                CodePurpose::SignIn | CodePurpose::SecondFactor => "entrar",
                CodePurpose::VerifyEmail => "verificar tu dirección",
                CodePurpose::ChangeEmail => "confirmar tu nueva dirección",
                CodePurpose::StepUp => "confirmar una acción sensible",
            };
            (
                format!("{code} es tu código de {app}"),
                format!("Usa {code} para {action}. Caduca en {mins} minutos."),
            )
        } else {
            let action = match msg.purpose {
                CodePurpose::SignIn | CodePurpose::SecondFactor => "sign in",
                CodePurpose::VerifyEmail => "verify your address",
                CodePurpose::ChangeEmail => "confirm your new address",
                CodePurpose::StepUp => "confirm a sensitive action",
            };
            (
                format!("{code} is your {app} code"),
                format!("Use {code} to {action}. It expires in {mins} minutes."),
            )
        }
    }
}

#[async_trait]
impl Mailer for TerminalMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        let (subject, body) = self.write(&msg);
        println!(
            "\n── email to {} ──\nSubject: {subject}\n\n{body}\n",
            msg.to
        );
        Ok(())
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    // A fixed secret is fine for a demo; load a stable 32+ byte one from the environment or
    // disk in production.
    let cfg = AuthConfig::new("http://localhost:3000", "Demo", vec![0x42u8; 32])?;
    let mailer = Arc::new(TerminalMailer {
        app_name: "Demo".into(),
    });
    // Every sign-in, failure, ended session and changed credential, as JSON in the terminal.
    let auth = Arc::new(
        PassGate::new(cfg, Arc::new(MemoryStore::new()), mailer)?.on_event(|event| {
            println!(
                "event: {}",
                serde_json::to_string(event).unwrap_or_default()
            )
        }),
    );

    let app = passgate::axum::router(auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("passgate demo on http://localhost:3000");
    // With each connection's address, for the limits per IP.
    let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app).await?;
    Ok(())
}

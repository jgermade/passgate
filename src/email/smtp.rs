use std::time::Duration;

use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart, SinglePart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};

use crate::email::{EmailCode, EmailTemplate, Mailer};
use crate::error::{AuthError, Result};

/// TLS transport mode for [`SmtpMailer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// Upgrade connection via STARTTLS (default, typically port 587).
    #[default]
    StartTls,
    /// Implicit TLS from the first byte (typically port 465).
    Tls,
    /// Plaintext SMTP without TLS (only for a trusted localhost relay such as local Postfix on port 25).
    None,
}

/// Configuration for [`SmtpMailer`] (Postfix, Gmail, Fastmail, SES SMTP, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    /// Optional port; defaults to `587` (`StartTls`), `465` (`Tls`), or `25` (`None`).
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: SmtpTls,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Sender header, e.g. `"My App <no-reply@example.com>"`.
    pub from: String,
    /// Connection/send timeout in seconds (default `30`).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    30
}

impl SmtpConfig {
    /// Effective SMTP port based on explicit `port` or [`SmtpTls`] default.
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(match self.tls {
            SmtpTls::StartTls => 587,
            SmtpTls::Tls => 465,
            SmtpTls::None => 25,
        })
    }
}

/// Async SMTP [`Mailer`] powered by `lettre` + `rustls` (zero OpenSSL dependency).
#[derive(Clone)]
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    template: EmailTemplate,
}

impl SmtpMailer {
    /// Build and validate an [`SmtpMailer`] from [`SmtpConfig`].
    pub fn new(cfg: SmtpConfig, template: EmailTemplate) -> Result<Self> {
        let host = cfg.host.trim();
        if host.is_empty() {
            return Err(AuthError::InvalidConfig("smtp host is required".into()));
        }
        let from: Mailbox = cfg
            .from
            .trim()
            .parse()
            .map_err(|e| AuthError::InvalidConfig(format!("invalid smtp from address: {e}")))?;

        let port = cfg.effective_port();
        let mut builder = match cfg.tls {
            SmtpTls::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
                .map_err(|e| AuthError::InvalidConfig(format!("smtp starttls config: {e}")))?,
            SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
                .map_err(|e| AuthError::InvalidConfig(format!("smtp tls config: {e}")))?,
            SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
        };
        builder = builder
            .port(port)
            .timeout(Some(Duration::from_secs(cfg.timeout_secs.max(1))));

        if let Some(user) = cfg
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let pass = cfg.password.clone().unwrap_or_default();
            builder = builder.credentials(Credentials::new(user.to_string(), pass));
        }

        Ok(Self {
            transport: builder.build(),
            from,
            template,
        })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        let to: Mailbox = msg
            .to
            .parse()
            .map_err(|e| AuthError::InvalidInput(format!("invalid recipient address: {e}")))?;
        let rendered = self.template.render(&msg);

        let email = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(rendered.subject)
            .multipart(
                MultiPart::alternative()
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_PLAIN)
                            .body(rendered.text),
                    )
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_HTML)
                            .body(rendered.html),
                    ),
            )
            .map_err(|e| AuthError::Mailer(format!("build smtp email: {e}")))?;

        self.transport
            .send(email)
            .await
            .map_err(|e| AuthError::Mailer(format!("smtp send: {e}")))?;
        Ok(())
    }
}

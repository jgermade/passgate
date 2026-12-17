use std::time::Duration;

use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::email::{EmailCode, EmailTemplate, Mailer, ensure_no_header_injection};
use crate::error::{AuthError, Result};

/// Mailgun API region.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailgunRegion {
    /// US endpoint (`https://api.mailgun.net`).
    #[default]
    Us,
    /// EU endpoint (`https://api.eu.mailgun.net`).
    Eu,
}

impl MailgunRegion {
    pub fn base_url(self) -> &'static str {
        match self {
            Self::Us => "https://api.mailgun.net",
            Self::Eu => "https://api.eu.mailgun.net",
        }
    }
}

/// Configuration for [`MailgunMailer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailgunConfig {
    /// Mailgun sending domain, e.g. `"mg.example.com"`.
    pub domain: String,
    /// Mailgun API key (sent via HTTP Basic Auth as `api:<api_key>`).
    pub api_key: String,
    /// Sender header, e.g. `"My App <no-reply@mg.example.com>"`.
    pub from: String,
    /// API region (`us` or `eu`, default `us`).
    #[serde(default)]
    pub region: MailgunRegion,
    /// Optional API base URL override (primarily for tests or proxies).
    #[serde(default)]
    pub base_url: Option<String>,
    /// HTTP request timeout in seconds (default `15`).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    15
}

/// Mailgun HTTP API [`Mailer`] supporting US & EU regions via `reqwest` + `rustls`.
#[derive(Clone)]
pub struct MailgunMailer {
    client: Client,
    endpoint: String,
    api_key: String,
    from: String,
    template: EmailTemplate,
}

impl MailgunMailer {
    /// Validate configuration and construct a [`MailgunMailer`].
    pub fn new(cfg: MailgunConfig, template: EmailTemplate) -> Result<Self> {
        let domain = cfg.domain.trim();
        if domain.is_empty() || domain.contains('/') || domain.contains(char::is_whitespace) {
            return Err(AuthError::InvalidConfig(
                "mailgun domain is required and must be a bare hostname".into(),
            ));
        }
        let api_key = cfg.api_key.trim();
        if api_key.is_empty() {
            return Err(AuthError::InvalidConfig(
                "mailgun api_key is required".into(),
            ));
        }
        let from = cfg.from.trim();
        if from.is_empty() {
            return Err(AuthError::InvalidConfig(
                "mailgun from address is required".into(),
            ));
        }
        ensure_no_header_injection("from", from)?;

        let base = cfg
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cfg.region.base_url())
            .trim_end_matches('/');

        let client = Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
            .build()
            .map_err(|e| AuthError::InvalidConfig(format!("mailgun http client: {e}")))?;

        Ok(Self {
            client,
            endpoint: format!("{base}/v3/{domain}/messages"),
            api_key: api_key.to_string(),
            from: from.to_string(),
            template,
        })
    }

    /// The resolved Mailgun messages endpoint URL.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[async_trait]
impl Mailer for MailgunMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        ensure_no_header_injection("to", &msg.to)?;
        let rendered = self.template.render(&msg);
        ensure_no_header_injection("subject", &rendered.subject)?;

        let form = [
            ("from", self.from.as_str()),
            ("to", msg.to.as_str()),
            ("subject", rendered.subject.as_str()),
            ("text", rendered.text.as_str()),
            ("html", rendered.html.as_str()),
        ];

        let resp = self
            .client
            .post(&self.endpoint)
            .basic_auth("api", Some(&self.api_key))
            .form(&form)
            .send()
            .await
            .map_err(|e| AuthError::Mailer(format!("mailgun request: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AuthError::Mailer(format!(
                "mailgun rejected message ({status}): {}",
                body.trim()
            )));
        }
        Ok(())
    }
}

// Package mailer provides built-in authgate.Mailer implementations for SMTP,
// local Postfix/sendmail, and the Mailgun HTTP API (US & EU), plus a
// config-driven factory.
package mailer

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"

	authgate "github.com/jgermade/authgate/go"
)

// Provider selects which email backend Config.Build creates.
type Provider string

const (
	ProviderLog      Provider = "log"
	ProviderSendmail Provider = "sendmail"
	ProviderSMTP     Provider = "smtp"
	ProviderMailgun  Provider = "mailgun"
)

// Config builds an authgate.Mailer from application configuration.
type Config struct {
	Provider Provider       `json:"provider" yaml:"provider"`
	AppName  string         `json:"app_name" yaml:"app_name"`
	From     string         `json:"from" yaml:"from"`
	Sendmail SendmailConfig `json:"sendmail" yaml:"sendmail"`
	SMTP     SMTPConfig     `json:"smtp" yaml:"smtp"`
	Mailgun  MailgunConfig  `json:"mailgun" yaml:"mailgun"`
}

// Build constructs the configured authgate.Mailer.
func (c Config) Build() (authgate.Mailer, error) {
	switch c.Provider {
	case "", ProviderLog:
		return authgate.LogMailer{}, nil
	case ProviderSendmail:
		cfg := c.Sendmail
		if cfg.From == "" {
			cfg.From = c.From
		}
		if cfg.AppName == "" {
			cfg.AppName = c.AppName
		}
		return NewSendmail(cfg)
	case ProviderSMTP:
		cfg := c.SMTP
		if cfg.From == "" {
			cfg.From = c.From
		}
		if cfg.AppName == "" {
			cfg.AppName = c.AppName
		}
		return NewSMTP(cfg)
	case ProviderMailgun:
		cfg := c.Mailgun
		if cfg.From == "" {
			cfg.From = c.From
		}
		if cfg.AppName == "" {
			cfg.AppName = c.AppName
		}
		return NewMailgun(cfg)
	default:
		return nil, fmt.Errorf("mailer: unknown provider %q", c.Provider)
	}
}

func validateHeaderValue(name, val string) error {
	if strings.ContainsAny(val, "\r\n") {
		return fmt.Errorf("mailer: %s must not contain CR or LF", name)
	}
	return nil
}

func parseFrom(raw string) (formatted, address string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("mailer: from address is required")
	}
	if err := validateHeaderValue("from", raw); err != nil {
		return "", "", err
	}
	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return "", "", fmt.Errorf("mailer: invalid from address: %w", err)
	}
	return addr.String(), addr.Address, nil
}

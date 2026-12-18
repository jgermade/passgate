package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

// SMTPTLS selects the transport security mode for SMTPMailer.
type SMTPTLS string

const (
	SMTPTLSStartTLS SMTPTLS = "starttls" // default, port 587
	SMTPTLSImplicit SMTPTLS = "tls"      // implicit TLS, port 465
	SMTPTLSNone     SMTPTLS = "none"     // plain local relay (e.g. Postfix on 127.0.0.1:25)
)

// SMTPConfig configures SMTPMailer.
type SMTPConfig struct {
	From      string        `json:"from" yaml:"from"`
	AppName   string        `json:"app_name" yaml:"app_name"`
	Host      string        `json:"host" yaml:"host"`
	Port      int           `json:"port" yaml:"port"`
	Username  string        `json:"username" yaml:"username"`
	Password  string        `json:"password" yaml:"password"`
	TLS       SMTPTLS       `json:"tls" yaml:"tls"`
	Timeout   time.Duration `json:"timeout" yaml:"timeout"`
	TLSConfig *tls.Config   `json:"-" yaml:"-"`
}

// SMTPMailer delivers OTP emails over SMTP (STARTTLS, implicit TLS, or plain
// local Postfix relay).
type SMTPMailer struct {
	fromHeader string
	fromAddr   string
	appName    string
	host       string
	port       int
	username   string
	password   string
	tlsMode    SMTPTLS
	timeout    time.Duration
	tlsConfig  *tls.Config
}

// NewSMTP validates cfg and returns an SMTPMailer.
func NewSMTP(cfg SMTPConfig) (*SMTPMailer, error) {
	fromHdr, fromAddr, err := parseFrom(cfg.From)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, errors.New("mailer: smtp host is required")
	}
	mode := cfg.TLS
	if mode == "" {
		mode = SMTPTLSStartTLS
	}
	port := cfg.Port
	switch mode {
	case SMTPTLSStartTLS:
		if port == 0 {
			port = 587
		}
	case SMTPTLSImplicit:
		if port == 0 {
			port = 465
		}
	case SMTPTLSNone:
		if port == 0 {
			port = 25
		}
	default:
		return nil, fmt.Errorf("mailer: unsupported smtp tls mode %q", mode)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &SMTPMailer{
		fromHeader: fromHdr,
		fromAddr:   fromAddr,
		appName:    cfg.AppName,
		host:       host,
		port:       port,
		username:   cfg.Username,
		password:   cfg.Password,
		tlsMode:    mode,
		timeout:    timeout,
		tlsConfig:  cfg.TLSConfig,
	}, nil
}

// Port returns the resolved SMTP port (including defaults).
func (m *SMTPMailer) Port() int { return m.port }

func (m *SMTPMailer) SendCode(ctx context.Context, msg passgate.EmailCode) error {
	if err := validateHeaderValue("to", msg.To); err != nil {
		return err
	}
	rendered := passgate.RenderCodeEmail(m.appName, msg)
	if err := validateHeaderValue("subject", rendered.Subject); err != nil {
		return err
	}
	raw := buildRFC5322(m.fromHeader, msg.To, rendered, time.Now().UTC())

	addr := net.JoinHostPort(m.host, strconv.Itoa(m.port))
	dialer := &net.Dialer{Timeout: m.timeout}
	tlsCfg := m.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}
	}

	var conn net.Conn
	var err error
	if m.tlsMode == SMTPTLSImplicit {
		td := tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = td.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(m.timeout))
	}

	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer c.Close()

	if m.tlsMode == SMTPTLSStartTLS {
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if m.username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.username, m.password, m.host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(m.fromAddr); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	if err := c.Rcpt(msg.To); err != nil {
		return fmt.Errorf("smtp rcpt to: %w", err)
	}
	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := wc.Write(raw); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return c.Quit()
}

var _ passgate.Mailer = (*SMTPMailer)(nil)

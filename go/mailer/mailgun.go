package mailer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	authgate "github.com/jgermade/authgate/go"
)

// MailgunRegion selects the Mailgun API endpoint region.
type MailgunRegion string

const (
	MailgunUS MailgunRegion = "us"
	MailgunEU MailgunRegion = "eu"
)

// MailgunConfig configures MailgunMailer.
type MailgunConfig struct {
	From    string        `json:"from" yaml:"from"`
	AppName string        `json:"app_name" yaml:"app_name"`
	Domain  string        `json:"domain" yaml:"domain"`
	APIKey  string        `json:"api_key" yaml:"api_key"`
	Region  MailgunRegion `json:"region" yaml:"region"`
	// BaseURL optionally overrides the Mailgun API base URL (e.g. in tests).
	BaseURL    string       `json:"base_url" yaml:"base_url"`
	HTTPClient *http.Client `json:"-" yaml:"-"`
}

// MailgunMailer delivers OTP codes using the Mailgun HTTP Messages API.
type MailgunMailer struct {
	from     string
	appName  string
	domain   string
	apiKey   string
	endpoint string
	client   *http.Client
}

// NewMailgun validates cfg and returns a MailgunMailer.
func NewMailgun(cfg MailgunConfig) (*MailgunMailer, error) {
	from, _, err := parseFrom(cfg.From)
	if err != nil {
		return nil, err
	}
	domain := strings.TrimSpace(cfg.Domain)
	if domain == "" || strings.ContainsAny(domain, "/?# \r\n") {
		return nil, errors.New("mailer: valid mailgun domain is required")
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("mailer: mailgun api_key is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		switch cfg.Region {
		case "", MailgunUS:
			base = "https://api.mailgun.net"
		case MailgunEU:
			base = "https://api.eu.mailgun.net"
		default:
			return nil, fmt.Errorf("mailer: unsupported mailgun region %q", cfg.Region)
		}
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &MailgunMailer{
		from:     from,
		appName:  cfg.AppName,
		domain:   domain,
		apiKey:   cfg.APIKey,
		endpoint: base + "/v3/" + domain + "/messages",
		client:   client,
	}, nil
}

// Endpoint returns the resolved Mailgun Messages API URL.
func (m *MailgunMailer) Endpoint() string { return m.endpoint }

func (m *MailgunMailer) SendCode(ctx context.Context, msg authgate.EmailCode) error {
	if err := validateHeaderValue("to", msg.To); err != nil {
		return err
	}
	rendered := authgate.RenderCodeEmail(m.appName, msg)
	form := url.Values{
		"from":    {m.from},
		"to":      {msg.To},
		"subject": {rendered.Subject},
		"text":    {rendered.Text},
		"html":    {rendered.HTML},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.SetBasicAuth("api", m.apiKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("mailgun request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("mailgun status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

var _ authgate.Mailer = (*MailgunMailer)(nil)

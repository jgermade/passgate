package mailer

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

// SendmailConfig configures SendmailMailer (compatible with Postfix, Exim, msmtp, OpenSMTPD).
type SendmailConfig struct {
	From    string `json:"from" yaml:"from"`
	AppName string `json:"app_name" yaml:"app_name"`
	// Binary path (defaults to "/usr/sbin/sendmail").
	Binary string `json:"binary" yaml:"binary"`
	// Args passed to Binary (defaults to ["-i", "-t"]).
	Args []string `json:"args" yaml:"args"`
}

// SendmailMailer delivers OTP codes by piping an RFC 5322 message to a local
// sendmail-compatible binary (such as Postfix).
type SendmailMailer struct {
	from    string
	appName string
	binary  string
	args    []string
}

// NewSendmail validates cfg and returns a SendmailMailer.
func NewSendmail(cfg SendmailConfig) (*SendmailMailer, error) {
	from, _, err := parseFrom(cfg.From)
	if err != nil {
		return nil, err
	}
	bin := strings.TrimSpace(cfg.Binary)
	if bin == "" {
		bin = "/usr/sbin/sendmail"
	}
	args := cfg.Args
	if len(args) == 0 {
		args = []string{"-i", "-t"}
	}
	return &SendmailMailer{
		from:    from,
		appName: cfg.AppName,
		binary:  bin,
		args:    append([]string(nil), args...),
	}, nil
}

func (m *SendmailMailer) SendCode(ctx context.Context, msg passgate.EmailCode) error {
	if err := validateHeaderValue("to", msg.To); err != nil {
		return err
	}
	rendered := passgate.RenderCodeEmail(m.appName, msg)
	if err := validateHeaderValue("subject", rendered.Subject); err != nil {
		return err
	}
	raw := buildRFC5322(m.from, msg.To, rendered, time.Now().UTC())
	cmd := exec.CommandContext(ctx, m.binary, m.args...)
	cmd.Stdin = bytes.NewReader(raw)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sendmail (%s): %w: %s", m.binary, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func buildRFC5322(from, to string, rendered passgate.RenderedEmail, now time.Time) []byte {
	boundary := "passgate-" + passgate.RandomToken(12)
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Subject: " + rendered.Subject + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n")
	b.WriteString("\r\n")
	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n\r\n")
	b.WriteString(strings.ReplaceAll(rendered.Text, "\n", "\r\n"))
	b.WriteString("\r\n--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/html; charset=utf-8\r\n\r\n")
	b.WriteString(rendered.HTML)
	b.WriteString("\r\n--" + boundary + "--\r\n")
	return []byte(b.String())
}

var _ passgate.Mailer = (*SendmailMailer)(nil)

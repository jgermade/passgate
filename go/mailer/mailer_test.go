package mailer_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/mailer"
)

func TestSendmailMailerPipesRFC5322AndBlocksCRLF(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "captured.eml")
	script := filepath.Join(dir, "fake-sendmail")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncat > \""+outFile+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	m, err := mailer.NewSendmail(mailer.SendmailConfig{
		From:    "PassGate <no-reply@example.com>",
		AppName: "PassGate",
		Binary:  script,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SendCode(context.Background(), passgate.EmailCode{
		To:   "alice@example.com",
		Code: "654321",
		TTL:  10 * time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if !strings.Contains(body, "To: alice@example.com") || !strings.Contains(body, "654321") {
		t.Fatalf("unexpected captured message:\n%s", body)
	}

	// Reject CRLF header injection.
	if err := m.SendCode(context.Background(), passgate.EmailCode{
		To:   "evil@example.com\r\nBcc: spy@evil.org",
		Code: "111111",
		TTL:  10 * time.Minute,
	}); err == nil {
		t.Fatal("CRLF injection in recipient was accepted")
	}
}

func TestSMTPMailerSendsToLocalRelayAndDefaultsPorts(t *testing.T) {
	mDefault, err := mailer.NewSMTP(mailer.SMTPConfig{
		From: "no-reply@example.com",
		Host: "smtp.example.com",
	})
	if err != nil || mDefault.Port() != 587 {
		t.Fatalf("default port = %d, err = %v", mDefault.Port(), err)
	}
	mTLS, err := mailer.NewSMTP(mailer.SMTPConfig{
		From: "no-reply@example.com",
		Host: "smtp.example.com",
		TLS:  mailer.SMTPTLSImplicit,
	})
	if err != nil || mTLS.Port() != 465 {
		t.Fatalf("implicit tls port = %d, err = %v", mTLS.Port(), err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		w := bufio.NewWriter(conn)
		r := bufio.NewReader(conn)
		writeLine := func(s string) {
			_, _ = w.WriteString(s + "\r\n")
			_ = w.Flush()
		}
		writeLine("220 localhost ESMTP ready")
		var dataBuf strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if strings.TrimRight(line, "\r\n") == "." {
					inData = false
					writeLine("250 OK")
					received <- dataBuf.String()
					continue
				}
				dataBuf.WriteString(line)
				continue
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				writeLine("250-localhost")
				writeLine("250 SIZE 10485760")
			case strings.HasPrefix(upper, "MAIL FROM:"), strings.HasPrefix(upper, "RCPT TO:"):
				writeLine("250 OK")
			case upper == "DATA":
				inData = true
				writeLine("354 Start mail input")
			case upper == "QUIT":
				writeLine("221 Bye")
				return
			default:
				writeLine("250 OK")
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	m, err := mailer.NewSMTP(mailer.SMTPConfig{
		From:    "PassGate <no-reply@example.com>",
		AppName: "PassGate",
		Host:    host,
		Port:    port,
		TLS:     mailer.SMTPTLSNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SendCode(context.Background(), passgate.EmailCode{
		To:   "bob@example.com",
		Code: "987654",
		TTL:  10 * time.Minute,
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-received:
		if !strings.Contains(msg, "987654") || !strings.Contains(msg, "To: bob@example.com") {
			t.Fatalf("unexpected SMTP payload:\n%s", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SMTP payload")
	}
}

func TestMailgunMailerUSAndEUAndConfigFactory(t *testing.T) {
	eu, err := mailer.NewMailgun(mailer.MailgunConfig{
		From:   "no-reply@mg.example.com",
		Domain: "mg.example.com",
		APIKey: "key-123",
		Region: mailer.MailgunEU,
	})
	if err != nil || eu.Endpoint() != "https://api.eu.mailgun.net/v3/mg.example.com/messages" {
		t.Fatalf("unexpected EU endpoint: %q err=%v", eu.Endpoint(), err)
	}

	var gotAuth, gotPath, gotTo, gotText string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = r.ParseForm()
		gotTo = r.FormValue("to")
		gotText = r.FormValue("text")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"<msg@mg.example.com>"}`))
	}))
	defer srv.Close()

	built, err := mailer.Config{
		Provider: mailer.ProviderMailgun,
		AppName:  "MyApp",
		From:     "MyApp <no-reply@mg.example.com>",
		Mailgun: mailer.MailgunConfig{
			Domain:  "mg.example.com",
			APIKey:  "secret-api-key",
			BaseURL: srv.URL,
		},
	}.Build()
	if err != nil {
		t.Fatal(err)
	}
	if err := built.SendCode(context.Background(), passgate.EmailCode{
		To:   "carol@example.com",
		Code: "246810",
		TTL:  10 * time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("api:secret-api-key"))
	if gotAuth != wantAuth || gotPath != "/v3/mg.example.com/messages" || gotTo != "carol@example.com" || !strings.Contains(gotText, "246810") {
		t.Fatalf("mailgun request mismatch: auth=%q path=%q to=%q text=%q", gotAuth, gotPath, gotTo, gotText)
	}
}

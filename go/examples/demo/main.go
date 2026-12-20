// Command demo is a small passgate server for trying it out: sign in by email
// code at http://localhost:3000, with the code printed in this terminal.
//
//	go run ./go/examples/demo
//	curl -i -c jar -H 'Origin: http://localhost:3000' -H 'Content-Type: application/json' \
//	     -d '{"email":"you@example.com"}' http://localhost:3000/api/login/email
//	curl -i -b jar -c jar -H 'Origin: http://localhost:3000' -H 'Content-Type: application/json' \
//	     -d '{"code":"<the code>"}' http://localhost:3000/api/login/code
//	curl -b jar http://localhost:3000/api/account
//
// passgate neither writes nor sends emails: the application gives it a Mailer.
// This demo's writes each email, in English or Spanish by the request's
// language, and prints it where a real one would hand it to SMTP, an email API
// or a queue.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	passgate "github.com/jgermade/passgate/go"
)

// terminalMailer writes each email and prints it.
type terminalMailer struct{ appName string }

func (m terminalMailer) write(msg passgate.EmailCode) (subject, body string) {
	mins := max(int(msg.TTL.Minutes()), 1)
	if strings.HasPrefix(strings.ToLower(msg.Locale), "es") {
		action := "entrar"
		switch msg.Purpose {
		case passgate.PurposeVerifyEmail:
			action = "verificar tu dirección"
		case passgate.PurposeChangeEmail:
			action = "confirmar tu nueva dirección"
		case passgate.PurposeStepUp:
			action = "confirmar una acción sensible"
		}
		return fmt.Sprintf("%s es tu código de %s", msg.Code, m.appName),
			fmt.Sprintf("Usa %s para %s. Caduca en %d minutos.", msg.Code, action, mins)
	}
	action := "sign in"
	switch msg.Purpose {
	case passgate.PurposeVerifyEmail:
		action = "verify your address"
	case passgate.PurposeChangeEmail:
		action = "confirm your new address"
	case passgate.PurposeStepUp:
		action = "confirm a sensitive action"
	}
	return fmt.Sprintf("%s is your %s code", msg.Code, m.appName),
		fmt.Sprintf("Use %s to %s. It expires in %d minutes.", msg.Code, action, mins)
}

func (m terminalMailer) SendCode(_ context.Context, msg passgate.EmailCode) error {
	subject, body := m.write(msg)
	fmt.Printf("\n── email to %s ──\nSubject: %s\n\n%s\n\n", msg.To, subject, body)
	return nil
}

func main() {
	// A fixed secret is fine for a demo; load a stable 32+ byte one from the
	// environment or disk in production.
	cfg := passgate.DefaultConfig("http://localhost:3000", "Demo", bytes.Repeat([]byte{0x42}, 32))
	// Every sign-in, failure, ended session and changed credential, as JSON in the terminal.
	svc, err := passgate.New(cfg, passgate.NewMemoryStore(), terminalMailer{appName: "Demo"},
		passgate.WithEventHook(func(_ context.Context, e passgate.Event) {
			raw, _ := json.Marshal(e)
			fmt.Println("event:", string(raw))
		}))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("passgate demo on http://localhost:3000")
	log.Fatal(http.ListenAndServe("127.0.0.1:3000", svc.Handler()))
}

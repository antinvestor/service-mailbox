// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/stretchr/testify/require"
)

type testLiteral struct{ *bytes.Reader }

func (l testLiteral) Size() int64 { return int64(l.Len()) }

func startIMAPTestServer(t *testing.T, username, password string) (string, int, *imapmemserver.User) {
	t.Helper()
	memServer := imapmemserver.New()
	user := imapmemserver.NewUser(username, password)
	require.NoError(t, user.Create("INBOX", nil))
	require.NoError(t, user.Create("Drafts", nil))
	memServer.AddUser(user)
	srv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memServer.NewSession(), nil, nil
		},
		InsecureAuth: true,
		Caps: imap.CapSet{
			imap.CapIMAP4rev1: {},
			imap.CapIMAP4rev2: {},
			imap.CapUIDPlus:   {},
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, user
}

func imapTestToken(t *testing.T, host string, port int, username, password string) string {
	t.Helper()
	raw, err := json.Marshal(ImapCredentials{
		IMAPHost: host, IMAPPort: port, IMAPTLSMode: "none",
		Username: username, Password: password, EmailAddress: "Candidate@Example.com",
	})
	require.NoError(t, err)
	return string(raw)
}

func TestIMAPCredentialsValidation(t *testing.T) {
	valid := ImapCredentials{
		IMAPHost: "imap.example.com", Username: "user@example.com",
		Password: "app-password", EmailAddress: "user@example.com",
	}
	require.NoError(t, valid.Validate())
	require.Equal(t, 993, valid.IMAPPort)
	require.Equal(t, "tls", valid.IMAPTLSMode)

	noTLS := valid
	noTLS.IMAPTLSMode = "none"
	require.ErrorContains(t, noTLS.Validate(), "loopback")

	loopback := noTLS
	loopback.IMAPPort = 0
	loopback.IMAPHost = "127.0.0.1"
	require.NoError(t, loopback.Validate())
	require.Equal(t, 143, loopback.IMAPPort)

	missingPassword := valid
	missingPassword.Password = ""
	require.ErrorContains(t, missingPassword.Validate(), "password")

	injection := valid
	injection.Password = "secret\r\nNOOP"
	require.ErrorContains(t, injection.Validate(), "password")

	badAddress := valid
	badAddress.EmailAddress = "not-an-address"
	require.ErrorContains(t, badAddress.Validate(), "email_address")

	smtpNoTLS := valid
	smtpNoTLS.SMTPHost = "smtp.example.com"
	smtpNoTLS.SMTPTLSMode = "none"
	require.ErrorContains(t, smtpNoTLS.Validate(), "smtp_tls_mode")
}

func TestIMAPAdapterReadSyncAndDrafts(t *testing.T) {
	ctx := context.Background()
	host, port, user := startIMAPTestServer(t, "candidate@example.com", "app-password")

	seed := "From: Recruiter <Recruiter@Employer.Test>\r\n" +
		"To: Candidate <candidate@example.com>, second@example.com\r\n" +
		"Cc: cc@example.com\r\n" +
		"Subject: Interview invite\r\n" +
		"Message-ID: <orig-1@employer.test>\r\n" +
		"Date: Wed, 30 Dec 2026 09:00:00 +0000\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n" +
		"\r\n" +
		"Hello from IMAP"
	_, err := user.Append("INBOX", testLiteral{bytes.NewReader([]byte(seed))}, &imap.AppendOptions{
		Time: time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC),
	})
	require.NoError(t, err)

	provider := NewIMAP()
	require.Equal(t, "imap", provider.Name())
	require.Equal(t, CapabilityRead|CapabilityDraft, provider.Capabilities()&(CapabilityRead|CapabilityDraft))
	require.False(t, provider.Capabilities()&CapabilitySend != 0)
	_, isSender := any(provider).(Sender)
	require.False(t, isSender, "IMAP/SMTP send remains out of scope")
	require.True(t, provider.GrantSupports([]string{ScopeImapRead}, CapabilityRead))
	require.False(t, provider.GrantSupports([]string{ScopeImapRead}, CapabilityDraft))
	require.True(t, provider.GrantSupports([]string{ScopeImapRead, ScopeImapDraft}, CapabilityDraft))
	require.Nil(t, provider.ScopesFor(CapabilitySend))
	require.Empty(t, provider.AuthURL("s", "c", "", CapabilityRead))

	token := imapTestToken(t, host, port, "candidate@example.com", "app-password")
	address, err := provider.Profile(ctx, token)
	require.NoError(t, err)
	require.Equal(t, "candidate@example.com", address)

	wrongToken := imapTestToken(t, host, port, "candidate@example.com", "wrong-password")
	_, err = provider.Profile(ctx, wrongToken)
	require.ErrorContains(t, err, "imap login failed")
	require.NotContains(t, err.Error(), "wrong-password")

	result, err := provider.ListMessages(ctx, token, "", time.Time{}, 10)
	require.NoError(t, err)
	require.Len(t, result.Messages, 1)
	msg := result.Messages[0]
	require.Equal(t, "recruiter@employer.test", msg.FromAddress)
	require.Equal(t, []string{"candidate@example.com", "second@example.com"}, msg.ToAddresses)
	require.Equal(t, []string{"cc@example.com"}, msg.CcAddresses)
	require.Equal(t, "Interview invite", msg.Subject)
	require.Equal(t, "orig-1@employer.test", msg.ThreadID)
	require.Equal(t, DirectionInbound, msg.Direction)
	require.Contains(t, msg.ProviderMessageID, ":")

	body, err := provider.FetchBody(ctx, token, msg.ProviderMessageID)
	require.NoError(t, err)
	require.Equal(t, "Hello from IMAP", strings.TrimSpace(body))

	in := DraftInput{
		ToAddresses: []string{"recruiter@employer.test"},
		CcAddresses: []string{"cc@example.com"},
		Subject:     "Re: Interview invite",
		BodyText:    "Thanks, Tuesday works.",
		InReplyTo: &ReplyRef{
			ProviderMessageID: msg.ProviderMessageID,
			ThreadID:          msg.ThreadID,
		},
	}
	created, err := provider.CreateDraft(ctx, token, "candidate@example.com", in)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(created.ProviderDraftID, "<"))
	require.True(t, strings.HasSuffix(created.ProviderDraftID, "@example.com>"))
	require.Equal(t, "orig-1@employer.test", created.ThreadID)
	require.NotEmpty(t, created.ProviderMessageID)

	updatedIn := in
	updatedIn.BodyText = "Edited reply"
	updated, err := provider.UpdateDraft(ctx, token, "candidate@example.com", created.ProviderDraftID, updatedIn)
	require.NoError(t, err)
	require.Equal(t, created.ProviderDraftID, updated.ProviderDraftID)
	require.NotEmpty(t, updated.ProviderMessageID)

	require.NoError(t, provider.DeleteDraft(ctx, token, created.ProviderDraftID))

	// Deleting an already-absent draft is idempotent.
	require.NoError(t, provider.DeleteDraft(ctx, token, created.ProviderDraftID))
}

func TestIMAPAdapterContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	provider := NewIMAP()
	_, err := provider.Profile(ctx, "{}")
	require.Error(t, err)
	_, err = provider.ListMessages(ctx, "{}", "", time.Time{}, 10)
	require.Error(t, err)
	require.NotContains(t, fmt.Sprint(err), "panic")
}

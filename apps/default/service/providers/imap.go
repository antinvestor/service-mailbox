// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package providers

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	gomail "github.com/emersion/go-message/mail"
	"github.com/pitabwire/util"
)

const (
	ScopeImapRead  = "imap.read"
	ScopeImapDraft = "imap.draft"

	imapTLSModeTLS      = "tls"
	imapTLSModeStartTLS = "starttls"
	imapTLSModeNone     = "none"
)

// ImapCredentials is the in-memory per-connection configuration for a generic
// IMAP/SMTP mailbox. Its non-secret part is stored on the connection row and
// its passwords are stored as a secret setting in the Settings Service; the
// combined value is never returned by the API.
type ImapCredentials struct {
	IMAPHost     string `json:"imap_host"`
	IMAPPort     int    `json:"imap_port"`
	IMAPTLSMode  string `json:"imap_tls_mode"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	EmailAddress string `json:"email_address,omitempty"`

	SMTPHost     string `json:"smtp_host,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty"`
	SMTPTLSMode  string `json:"smtp_tls_mode,omitempty"`
	SMTPUsername string `json:"smtp_username,omitempty"`
	SMTPPassword string `json:"smtp_password,omitempty"`
}

// ImapPublicConfig is the non-secret part of an IMAP/SMTP connection, stored
// on the mailbox connection and safe to expose to its owner.
type ImapPublicConfig struct {
	IMAPHost     string `json:"imap_host"`
	IMAPPort     int    `json:"imap_port"`
	IMAPTLSMode  string `json:"imap_tls_mode"`
	Username     string `json:"username"`
	EmailAddress string `json:"email_address,omitempty"`

	SMTPHost     string `json:"smtp_host,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty"`
	SMTPTLSMode  string `json:"smtp_tls_mode,omitempty"`
	SMTPUsername string `json:"smtp_username,omitempty"`
}

// ImapSecret is the write-only password material for an IMAP/SMTP
// connection, stored as a secret setting in the Settings Service.
type ImapSecret struct {
	Password     string `json:"password"`
	SMTPPassword string `json:"smtp_password,omitempty"`
}

// Public returns the non-secret configuration of the credentials.
func (c *ImapCredentials) Public() ImapPublicConfig {
	if c == nil {
		return ImapPublicConfig{}
	}
	return ImapPublicConfig{
		IMAPHost: c.IMAPHost, IMAPPort: c.IMAPPort, IMAPTLSMode: c.IMAPTLSMode,
		Username: c.Username, EmailAddress: c.EmailAddress,
		SMTPHost: c.SMTPHost, SMTPPort: c.SMTPPort, SMTPTLSMode: c.SMTPTLSMode,
		SMTPUsername: c.SMTPUsername,
	}
}

// Secret returns the password material of the credentials.
func (c *ImapCredentials) Secret() ImapSecret {
	if c == nil {
		return ImapSecret{}
	}
	return ImapSecret{Password: c.Password, SMTPPassword: c.SMTPPassword}
}

// WithSecret combines non-secret configuration with password material.
func (p ImapPublicConfig) WithSecret(secret ImapSecret) ImapCredentials {
	return ImapCredentials{
		IMAPHost: p.IMAPHost, IMAPPort: p.IMAPPort, IMAPTLSMode: p.IMAPTLSMode,
		Username: p.Username, Password: secret.Password, EmailAddress: p.EmailAddress,
		SMTPHost: p.SMTPHost, SMTPPort: p.SMTPPort, SMTPTLSMode: p.SMTPTLSMode,
		SMTPUsername: p.SMTPUsername, SMTPPassword: secret.SMTPPassword,
	}
}

// Normalise fills defaults and trims whitespace without logging secrets.
func (c *ImapCredentials) Normalise() {
	c.IMAPHost = strings.TrimSpace(c.IMAPHost)
	c.Username = strings.TrimSpace(c.Username)
	c.EmailAddress = strings.TrimSpace(c.EmailAddress)
	c.IMAPTLSMode = strings.ToLower(strings.TrimSpace(c.IMAPTLSMode))
	if c.IMAPTLSMode == "" {
		c.IMAPTLSMode = imapTLSModeTLS
	}
	if c.IMAPPort == 0 {
		if c.IMAPTLSMode == imapTLSModeTLS {
			c.IMAPPort = 993
		} else {
			c.IMAPPort = 143
		}
	}
	if c.EmailAddress == "" {
		c.EmailAddress = c.Username
	}
	c.SMTPHost = strings.TrimSpace(c.SMTPHost)
	c.SMTPTLSMode = strings.ToLower(strings.TrimSpace(c.SMTPTLSMode))
	if c.SMTPHost != "" {
		if c.SMTPTLSMode == "" {
			c.SMTPTLSMode = imapTLSModeStartTLS
		}
		if c.SMTPPort == 0 {
			if c.SMTPTLSMode == imapTLSModeTLS {
				c.SMTPPort = 465
			} else {
				c.SMTPPort = 587
			}
		}
		c.SMTPUsername = strings.TrimSpace(c.SMTPUsername)
		if c.SMTPUsername == "" {
			c.SMTPUsername = c.Username
		}
		if c.SMTPPassword == "" {
			c.SMTPPassword = c.Password
		}
	}
}

func validTLSMode(mode string) bool {
	return mode == imapTLSModeTLS || mode == imapTLSModeStartTLS || mode == imapTLSModeNone
}

func validMailHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validHostTLS(host, mode string) bool {
	return validMailHost(host) && validTLSMode(mode) &&
		(mode != imapTLSModeNone || isLoopbackHost(host))
}

func validLoginPart(value string) bool {
	return value != "" && value == strings.TrimSpace(value) && !strings.ContainsAny(value, "\r\n")
}

func (c *ImapCredentials) validateIMAP() error {
	if !validMailHost(c.IMAPHost) {
		return errors.New("imap_host is invalid")
	}
	if c.IMAPPort < 1 || c.IMAPPort > 65535 {
		return errors.New("imap_port is invalid")
	}
	if !validHostTLS(c.IMAPHost, c.IMAPTLSMode) {
		return errors.New("imap_tls_mode must be tls, starttls or none (none only for loopback)")
	}
	if !validLoginPart(c.Username) {
		return errors.New("username is required")
	}
	if !validLoginPart(c.Password) {
		return errors.New("password is required")
	}
	parsed, err := mail.ParseAddress(c.EmailAddress)
	if err != nil || parsed.Address == "" || strings.ContainsAny(c.EmailAddress, "\r\n") {
		return errors.New("email_address must be a valid email address")
	}
	return nil
}

func (c *ImapCredentials) validateSMTP() error {
	if c.SMTPHost == "" {
		return nil
	}
	if !validMailHost(c.SMTPHost) || c.SMTPPort < 1 || c.SMTPPort > 65535 {
		return errors.New("smtp_host or smtp_port is invalid")
	}
	if !validHostTLS(c.SMTPHost, c.SMTPTLSMode) {
		return errors.New("smtp_tls_mode must be tls, starttls or none (none only for loopback)")
	}
	if !validLoginPart(c.SMTPUsername) {
		return errors.New("smtp_username is invalid")
	}
	if !validLoginPart(c.SMTPPassword) {
		return errors.New("smtp_password is required")
	}
	return nil
}

// Validate checks required fields and rejects unencrypted remote connections.
func (c *ImapCredentials) Validate() error {
	c.Normalise()
	if err := c.validateIMAP(); err != nil {
		return err
	}
	return c.validateSMTP()
}

// IMAP is the generic standards-based mailbox adapter (IMAP4 + SMTP). It
// supports Gmail-free providers such as Fastmail, iCloud, Yahoo, Zoho or a
// self-hosted/corporate IMAP server using an app-specific password.
type IMAP struct {
	Dialer *net.Dialer
}

func NewIMAP() *IMAP {
	return &IMAP{Dialer: &net.Dialer{Timeout: 15 * time.Second}}
}

func (p *IMAP) Name() string { return "imap" }

func (p *IMAP) Capabilities() Capability { return CapabilityRead | CapabilityDraft }

func (p *IMAP) ScopesFor(caps Capability) []string {
	if caps&CapabilitySend != 0 {
		return nil
	}
	if caps&CapabilityDraft != 0 {
		return []string{ScopeImapRead, ScopeImapDraft}
	}
	if caps&CapabilityRead != 0 {
		return []string{ScopeImapRead}
	}
	return nil
}

func (p *IMAP) GrantSupports(granted []string, caps Capability) bool {
	if caps&CapabilitySend != 0 {
		return false
	}
	if caps&CapabilityRead != 0 && !HasScope(granted, ScopeImapRead) {
		return false
	}
	if caps&CapabilityDraft != 0 && !HasScope(granted, ScopeImapDraft) {
		return false
	}
	return true
}

func (p *IMAP) AuthURL(_, _, _ string, _ Capability) string { return "" }

func (p *IMAP) Exchange(context.Context, string, string) (Tokens, error) {
	return Tokens{}, errors.New("imap uses ConnectImap credentials, not OAuth")
}

func (p *IMAP) Refresh(context.Context, string) (Tokens, error) {
	return Tokens{}, errors.New("imap app-password credentials do not expire")
}

func parseIMAPCredentials(token string) (*ImapCredentials, error) {
	var creds ImapCredentials
	if err := json.Unmarshal([]byte(token), &creds); err != nil {
		return nil, errors.New("invalid imap credentials")
	}
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	return &creds, nil
}

func (p *IMAP) dialer() *net.Dialer {
	if p != nil && p.Dialer != nil {
		return p.Dialer
	}
	return &net.Dialer{Timeout: 15 * time.Second}
}

type imapSession struct {
	client *imapclient.Client
	stop   func() bool
}

func (s *imapSession) Close() {
	if s == nil {
		return
	}
	if s.stop != nil {
		defer s.stop()
	}
	closeIMAPClient(s.client)
}

func (p *IMAP) connect(ctx context.Context, creds *ImapCredentials) (*imapSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	address := net.JoinHostPort(creds.IMAPHost, strconv.Itoa(creds.IMAPPort))
	options := &imapclient.Options{Dialer: p.dialer()}
	var (
		client *imapclient.Client
		err    error
	)
	switch creds.IMAPTLSMode {
	case imapTLSModeTLS:
		options.TLSConfig = &tls.Config{ServerName: creds.IMAPHost, MinVersion: tls.VersionTLS12}
		client, err = imapclient.DialTLS(address, options)
	case imapTLSModeStartTLS:
		options.TLSConfig = &tls.Config{ServerName: creds.IMAPHost, MinVersion: tls.VersionTLS12}
		client, err = imapclient.DialStartTLS(address, options)
	default:
		client, err = imapclient.DialInsecure(address, options)
	}
	if err != nil {
		return nil, errors.New("imap connection failed")
	}
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
	})
	if err := client.Login(creds.Username, creds.Password).Wait(); err != nil {
		stop()
		_ = client.Close()
		return nil, errors.New("imap login failed")
	}
	return &imapSession{client: client, stop: stop}, nil
}

func closeIMAPClient(client *imapclient.Client) {
	if client == nil {
		return
	}
	_ = client.Logout().Wait()
	_ = client.Close()
}

// Profile verifies the IMAP login (and SMTP login when configured) before the
// credentials are stored or rotated, and returns the mailbox address.
func (p *IMAP) Profile(ctx context.Context, accessToken string) (string, error) {
	creds, err := parseIMAPCredentials(accessToken)
	if err != nil {
		return "", err
	}
	session, err := p.connect(ctx, creds)
	if err != nil {
		return "", err
	}
	session.Close()
	if creds.SMTPHost != "" {
		if err := validateSMTP(ctx, creds); err != nil {
			return "", err
		}
	}
	return strings.ToLower(creds.EmailAddress), nil
}

func encodeImapMessageID(uidValidity uint32, uid imap.UID) string {
	return strconv.FormatUint(uint64(uidValidity), 10) + ":" + strconv.FormatUint(uint64(uid), 10)
}

func parseImapMessageID(id string) (uint32, imap.UID, error) {
	parts := strings.Split(strings.TrimSpace(id), ":")
	if len(parts) != 2 {
		return 0, 0, errors.New("invalid imap message id")
	}
	uidValidity, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil || uidValidity == 0 {
		return 0, 0, errors.New("invalid imap message id")
	}
	uid, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || uid == 0 {
		return 0, 0, errors.New("invalid imap message id")
	}
	return uint32(uidValidity), imap.UID(uid), nil
}

func lowerTrimAddresses(addresses []imap.Address) []string {
	out := make([]string, 0, len(addresses))
	seen := make(map[string]struct{}, len(addresses))
	for _, addr := range addresses {
		value := strings.ToLower(strings.TrimSpace(addr.Addr()))
		if value == "" {
			continue
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func (p *IMAP) ListMessages(ctx context.Context, accessToken, _ string, since time.Time, limit int) (ListResult, error) {
	creds, err := parseIMAPCredentials(accessToken)
	if err != nil {
		return ListResult{}, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	session, err := p.connect(ctx, creds)
	if err != nil {
		return ListResult{}, err
	}
	defer session.Close()
	client := session.client
	selected, err := client.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return ListResult{}, errors.New("imap inbox select failed")
	}
	criteria := &imap.SearchCriteria{}
	if !since.IsZero() {
		criteria.Since = since.UTC()
	}
	searchData, err := client.UIDSearch(criteria, &imap.SearchOptions{}).Wait()
	if err != nil {
		return ListResult{}, errors.New("imap search failed")
	}
	uids := searchData.AllUIDs()
	if len(uids) == 0 {
		return ListResult{}, nil
	}
	if len(uids) > limit {
		uids = uids[len(uids)-limit:]
	}
	uidSet := imap.UIDSet{}
	uidSet.AddNum(uids...)
	buffers, err := client.Fetch(uidSet, &imap.FetchOptions{
		Envelope: true, Flags: true, InternalDate: true, UID: true,
	}).Collect()
	if err != nil {
		return ListResult{}, errors.New("imap fetch failed")
	}
	messages := make([]Message, 0, len(buffers))
	for _, buf := range buffers {
		if buf.Envelope == nil {
			continue
		}
		received := buf.InternalDate
		if received.IsZero() {
			received = buf.Envelope.Date
		}
		if received.IsZero() {
			received = time.Now().UTC()
		}
		from := ""
		if len(buf.Envelope.From) > 0 {
			from = strings.ToLower(strings.TrimSpace(buf.Envelope.From[0].Addr()))
		}
		threadID := strings.Trim(strings.TrimSpace(buf.Envelope.MessageID), "<>")
		providerID := encodeImapMessageID(selected.UIDValidity, buf.UID)
		if threadID == "" {
			threadID = providerID
		}
		messages = append(messages, Message{
			ProviderMessageID: providerID,
			ThreadID:          threadID,
			Direction:         DirectionInbound,
			FromAddress:       from,
			ToAddresses:       lowerTrimAddresses(buf.Envelope.To),
			CcAddresses:       lowerTrimAddresses(buf.Envelope.Cc),
			Subject:           strings.TrimSpace(buf.Envelope.Subject),
			Snippet:           "",
			Labels:            []string{},
			ReceivedAt:        received.UTC(),
		})
	}
	return ListResult{Messages: messages}, nil
}

func (p *IMAP) FetchBody(ctx context.Context, accessToken, providerMessageID string) (string, error) {
	creds, err := parseIMAPCredentials(accessToken)
	if err != nil {
		return "", err
	}
	uidValidity, uid, err := parseImapMessageID(providerMessageID)
	if err != nil {
		return "", err
	}
	session, err := p.connect(ctx, creds)
	if err != nil {
		return "", err
	}
	defer session.Close()
	client := session.client
	selected, err := client.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return "", errors.New("imap inbox select failed")
	}
	if selected.UIDValidity != uidValidity {
		return "", errors.New("imap message is no longer available")
	}
	uidSet := imap.UIDSet{}
	uidSet.AddNum(uid)
	buffers, err := client.Fetch(uidSet, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{{Peek: true}}}).Collect()
	if err != nil || len(buffers) == 0 {
		return "", errors.New("imap body fetch failed")
	}
	for _, section := range buffers[0].BodySection {
		if len(section.Bytes) > 0 {
			return extractTextBody(section.Bytes), nil
		}
	}
	return "", nil
}

func extractTextBody(raw []byte) string {
	reader, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	var html string
	for {
		part, partErr := reader.NextPart()
		if partErr != nil {
			break
		}
		if _, attachment := part.Header.(*gomail.AttachmentHeader); attachment {
			continue
		}
		contentType := strings.ToLower(part.Header.Get("Content-Type"))
		data, readErr := io.ReadAll(io.LimitReader(part.Body, 1<<20))
		if readErr != nil {
			continue
		}
		text := string(data)
		if strings.HasPrefix(contentType, "text/plain") {
			return text
		}
		if strings.HasPrefix(contentType, "text/html") && html == "" {
			html = text
		}
	}
	if html != "" {
		return html
	}
	// Non-multipart message: read the raw body after the header block.
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return string(raw[idx+4:])
	}
	return ""
}

func (p *IMAP) draftsMailbox(ctx context.Context, client *imapclient.Client) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	mailboxes, err := client.List("", "*", nil).Collect()
	if err != nil {
		return "Drafts", nil
	}
	candidates := []string{"Drafts", "INBOX.Drafts"}
	for _, mailbox := range mailboxes {
		for _, attr := range mailbox.Attrs {
			if attr == imap.MailboxAttrDrafts {
				return mailbox.Mailbox, nil
			}
		}
		lower := strings.ToLower(strings.TrimSpace(mailbox.Mailbox))
		if lower == "drafts" || strings.HasSuffix(lower, "/drafts") || strings.HasSuffix(lower, ".drafts") {
			candidates = append([]string{mailbox.Mailbox}, candidates...)
		}
	}
	if len(candidates) > 0 {
		return candidates[0], nil
	}
	return "Drafts", nil
}

func appendDraftMessage(ctx context.Context, client *imapclient.Client, mailbox, raw string) (*imap.AppendData, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := client.Append(mailbox, int64(len(raw)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagDraft}})
	if _, err := cmd.Write([]byte(raw)); err != nil {
		_ = cmd.Close()
		_, _ = cmd.Wait()
		return nil, errors.New("imap draft append failed")
	}
	if err := cmd.Close(); err != nil {
		_, _ = cmd.Wait()
		return nil, errors.New("imap draft append failed")
	}
	data, err := cmd.Wait()
	if err != nil {
		return nil, errors.New("imap draft append failed")
	}
	return data, nil
}

func findDraftUIDs(client *imapclient.Client, providerDraftID string) (imap.UIDSet, error) {
	value := strings.Trim(providerDraftID, "<>")
	if value == "" {
		return imap.UIDSet{}, errors.New("draft id is required")
	}
	data, err := client.UIDSearch(&imap.SearchCriteria{
		Header: []imap.SearchCriteriaHeaderField{{Key: "Message-ID", Value: value}},
	}, &imap.SearchOptions{}).Wait()
	if err != nil {
		return imap.UIDSet{}, errors.New("imap draft lookup failed")
	}
	set := imap.UIDSet{}
	if uids := data.AllUIDs(); len(uids) > 0 {
		set.AddNum(uids...)
	}
	return set, nil
}

func deleteDraftUIDs(client *imapclient.Client, set imap.UIDSet) error {
	if len(set) == 0 {
		return nil
	}
	store := client.Store(set, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil)
	if err := store.Close(); err != nil {
		return errors.New("imap draft delete failed")
	}
	if err := client.Expunge().Close(); err != nil {
		return errors.New("imap draft delete failed")
	}
	return nil
}

func draftMessageID(mailboxAddress string) string {
	domain := "mailbox.local"
	if idx := strings.LastIndex(mailboxAddress, "@"); idx >= 0 && idx+1 < len(mailboxAddress) {
		domain = strings.TrimSpace(mailboxAddress[idx+1:])
	}
	return "<" + strings.ToLower(util.IDString()) + "@" + domain + ">"
}

func (p *IMAP) replyHeaders(ref *ReplyRef) (inReplyTo, references string) {
	if ref == nil {
		return "", ""
	}
	messageID := strings.TrimSpace(ref.ThreadID)
	if messageID == "" {
		messageID = strings.TrimSpace(ref.ProviderMessageID)
	}
	if messageID == "" {
		return "", ""
	}
	if !strings.HasPrefix(messageID, "<") {
		messageID = "<" + messageID + ">"
	}
	return messageID, messageID
}

func (p *IMAP) CreateDraft(ctx context.Context, accessToken, mailboxAddress string, in DraftInput) (DraftResult, error) {
	creds, err := parseIMAPCredentials(accessToken)
	if err != nil {
		return DraftResult{}, err
	}
	session, err := p.connect(ctx, creds)
	if err != nil {
		return DraftResult{}, err
	}
	defer session.Close()
	client := session.client
	mailbox, err := p.draftsMailbox(ctx, client)
	if err != nil {
		return DraftResult{}, err
	}
	messageID := draftMessageID(mailboxAddress)
	inReplyTo, references := p.replyHeaders(in.InReplyTo)
	raw, err := buildPlainTextRFC822WithID(mailboxAddress, in, inReplyTo, references, messageID)
	if err != nil {
		return DraftResult{}, err
	}
	appendData, err := appendDraftMessage(ctx, client, mailbox, raw)
	if err != nil {
		return DraftResult{}, err
	}
	providerMessageID := ""
	if appendData != nil && appendData.UID != 0 {
		providerMessageID = encodeImapMessageID(appendData.UIDValidity, appendData.UID)
	}
	threadID := messageID
	if in.InReplyTo != nil && strings.TrimSpace(in.InReplyTo.ThreadID) != "" {
		threadID = strings.TrimSpace(in.InReplyTo.ThreadID)
	}
	return DraftResult{ProviderDraftID: messageID, ProviderMessageID: providerMessageID, ThreadID: threadID}, nil
}

func (p *IMAP) UpdateDraft(ctx context.Context, accessToken, mailboxAddress, providerDraftID string, in DraftInput) (DraftResult, error) {
	creds, err := parseIMAPCredentials(accessToken)
	if err != nil {
		return DraftResult{}, err
	}
	if strings.TrimSpace(providerDraftID) == "" {
		return DraftResult{}, errors.New("draft id is required")
	}
	session, err := p.connect(ctx, creds)
	if err != nil {
		return DraftResult{}, err
	}
	defer session.Close()
	client := session.client
	mailbox, err := p.draftsMailbox(ctx, client)
	if err != nil {
		return DraftResult{}, err
	}
	if _, err = client.Select(mailbox, nil).Wait(); err != nil {
		return DraftResult{}, errors.New("imap drafts select failed")
	}
	existing, err := findDraftUIDs(client, providerDraftID)
	if err != nil {
		return DraftResult{}, err
	}
	if err = deleteDraftUIDs(client, existing); err != nil {
		return DraftResult{}, err
	}
	inReplyTo, references := p.replyHeaders(in.InReplyTo)
	raw, err := buildPlainTextRFC822WithID(mailboxAddress, in, inReplyTo, references, providerDraftID)
	if err != nil {
		return DraftResult{}, err
	}
	appendData, err := appendDraftMessage(ctx, client, mailbox, raw)
	if err != nil {
		return DraftResult{}, err
	}
	providerMessageID := ""
	if appendData != nil && appendData.UID != 0 {
		providerMessageID = encodeImapMessageID(appendData.UIDValidity, appendData.UID)
	}
	threadID := providerDraftID
	if in.InReplyTo != nil && strings.TrimSpace(in.InReplyTo.ThreadID) != "" {
		threadID = strings.TrimSpace(in.InReplyTo.ThreadID)
	}
	return DraftResult{ProviderDraftID: providerDraftID, ProviderMessageID: providerMessageID, ThreadID: threadID}, nil
}

func (p *IMAP) DeleteDraft(ctx context.Context, accessToken, providerDraftID string) error {
	creds, err := parseIMAPCredentials(accessToken)
	if err != nil {
		return err
	}
	if strings.TrimSpace(providerDraftID) == "" {
		return errors.New("draft id is required")
	}
	session, err := p.connect(ctx, creds)
	if err != nil {
		return err
	}
	defer session.Close()
	client := session.client
	mailbox, err := p.draftsMailbox(ctx, client)
	if err != nil {
		return err
	}
	if _, err = client.Select(mailbox, nil).Wait(); err != nil {
		return errors.New("imap drafts select failed")
	}
	existing, err := findDraftUIDs(client, providerDraftID)
	if err != nil {
		return err
	}
	return deleteDraftUIDs(client, existing)
}

func (p *IMAP) dialSMTP(ctx context.Context, creds *ImapCredentials) (*smtp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	address := net.JoinHostPort(creds.SMTPHost, strconv.Itoa(creds.SMTPPort))
	tlsConfig := &tls.Config{ServerName: creds.SMTPHost, MinVersion: tls.VersionTLS12}
	var (
		conn net.Conn
		err  error
	)
	switch creds.SMTPTLSMode {
	case imapTLSModeTLS:
		conn, err = tls.DialWithDialer(p.dialer(), "tcp", address, tlsConfig)
	case imapTLSModeStartTLS:
		conn, err = p.dialer().DialContext(ctx, "tcp", address)
	default:
		conn, err = p.dialer().DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return nil, errors.New("smtp connection failed")
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	client, err := smtp.NewClient(conn, creds.SMTPHost)
	if err != nil {
		_ = conn.Close()
		return nil, errors.New("smtp handshake failed")
	}
	if creds.SMTPTLSMode == imapTLSModeStartTLS {
		if err := client.StartTLS(tlsConfig); err != nil {
			_ = client.Close()
			return nil, errors.New("smtp starttls failed")
		}
	}
	if strings.TrimSpace(creds.SMTPUsername) != "" {
		auth := smtp.PlainAuth("", creds.SMTPUsername, creds.SMTPPassword, creds.SMTPHost)
		if err := client.Auth(auth); err != nil {
			_ = client.Close()
			return nil, errors.New("smtp login failed")
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return client, nil
}

func validateSMTP(ctx context.Context, creds *ImapCredentials) error {
	client, err := (&IMAP{}).dialSMTP(ctx, creds)
	if err != nil {
		return err
	}
	_ = client.Close()
	return nil
}

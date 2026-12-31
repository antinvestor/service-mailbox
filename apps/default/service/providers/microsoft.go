// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	microsoftDefaultAuthBase  = "https://login.microsoftonline.com"
	microsoftDefaultGraphBase = "https://graph.microsoft.com/v1.0"
)

// Microsoft is a Microsoft 365/Outlook adapter using Microsoft Graph for read
// sync and permissioned drafts.
type Microsoft struct {
	clientID     string
	clientSecret string
	redirectURI  string
	tenant       string
	authBase     string
	graphBase    string
	httpClient   *http.Client
	now          func() time.Time
}

type MicrosoftConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Tenant       string
	AuthBaseURL  string
	GraphBaseURL string
	HTTPClient   *http.Client
	Now          func() time.Time
}

func NewMicrosoft(cfg MicrosoftConfig) *Microsoft {
	m := &Microsoft{
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		redirectURI:  cfg.RedirectURI,
		tenant:       firstNonEmpty(cfg.Tenant, "common"),
		authBase:     strings.TrimRight(firstNonEmpty(cfg.AuthBaseURL, microsoftDefaultAuthBase), "/"),
		graphBase:    strings.TrimRight(firstNonEmpty(cfg.GraphBaseURL, microsoftDefaultGraphBase), "/"),
		httpClient:   cfg.HTTPClient,
		now:          cfg.Now,
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m
}

func (m *Microsoft) Name() string { return "microsoft" }

func (m *Microsoft) Capabilities() Capability { return CapabilityRead | CapabilityDraft }

func (m *Microsoft) ScopesFor(caps Capability) []string {
	if caps&CapabilitySend != 0 {
		return nil
	}
	if caps&CapabilityDraft != 0 {
		return strings.Fields(ScopeMicrosoftDraft)
	}
	if caps&CapabilityRead != 0 {
		return strings.Fields(ScopeMicrosoftRead)
	}
	return nil
}

func (m *Microsoft) GrantSupports(granted []string, caps Capability) bool {
	if caps&CapabilitySend != 0 {
		return false
	}
	if caps&CapabilityDraft != 0 {
		return HasScope(granted, "Mail.ReadWrite") || HasScope(granted, "Mail.ReadWrite.Shared")
	}
	if caps&CapabilityRead != 0 {
		return HasScope(granted, "Mail.Read") || HasScope(granted, "Mail.ReadWrite")
	}
	return true
}

func (m *Microsoft) AuthURL(state, codeChallenge, loginHint string, caps Capability) string {
	scopes := m.ScopesFor(caps)
	if len(scopes) == 0 {
		scopes = m.ScopesFor(CapabilityRead)
	}
	values := url.Values{
		"client_id":             {m.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {m.redirectURI},
		"response_mode":         {"query"},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {state},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}
	if loginHint != "" {
		values.Set("login_hint", loginHint)
	}
	return m.authBase + "/" + url.PathEscape(m.tenant) + "/oauth2/v2.0/authorize?" + values.Encode()
}

func (m *Microsoft) tokenEndpoint() string {
	return m.authBase + "/" + url.PathEscape(m.tenant) + "/oauth2/v2.0/token"
}

type microsoftTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

func (m *Microsoft) Exchange(ctx context.Context, code, codeVerifier string) (Tokens, error) {
	form := url.Values{
		"client_id":     {m.clientID},
		"client_secret": {m.clientSecret},
		"code":          {code},
		"redirect_uri":  {m.redirectURI},
		"grant_type":    {"authorization_code"},
		"code_verifier": {codeVerifier},
	}
	var resp microsoftTokenResponse
	if err := postFormJSON(ctx, m.httpClient, m.tokenEndpoint(), form, &resp); err != nil {
		return Tokens{}, err
	}
	return m.tokensFromResponse(resp), nil
}

func (m *Microsoft) Refresh(ctx context.Context, refreshToken string) (Tokens, error) {
	form := url.Values{
		"client_id":     {m.clientID},
		"client_secret": {m.clientSecret},
		"refresh_token": {refreshToken},
		"grant_type":    {"refresh_token"},
	}
	var resp microsoftTokenResponse
	if err := postFormJSON(ctx, m.httpClient, m.tokenEndpoint(), form, &resp); err != nil {
		return Tokens{}, err
	}
	tokens := m.tokensFromResponse(resp)
	if tokens.RefreshToken == "" {
		tokens.RefreshToken = refreshToken
	}
	return tokens, nil
}

func (m *Microsoft) tokensFromResponse(resp microsoftTokenResponse) Tokens {
	scopes := SplitScopes(resp.Scope)
	if len(scopes) == 0 {
		scopes = strings.Fields(ScopeMicrosoftRead)
	}
	return Tokens{
		AccessToken:  resp.AccessToken,
		RefreshToken: resp.RefreshToken,
		ExpiresAt:    m.now().UTC().Add(time.Duration(resp.ExpiresIn) * time.Second),
		Scopes:       scopes,
	}
}

func (m *Microsoft) Profile(ctx context.Context, accessToken string) (string, error) {
	var resp struct {
		Mail              string `json:"mail"`
		UserPrincipalName string `json:"userPrincipalName"`
	}
	if err := getJSON(ctx, m.httpClient, m.graphBase+"/me?$select=mail,userPrincipalName", accessToken, &resp); err != nil {
		return "", err
	}
	address := strings.TrimSpace(resp.Mail)
	if address == "" {
		address = strings.TrimSpace(resp.UserPrincipalName)
	}
	if address == "" {
		return "", fmt.Errorf("microsoft profile did not include an address")
	}
	return strings.ToLower(address), nil
}

type graphEmailAddress struct {
	EmailAddress struct {
		Address string `json:"address"`
	} `json:"emailAddress"`
}

type graphMessage struct {
	ID             string `json:"id"`
	ConversationID string `json:"conversationId"`
	Subject        string `json:"subject"`
	BodyPreview    string `json:"bodyPreview"`
	ReceivedAt     string `json:"receivedDateTime"`
	HasAttachments bool   `json:"hasAttachments"`
	From           struct {
		EmailAddress struct {
			Address string `json:"address"`
		} `json:"emailAddress"`
	} `json:"from"`
	ToRecipients []graphEmailAddress `json:"toRecipients"`
	CcRecipients []graphEmailAddress `json:"ccRecipients"`
}

func (m *Microsoft) ListMessages(ctx context.Context, accessToken, _ string, since time.Time, limit int) (ListResult, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := url.Values{
		"$select":  {"id,conversationId,from,toRecipients,ccRecipients,subject,bodyPreview,receivedDateTime,hasAttachments,isDraft"},
		"$top":     {strconv.Itoa(limit)},
		"$orderby": {"receivedDateTime desc"},
	}
	filter := "isDraft eq false"
	if !since.IsZero() {
		filter += " and receivedDateTime ge " + since.UTC().Format("2006-01-02T15:04:05Z")
	}
	query.Set("$filter", filter)
	var resp struct {
		Value []graphMessage `json:"value"`
	}
	if err := getJSON(ctx, m.httpClient, m.graphBase+"/me/messages?"+query.Encode(), accessToken, &resp); err != nil {
		return ListResult{}, err
	}
	out := ListResult{Messages: make([]Message, 0, len(resp.Value))}
	for _, item := range resp.Value {
		received := m.now().UTC()
		if parsed, err := time.Parse(time.RFC3339, item.ReceivedAt); err == nil {
			received = parsed.UTC()
		}
		labels := []string{}
		to := make([]string, 0, len(item.ToRecipients))
		for _, recipient := range item.ToRecipients {
			if email := strings.ToLower(strings.TrimSpace(recipient.EmailAddress.Address)); email != "" {
				to = append(to, email)
			}
		}
		cc := make([]string, 0, len(item.CcRecipients))
		for _, recipient := range item.CcRecipients {
			if email := strings.ToLower(strings.TrimSpace(recipient.EmailAddress.Address)); email != "" {
				cc = append(cc, email)
			}
		}
		attachments := 0
		if item.HasAttachments {
			attachments = 1
		}
		out.Messages = append(out.Messages, Message{
			ProviderMessageID: item.ID,
			ThreadID:          firstNonEmpty(item.ConversationID, item.ID),
			Direction:         DirectionInbound,
			FromAddress:       strings.ToLower(strings.TrimSpace(item.From.EmailAddress.Address)),
			ToAddresses:       to,
			CcAddresses:       cc,
			Subject:           item.Subject,
			Snippet:           item.BodyPreview,
			Labels:            labels,
			AttachmentCount:   attachments,
			ReceivedAt:        received,
		})
	}
	return out, nil
}

func (m *Microsoft) FetchBody(ctx context.Context, accessToken, providerMessageID string) (string, error) {
	endpoint := m.graphBase + "/me/messages/" + url.PathEscape(providerMessageID) + "?$select=body"
	raw, err := doRequest(ctx, m.httpClient, http.MethodGet, endpoint, map[string]string{
		"Authorization": "Bearer " + accessToken,
		"Accept":        "application/json",
	}, nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Body struct {
			ContentType string `json:"contentType"`
			Content     string `json:"content"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("decode microsoft message body: %w", err)
	}
	return resp.Body.Content, nil
}

type microsoftRecipient struct {
	EmailAddress struct {
		Address string `json:"address"`
	} `json:"emailAddress"`
}

func (m *Microsoft) recipients(addresses []string) ([]microsoftRecipient, error) {
	out := make([]microsoftRecipient, 0, len(addresses))
	for _, raw := range addresses {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.ContainsAny(trimmed, "\r\n") {
			return nil, fmt.Errorf("invalid email address")
		}
		parsed, err := mail.ParseAddress(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid email address")
		}
		var recipient microsoftRecipient
		recipient.EmailAddress.Address = parsed.Address
		out = append(out, recipient)
	}
	return out, nil
}

func (m *Microsoft) draftPayload(in DraftInput) (map[string]any, error) {
	to, err := m.recipients(in.ToAddresses)
	if err != nil {
		return nil, err
	}
	if len(to) == 0 {
		return nil, fmt.Errorf("at least one recipient is required")
	}
	cc, err := m.recipients(in.CcAddresses)
	if err != nil {
		return nil, err
	}
	bcc, err := m.recipients(in.BccAddresses)
	if err != nil {
		return nil, err
	}
	subject, err := safeHeaderValue(in.Subject)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"subject":       subject,
		"body":          map[string]any{"contentType": "text", "content": in.BodyText},
		"toRecipients":  to,
		"ccRecipients":  cc,
		"bccRecipients": bcc,
	}, nil
}

func (m *Microsoft) graphJSON(ctx context.Context, method, endpoint, accessToken string, payload any, out any) error {
	var body *bytes.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	} else {
		body = bytes.NewReader(nil)
	}
	headers := map[string]string{
		"Authorization": "Bearer " + accessToken,
		"Accept":        "application/json",
	}
	if payload != nil {
		headers["Content-Type"] = "application/json"
	}
	raw, err := doRequest(ctx, m.httpClient, method, endpoint, headers, body)
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode microsoft response: %w", err)
		}
	}
	return nil
}

type microsoftDraftResponse struct {
	ID             string `json:"id"`
	ConversationID string `json:"conversationId"`
}

func (m *Microsoft) CreateDraft(ctx context.Context, accessToken, _ string, in DraftInput) (DraftResult, error) {
	payload, err := m.draftPayload(in)
	if err != nil {
		return DraftResult{}, err
	}
	var created microsoftDraftResponse
	if in.InReplyTo != nil && strings.TrimSpace(in.InReplyTo.ProviderMessageID) != "" {
		replyEndpoint := m.graphBase + "/me/messages/" + url.PathEscape(in.InReplyTo.ProviderMessageID) + "/createReply"
		if err := m.graphJSON(ctx, http.MethodPost, replyEndpoint, accessToken, map[string]any{}, &created); err != nil {
			return DraftResult{}, err
		}
		if strings.TrimSpace(created.ID) == "" {
			return DraftResult{}, fmt.Errorf("microsoft reply draft id missing")
		}
		var updated microsoftDraftResponse
		updateEndpoint := m.graphBase + "/me/messages/" + url.PathEscape(created.ID)
		if err := m.graphJSON(ctx, http.MethodPatch, updateEndpoint, accessToken, payload, &updated); err != nil {
			return DraftResult{}, err
		}
		if updated.ConversationID != "" {
			created.ConversationID = updated.ConversationID
		}
	} else {
		if err := m.graphJSON(ctx, http.MethodPost, m.graphBase+"/me/messages", accessToken, payload, &created); err != nil {
			return DraftResult{}, err
		}
	}
	if strings.TrimSpace(created.ID) == "" {
		return DraftResult{}, fmt.Errorf("microsoft draft id missing")
	}
	return DraftResult{
		ProviderDraftID:   created.ID,
		ProviderMessageID: created.ID,
		ThreadID:          created.ConversationID,
	}, nil
}

func (m *Microsoft) UpdateDraft(ctx context.Context, accessToken, _ string, providerDraftID string, in DraftInput) (DraftResult, error) {
	if strings.TrimSpace(providerDraftID) == "" {
		return DraftResult{}, fmt.Errorf("draft id is required")
	}
	payload, err := m.draftPayload(in)
	if err != nil {
		return DraftResult{}, err
	}
	var updated microsoftDraftResponse
	endpoint := m.graphBase + "/me/messages/" + url.PathEscape(providerDraftID)
	if err := m.graphJSON(ctx, http.MethodPatch, endpoint, accessToken, payload, &updated); err != nil {
		return DraftResult{}, err
	}
	id := updated.ID
	if id == "" {
		id = providerDraftID
	}
	return DraftResult{
		ProviderDraftID:   id,
		ProviderMessageID: id,
		ThreadID:          updated.ConversationID,
	}, nil
}

func (m *Microsoft) DeleteDraft(ctx context.Context, accessToken, providerDraftID string) error {
	if strings.TrimSpace(providerDraftID) == "" {
		return fmt.Errorf("draft id is required")
	}
	endpoint := m.graphBase + "/me/messages/" + url.PathEscape(providerDraftID)
	return m.graphJSON(ctx, http.MethodDelete, endpoint, accessToken, nil, nil)
}

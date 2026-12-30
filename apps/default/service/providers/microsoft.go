// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	microsoftDefaultAuthBase  = "https://login.microsoftonline.com"
	microsoftDefaultGraphBase = "https://graph.microsoft.com/v1.0"
)

// Microsoft is a read-only Microsoft 365/Outlook adapter using Microsoft Graph.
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

func (m *Microsoft) AuthURL(state, codeChallenge, loginHint string) string {
	values := url.Values{
		"client_id":             {m.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {m.redirectURI},
		"response_mode":         {"query"},
		"scope":                 {ScopeMicrosoft},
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
		"scope":         {ScopeMicrosoft},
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
		"scope":         {ScopeMicrosoft},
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
	scopes := strings.Fields(resp.Scope)
	if len(scopes) == 0 {
		scopes = strings.Fields(ScopeMicrosoft)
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

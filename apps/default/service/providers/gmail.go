// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package providers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	gmailDefaultAuthURL  = "https://accounts.google.com/o/oauth2/v2/auth"
	gmailDefaultTokenURL = "https://oauth2.googleapis.com/token"
	gmailDefaultAPIBase  = "https://gmail.googleapis.com/gmail/v1"
)

// Gmail is a Gmail adapter supporting read sync and permissioned drafts.
type Gmail struct {
	clientID     string
	clientSecret string
	redirectURI  string
	authURL      string
	tokenURL     string
	apiBase      string
	httpClient   *http.Client
	now          func() time.Time
}

type GmailConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	AuthURL      string
	TokenURL     string
	APIBaseURL   string
	HTTPClient   *http.Client
	Now          func() time.Time
}

func NewGmail(cfg GmailConfig) *Gmail {
	g := &Gmail{
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		redirectURI:  cfg.RedirectURI,
		authURL:      firstNonEmpty(cfg.AuthURL, gmailDefaultAuthURL),
		tokenURL:     firstNonEmpty(cfg.TokenURL, gmailDefaultTokenURL),
		apiBase:      strings.TrimRight(firstNonEmpty(cfg.APIBaseURL, gmailDefaultAPIBase), "/"),
		httpClient:   cfg.HTTPClient,
		now:          cfg.Now,
	}
	if g.now == nil {
		g.now = time.Now
	}
	return g
}

func (g *Gmail) Name() string { return "gmail" }

func (g *Gmail) Capabilities() Capability { return CapabilityRead | CapabilityDraft }

func (g *Gmail) ScopesFor(caps Capability) []string {
	if caps&CapabilitySend != 0 {
		return nil
	}
	if caps&CapabilityDraft != 0 {
		return []string{ScopeGmailRead, ScopeGmailDraft}
	}
	if caps&CapabilityRead != 0 {
		return []string{ScopeGmailRead}
	}
	return nil
}

func (g *Gmail) GrantSupports(granted []string, caps Capability) bool {
	if caps&CapabilitySend != 0 {
		return false
	}
	if caps&CapabilityDraft != 0 {
		return HasScope(granted, ScopeGmailRead) && HasScope(granted, ScopeGmailDraft)
	}
	if caps&CapabilityRead != 0 {
		return HasScope(granted, ScopeGmailRead) || HasScope(granted, ScopeGmailDraft)
	}
	return true
}

func (g *Gmail) AuthURL(state, codeChallenge, loginHint string, caps Capability) string {
	scopes := g.ScopesFor(caps)
	if len(scopes) == 0 {
		scopes = g.ScopesFor(CapabilityRead)
	}
	values := url.Values{
		"client_id":             {g.clientID},
		"redirect_uri":          {g.redirectURI},
		"response_type":         {"code"},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {state},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"access_type":           {"offline"},
		"prompt":                {"consent"},
	}
	if caps&CapabilityDraft != 0 {
		// Incremental consent: keep any already-granted read scope.
		values.Set("include_granted_scopes", "true")
	}
	if loginHint != "" {
		values.Set("login_hint", loginHint)
	}
	return g.authURL + "?" + values.Encode()
}

type gmailTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

func (g *Gmail) Exchange(ctx context.Context, code, codeVerifier string) (Tokens, error) {
	form := url.Values{
		"code":          {code},
		"client_id":     {g.clientID},
		"client_secret": {g.clientSecret},
		"redirect_uri":  {g.redirectURI},
		"grant_type":    {"authorization_code"},
		"code_verifier": {codeVerifier},
	}
	var resp gmailTokenResponse
	if err := postFormJSON(ctx, g.httpClient, g.tokenURL, form, &resp); err != nil {
		return Tokens{}, err
	}
	return g.tokensFromResponse(resp), nil
}

func (g *Gmail) Refresh(ctx context.Context, refreshToken string) (Tokens, error) {
	form := url.Values{
		"refresh_token": {refreshToken},
		"client_id":     {g.clientID},
		"client_secret": {g.clientSecret},
		"grant_type":    {"refresh_token"},
	}
	var resp gmailTokenResponse
	if err := postFormJSON(ctx, g.httpClient, g.tokenURL, form, &resp); err != nil {
		return Tokens{}, err
	}
	tokens := g.tokensFromResponse(resp)
	if tokens.RefreshToken == "" {
		tokens.RefreshToken = refreshToken
	}
	return tokens, nil
}

func (g *Gmail) tokensFromResponse(resp gmailTokenResponse) Tokens {
	scopes := SplitScopes(resp.Scope)
	if len(scopes) == 0 {
		scopes = []string{ScopeGmailRead}
	}
	return Tokens{
		AccessToken:  resp.AccessToken,
		RefreshToken: resp.RefreshToken,
		ExpiresAt:    g.now().UTC().Add(time.Duration(resp.ExpiresIn) * time.Second),
		Scopes:       scopes,
	}
}

func (g *Gmail) Profile(ctx context.Context, accessToken string) (string, error) {
	var resp struct {
		EmailAddress string `json:"emailAddress"`
	}
	if err := getJSON(ctx, g.httpClient, g.apiBase+"/users/me/profile", accessToken, &resp); err != nil {
		return "", err
	}
	if strings.TrimSpace(resp.EmailAddress) == "" {
		return "", fmt.Errorf("gmail profile did not include an address")
	}
	return strings.ToLower(strings.TrimSpace(resp.EmailAddress)), nil
}

type gmailMessage struct {
	ID           string   `json:"id"`
	ThreadID     string   `json:"threadId"`
	Snippet      string   `json:"snippet"`
	LabelIDs     []string `json:"labelIds"`
	InternalDate string   `json:"internalDate"`
	Payload      struct {
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
		Parts []gmailPart `json:"parts"`
	} `json:"payload"`
}

type gmailPart struct {
	MimeType string `json:"mimeType"`
	Filename string `json:"filename"`
	Body     struct {
		Data string `json:"data"`
	} `json:"body"`
	Parts []gmailPart `json:"parts"`
}

func (g *Gmail) ListMessages(ctx context.Context, accessToken, _ string, since time.Time, limit int) (ListResult, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := url.Values{
		"maxResults": {strconv.Itoa(limit)},
	}
	if !since.IsZero() {
		query.Set("q", "after:"+strconv.FormatInt(since.Unix(), 10))
	}
	var list struct {
		Messages []struct {
			ID       string `json:"id"`
			ThreadID string `json:"threadId"`
		} `json:"messages"`
	}
	if err := getJSON(ctx, g.httpClient, g.apiBase+"/users/me/messages?"+query.Encode(), accessToken, &list); err != nil {
		return ListResult{}, err
	}
	out := ListResult{Messages: make([]Message, 0, len(list.Messages))}
	for _, item := range list.Messages {
		if len(out.Messages) >= limit {
			break
		}
		msg, err := g.messageMetadata(ctx, accessToken, item.ID)
		if err != nil {
			return ListResult{}, err
		}
		out.Messages = append(out.Messages, msg)
	}
	return out, nil
}

func (g *Gmail) messageMetadata(ctx context.Context, accessToken, id string) (Message, error) {
	endpoint := g.apiBase + "/users/me/messages/" + url.PathEscape(id) +
		"?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Subject&metadataHeaders=Date"
	var raw gmailMessage
	if err := getJSON(ctx, g.httpClient, endpoint, accessToken, &raw); err != nil {
		return Message{}, err
	}
	headers := make(map[string]string, len(raw.Payload.Headers))
	for _, h := range raw.Payload.Headers {
		headers[strings.ToLower(h.Name)] = h.Value
	}
	from := firstAddress(headers["from"])
	to := parseAddresses(headers["to"])
	cc := parseAddresses(headers["cc"])
	direction := DirectionInbound
	for _, label := range raw.LabelIDs {
		if strings.EqualFold(label, "SENT") {
			direction = DirectionOutbound
			break
		}
	}
	deleted := false
	for _, label := range raw.LabelIDs {
		if strings.EqualFold(label, "TRASH") {
			deleted = true
			break
		}
	}
	received := parseGmailDate(headers["date"], raw.InternalDate)
	if received.IsZero() {
		received = g.now().UTC()
	}
	return Message{
		ProviderMessageID: raw.ID,
		ThreadID:          raw.ThreadID,
		Direction:         direction,
		FromAddress:       from,
		ToAddresses:       to,
		CcAddresses:       cc,
		Subject:           headers["subject"],
		Snippet:           raw.Snippet,
		Labels:            raw.LabelIDs,
		AttachmentCount:   countAttachments(raw.Payload.Parts),
		ReceivedAt:        received,
		Deleted:           deleted,
	}, nil
}

func (g *Gmail) FetchBody(ctx context.Context, accessToken, providerMessageID string) (string, error) {
	endpoint := g.apiBase + "/users/me/messages/" + url.PathEscape(providerMessageID) + "?format=full"
	rawBody, err := doRequest(ctx, g.httpClient, http.MethodGet, endpoint, map[string]string{
		"Authorization": "Bearer " + accessToken,
		"Accept":        "application/json",
	}, nil)
	if err != nil {
		return "", err
	}
	var withBody struct {
		Payload struct {
			MimeType string `json:"mimeType"`
			Body     struct {
				Data string `json:"data"`
			} `json:"body"`
			Parts []gmailPart `json:"parts"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(rawBody, &withBody); err != nil {
		return "", err
	}
	if text := collectGmailText(withBody.Payload.MimeType, withBody.Payload.Body.Data, withBody.Payload.Parts); text != "" {
		return text, nil
	}
	return "", nil
}

func collectGmailText(mimeType, data string, parts []gmailPart) string {
	if strings.EqualFold(mimeType, "text/plain") && data != "" {
		return decodeBase64URL(data)
	}
	for _, part := range parts {
		if text := collectGmailText(part.MimeType, part.Body.Data, part.Parts); text != "" {
			return text
		}
	}
	if strings.EqualFold(mimeType, "text/html") && data != "" {
		return decodeBase64URL(data)
	}
	return ""
}

func decodeBase64URL(s string) string {
	s = strings.TrimSpace(s)
	if decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return string(decoded)
	}
	if decoded, err := base64.URLEncoding.DecodeString(s); err == nil {
		return string(decoded)
	}
	return ""
}

func countAttachments(parts []gmailPart) int {
	count := 0
	for _, part := range parts {
		if strings.TrimSpace(part.Filename) != "" {
			count++
		}
		count += countAttachments(part.Parts)
	}
	return count
}

func parseGmailDate(header, internal string) time.Time {
	if header != "" {
		if parsed, err := mail.ParseDate(header); err == nil {
			return parsed.UTC()
		}
	}
	if internal != "" {
		if ms, err := strconv.ParseInt(internal, 10, 64); err == nil {
			return time.UnixMilli(ms).UTC()
		}
	}
	return time.Time{}
}

func parseAddresses(value string) []string {
	if strings.TrimSpace(value) == "" {
		return []string{}
	}
	if list, err := mail.ParseAddressList(value); err == nil && len(list) > 0 {
		out := make([]string, 0, len(list))
		seen := make(map[string]struct{}, len(list))
		for _, addr := range list {
			email := strings.ToLower(strings.TrimSpace(addr.Address))
			if email == "" {
				continue
			}
			if _, dup := seen[email]; dup {
				continue
			}
			seen[email] = struct{}{}
			out = append(out, email)
		}
		sort.Strings(out)
		return out
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if email := firstAddress(part); email != "" {
			out = append(out, email)
		}
	}
	sort.Strings(out)
	return out
}

func firstAddress(value string) string {
	list := parseAddressesRaw(value)
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

func parseAddressesRaw(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if list, err := mail.ParseAddressList(value); err == nil && len(list) > 0 {
		out := make([]string, 0, len(list))
		for _, addr := range list {
			if email := strings.ToLower(strings.TrimSpace(addr.Address)); email != "" {
				out = append(out, email)
			}
		}
		return out
	}
	value = strings.Trim(value, "<> ")
	return []string{strings.ToLower(value)}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type gmailDraftResponse struct {
	ID      string `json:"id"`
	Message struct {
		ID       string `json:"id"`
		ThreadID string `json:"threadId"`
	} `json:"message"`
}

func (g *Gmail) replyHeaders(ctx context.Context, accessToken, providerMessageID string) (messageID, references string, err error) {
	if strings.TrimSpace(providerMessageID) == "" {
		return "", "", nil
	}
	endpoint := g.apiBase + "/users/me/messages/" + url.PathEscape(providerMessageID) +
		"?format=metadata&metadataHeaders=Message-ID&metadataHeaders=References"
	var raw gmailMessage
	if err := getJSON(ctx, g.httpClient, endpoint, accessToken, &raw); err != nil {
		return "", "", err
	}
	for _, header := range raw.Payload.Headers {
		switch strings.ToLower(header.Name) {
		case "message-id":
			messageID = strings.TrimSpace(header.Value)
		case "references":
			references = strings.TrimSpace(header.Value)
		}
	}
	return messageID, references, nil
}

func (g *Gmail) draftMessage(
	ctx context.Context,
	accessToken, mailboxAddress string,
	in DraftInput,
) (map[string]any, error) {
	inReplyTo, references := "", ""
	threadID := ""
	if in.InReplyTo != nil {
		threadID = strings.TrimSpace(in.InReplyTo.ThreadID)
		var err error
		var originalMessageID string
		originalMessageID, references, err = g.replyHeaders(ctx, accessToken, in.InReplyTo.ProviderMessageID)
		if err != nil {
			return nil, err
		}
		inReplyTo = originalMessageID
		references = appendReference(references, originalMessageID)
	}
	raw, err := buildPlainTextRFC822(mailboxAddress, in, inReplyTo, references)
	if err != nil {
		return nil, err
	}
	message := map[string]any{"raw": base64.RawURLEncoding.EncodeToString([]byte(raw))}
	if threadID != "" {
		message["threadId"] = threadID
	}
	return message, nil
}

func (g *Gmail) CreateDraft(ctx context.Context, accessToken, mailboxAddress string, in DraftInput) (DraftResult, error) {
	message, err := g.draftMessage(ctx, accessToken, mailboxAddress, in)
	if err != nil {
		return DraftResult{}, err
	}
	body, err := json.Marshal(map[string]any{"message": message})
	if err != nil {
		return DraftResult{}, err
	}
	raw, err := doRequest(ctx, g.httpClient, http.MethodPost, g.apiBase+"/users/me/drafts", map[string]string{
		"Authorization": "Bearer " + accessToken,
		"Accept":        "application/json",
		"Content-Type":  "application/json",
	}, bytes.NewReader(body))
	if err != nil {
		return DraftResult{}, err
	}
	var resp gmailDraftResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return DraftResult{}, fmt.Errorf("decode gmail draft: %w", err)
	}
	if resp.ID == "" {
		return DraftResult{}, fmt.Errorf("gmail draft id missing")
	}
	return DraftResult{ProviderDraftID: resp.ID, ProviderMessageID: resp.Message.ID, ThreadID: resp.Message.ThreadID}, nil
}

func (g *Gmail) UpdateDraft(ctx context.Context, accessToken, mailboxAddress, providerDraftID string, in DraftInput) (DraftResult, error) {
	if strings.TrimSpace(providerDraftID) == "" {
		return DraftResult{}, fmt.Errorf("draft id is required")
	}
	message, err := g.draftMessage(ctx, accessToken, mailboxAddress, in)
	if err != nil {
		return DraftResult{}, err
	}
	body, err := json.Marshal(map[string]any{"message": message})
	if err != nil {
		return DraftResult{}, err
	}
	endpoint := g.apiBase + "/users/me/drafts/" + url.PathEscape(providerDraftID)
	raw, err := doRequest(ctx, g.httpClient, http.MethodPut, endpoint, map[string]string{
		"Authorization": "Bearer " + accessToken,
		"Accept":        "application/json",
		"Content-Type":  "application/json",
	}, bytes.NewReader(body))
	if err != nil {
		return DraftResult{}, err
	}
	var resp gmailDraftResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return DraftResult{}, fmt.Errorf("decode gmail draft: %w", err)
	}
	if resp.ID == "" {
		resp.ID = providerDraftID
	}
	return DraftResult{ProviderDraftID: resp.ID, ProviderMessageID: resp.Message.ID, ThreadID: resp.Message.ThreadID}, nil
}

func (g *Gmail) DeleteDraft(ctx context.Context, accessToken, providerDraftID string) error {
	if strings.TrimSpace(providerDraftID) == "" {
		return fmt.Errorf("draft id is required")
	}
	endpoint := g.apiBase + "/users/me/drafts/" + url.PathEscape(providerDraftID)
	_, err := doRequest(ctx, g.httpClient, http.MethodDelete, endpoint, map[string]string{
		"Authorization": "Bearer " + accessToken,
	}, nil)
	return err
}

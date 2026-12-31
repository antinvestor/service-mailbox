// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGmailAdapter(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	var tokenForms []url.Values
	var sawMessageQuery string
	bodyData := base64.RawURLEncoding.EncodeToString([]byte("Hello from Gmail"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			require.NoError(t, r.ParseForm())
			tokenForms = append(tokenForms, r.Form)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "g-access",
				"refresh_token": "g-refresh",
				"expires_in":    3600,
				"scope":         ScopeGmailRead,
			})
		case "/gmail/v1/users/me/profile":
			require.Equal(t, "Bearer g-access", r.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]any{"emailAddress": "Candidate@Example.com"})
		case "/gmail/v1/users/me/messages":
			sawMessageQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": []map[string]any{
					{"id": "m1", "threadId": "t1"},
					{"id": "m2", "threadId": "t2"},
				},
			})
		case "/gmail/v1/users/me/messages/m1":
			if r.URL.Query().Get("format") == "full" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "m1",
					"payload": map[string]any{
						"mimeType": "multipart/alternative",
						"parts": []map[string]any{
							{"mimeType": "text/plain", "body": map[string]any{"data": bodyData}},
						},
					},
				})
				return
			}
			require.Contains(t, r.URL.RawQuery, "format=metadata")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m1", "threadId": "t1", "snippet": "Hello snippet",
				"labelIds":     []string{"INBOX", "IMPORTANT"},
				"internalDate": "1798621200000",
				"payload": map[string]any{
					"headers": []map[string]any{
						{"name": "From", "value": "Recruiter <Recruiter@Employer.Test>"},
						{"name": "To", "value": "Candidate <candidate@example.com>, second@example.com"},
						{"name": "Cc", "value": "cc@example.com"},
						{"name": "Subject", "value": "Interview invite"},
						{"name": "Date", "value": "Wed, 30 Dec 2026 09:00:00 +0000"},
					},
					"parts": []map[string]any{{"filename": "cv.pdf"}},
				},
			})
		case "/gmail/v1/users/me/messages/m2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m2", "threadId": "t2", "snippet": "Sent reply",
				"labelIds": []string{"SENT", "TRASH"},
				"payload": map[string]any{"headers": []map[string]any{
					{"name": "From", "value": "candidate@example.com"},
					{"name": "To", "value": "recruiter@employer.test"},
					{"name": "Subject", "value": "Re: Interview invite"},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	provider := NewGmail(GmailConfig{
		ClientID:     "client-id",
		ClientSecret: "client-secret",
		RedirectURI:  "https://api.stawi.org/mailbox/oauth/gmail/callback",
		AuthURL:      srv.URL + "/oauth/authorize",
		TokenURL:     srv.URL + "/oauth/token",
		APIBaseURL:   srv.URL + "/gmail/v1",
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return fixedNow },
	})
	require.Equal(t, "gmail", provider.Name())

	authURL, err := url.Parse(provider.AuthURL("state-1", "challenge-1", "candidate@example.com", CapabilityRead))
	require.NoError(t, err)
	require.Equal(t, "client-id", authURL.Query().Get("client_id"))
	require.Equal(t, "state-1", authURL.Query().Get("state"))
	require.Equal(t, "challenge-1", authURL.Query().Get("code_challenge"))
	require.Equal(t, "S256", authURL.Query().Get("code_challenge_method"))
	require.Equal(t, ScopeGmailRead, authURL.Query().Get("scope"))
	require.Equal(t, "offline", authURL.Query().Get("access_type"))
	require.Equal(t, "candidate@example.com", authURL.Query().Get("login_hint"))

	tokens, err := provider.Exchange(ctx, "auth-code", "pkce-verifier")
	require.NoError(t, err)
	require.Equal(t, "g-access", tokens.AccessToken)
	require.Equal(t, "g-refresh", tokens.RefreshToken)
	require.Equal(t, fixedNow.Add(time.Hour), tokens.ExpiresAt)
	require.Len(t, tokenForms, 1)
	require.Equal(t, "auth-code", tokenForms[0].Get("code"))
	require.Equal(t, "pkce-verifier", tokenForms[0].Get("code_verifier"))
	require.Equal(t, "client-secret", tokenForms[0].Get("client_secret"))

	refreshed, err := provider.Refresh(ctx, "g-refresh")
	require.NoError(t, err)
	require.Equal(t, "g-access", refreshed.AccessToken)
	require.Equal(t, "g-refresh", refreshed.RefreshToken)
	require.Len(t, tokenForms, 2)
	require.Equal(t, "refresh_token", tokenForms[1].Get("grant_type"))
	require.Equal(t, "g-refresh", tokenForms[1].Get("refresh_token"))

	address, err := provider.Profile(ctx, "g-access")
	require.NoError(t, err)
	require.Equal(t, "candidate@example.com", address)

	since := time.Unix(1700000000, 0).UTC()
	result, err := provider.ListMessages(ctx, "g-access", "", since, 10)
	require.NoError(t, err)
	require.Contains(t, sawMessageQuery, "after%3A1700000000")
	require.Len(t, result.Messages, 2)
	first := result.Messages[0]
	require.Equal(t, "m1", first.ProviderMessageID)
	require.Equal(t, "t1", first.ThreadID)
	require.Equal(t, DirectionInbound, first.Direction)
	require.Equal(t, "recruiter@employer.test", first.FromAddress)
	require.Equal(t, []string{"candidate@example.com", "second@example.com"}, first.ToAddresses)
	require.Equal(t, []string{"cc@example.com"}, first.CcAddresses)
	require.Equal(t, "Interview invite", first.Subject)
	require.Equal(t, "Hello snippet", first.Snippet)
	require.Equal(t, 1, first.AttachmentCount)
	require.False(t, first.Deleted)
	require.Equal(t, time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC), first.ReceivedAt)
	second := result.Messages[1]
	require.Equal(t, DirectionOutbound, second.Direction)
	require.True(t, second.Deleted)

	body, err := provider.FetchBody(ctx, "g-access", "m1")
	require.NoError(t, err)
	require.Equal(t, "Hello from Gmail", body)
}

func TestGmailAdapter_LoginHintOmittedAndStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	provider := NewGmail(GmailConfig{
		ClientID: "id", ClientSecret: "secret", AuthURL: srv.URL + "/auth",
		TokenURL: srv.URL + "/token", APIBaseURL: srv.URL,
		HTTPClient: srv.Client(), Now: func() time.Time { return time.Unix(0, 0) },
	})
	authURL, err := url.Parse(provider.AuthURL("s", "c", "", CapabilityRead))
	require.NoError(t, err)
	require.Empty(t, authURL.Query().Get("login_hint"))
	_, err = provider.Exchange(context.Background(), "code", "verifier")
	var statusErr *StatusError
	require.ErrorAs(t, err, &statusErr)
	require.Equal(t, http.StatusUnauthorized, statusErr.StatusCode)
}

func TestMicrosoftAdapter(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	var tokenForms []url.Values
	var listQuery url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/common/oauth2/v2.0/token":
			require.NoError(t, r.ParseForm())
			tokenForms = append(tokenForms, r.Form)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "ms-access",
				"refresh_token": "ms-refresh",
				"expires_in":    3600,
				"scope":         "Mail.Read offline_access",
			})
		case "/v1.0/me":
			require.Equal(t, "Bearer ms-access", r.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mail": "candidate@example.com", "userPrincipalName": "fallback@example.com",
			})
		case "/v1.0/me/messages":
			listQuery = r.URL.Query()
			require.Equal(t, "Bearer ms-access", r.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{
					"id": "ms-m1", "conversationId": "conv-1",
					"subject": "Assessment invite", "bodyPreview": "Please complete",
					"receivedDateTime": "2026-12-30T09:30:00Z", "hasAttachments": true,
					"from":         map[string]any{"emailAddress": map[string]any{"address": "Recruiter@Employer.test"}},
					"toRecipients": []map[string]any{{"emailAddress": map[string]any{"address": "candidate@example.com"}}},
					"ccRecipients": []map[string]any{{"emailAddress": map[string]any{"address": "cc@example.com"}}},
				}},
			})
		case "/v1.0/me/messages/ms-m1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"body": map[string]any{"contentType": "html", "content": "<p>Complete the assessment</p>"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	provider := NewMicrosoft(MicrosoftConfig{
		ClientID:     "ms-id",
		ClientSecret: "ms-secret",
		RedirectURI:  "https://api.stawi.org/mailbox/oauth/microsoft/callback",
		Tenant:       "common",
		AuthBaseURL:  srv.URL,
		GraphBaseURL: srv.URL + "/v1.0",
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return fixedNow },
	})
	require.Equal(t, "microsoft", provider.Name())
	authURL, err := url.Parse(provider.AuthURL("state-2", "challenge-2", "", CapabilityRead))
	require.NoError(t, err)
	require.Equal(t, "/common/oauth2/v2.0/authorize", authURL.Path)
	require.Equal(t, "ms-id", authURL.Query().Get("client_id"))
	require.Equal(t, ScopeMicrosoftRead, authURL.Query().Get("scope"))
	require.Equal(t, "state-2", authURL.Query().Get("state"))
	require.Equal(t, "challenge-2", authURL.Query().Get("code_challenge"))
	require.Equal(t, "S256", authURL.Query().Get("code_challenge_method"))
	require.Empty(t, authURL.Query().Get("login_hint"))

	tokens, err := provider.Exchange(ctx, "ms-code", "pkce-verifier")
	require.NoError(t, err)
	require.Equal(t, "ms-access", tokens.AccessToken)
	require.Equal(t, "ms-refresh", tokens.RefreshToken)
	require.Equal(t, fixedNow.Add(time.Hour), tokens.ExpiresAt)
	require.Len(t, tokenForms, 1)
	require.Equal(t, "pkce-verifier", tokenForms[0].Get("code_verifier"))
	require.Empty(t, tokenForms[0].Get("scope"))

	refreshed, err := provider.Refresh(ctx, "ms-refresh")
	require.NoError(t, err)
	require.Equal(t, "ms-refresh", refreshed.RefreshToken)

	address, err := provider.Profile(ctx, "ms-access")
	require.NoError(t, err)
	require.Equal(t, "candidate@example.com", address)

	since := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	result, err := provider.ListMessages(ctx, "ms-access", "", since, 25)
	require.NoError(t, err)
	require.Equal(t, "25", listQuery.Get("$top"))
	require.Contains(t, listQuery.Get("$filter"), "isDraft eq false")
	require.Contains(t, listQuery.Get("$filter"), "receivedDateTime ge 2026-12-29T10:00:00Z")
	require.Len(t, result.Messages, 1)
	msg := result.Messages[0]
	require.Equal(t, "ms-m1", msg.ProviderMessageID)
	require.Equal(t, "conv-1", msg.ThreadID)
	require.Equal(t, "recruiter@employer.test", msg.FromAddress)
	require.Equal(t, []string{"candidate@example.com"}, msg.ToAddresses)
	require.Equal(t, []string{"cc@example.com"}, msg.CcAddresses)
	require.Equal(t, "Assessment invite", msg.Subject)
	require.Equal(t, "Please complete", msg.Snippet)
	require.Equal(t, 1, msg.AttachmentCount)
	require.Equal(t, "2026-12-30T09:30:00Z", msg.ReceivedAt.Format(time.RFC3339))

	body, err := provider.FetchBody(ctx, "ms-access", "ms-m1")
	require.NoError(t, err)
	require.Equal(t, "<p>Complete the assessment</p>", body)
}

func TestGmailAdapter_AddressParsingAndHTMLBody(t *testing.T) {
	require.Equal(t, []string{"a@example.com", "b@example.com"}, parseAddresses("\"A\" <a@example.com>, b@example.com"))
	require.Equal(t, []string{"plain@example.com"}, parseAddresses("plain@example.com"))
	html := base64.RawURLEncoding.EncodeToString([]byte("<b>hi</b>"))
	require.Equal(t, "<b>hi</b>", collectGmailText("multipart/mixed", "", []gmailPart{{
		MimeType: "text/html",
		Body: struct {
			Data string `json:"data"`
		}{Data: html},
	}}))
	require.True(t, strings.Contains(collectGmailText("text/plain", base64.RawURLEncoding.EncodeToString([]byte("plain")), nil), "plain"))
}

func TestGmailAdapter_DraftsAndCapabilities(t *testing.T) {
	ctx := context.Background()
	var createPayload, updatePayload map[string]any
	var deletedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/gmail/v1/users/me/messages/m1":
			require.Contains(t, r.URL.RawQuery, "format=metadata")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m1", "payload": map[string]any{"headers": []map[string]any{
					{"name": "Message-ID", "value": "<orig@example.com>"},
					{"name": "References", "value": "<root@example.com>"},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/gmail/v1/users/me/drafts":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&createPayload))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "draft-1", "message": map[string]any{"id": "draft-msg-1", "threadId": "t1"},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/gmail/v1/users/me/drafts/draft-1":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&updatePayload))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "draft-1", "message": map[string]any{"id": "draft-msg-1", "threadId": "t1"},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/gmail/v1/users/me/drafts/"):
			deletedPath = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	provider := NewGmail(GmailConfig{
		ClientID: "id", ClientSecret: "secret", RedirectURI: "https://api.test/cb",
		AuthURL: srv.URL + "/auth", TokenURL: srv.URL + "/token", APIBaseURL: srv.URL + "/gmail/v1",
		HTTPClient: srv.Client(), Now: func() time.Time { return time.Unix(0, 0) },
	})
	require.Equal(t, CapabilityRead|CapabilityDraft, provider.Capabilities()&(CapabilityRead|CapabilityDraft))
	authURL, err := url.Parse(provider.AuthURL("s", "c", "", CapabilityDraft))
	require.NoError(t, err)
	require.Contains(t, authURL.Query().Get("scope"), ScopeGmailRead)
	require.Contains(t, authURL.Query().Get("scope"), ScopeGmailDraft)
	require.Equal(t, "true", authURL.Query().Get("include_granted_scopes"))
	require.True(t, provider.GrantSupports([]string{ScopeGmailRead, ScopeGmailDraft}, CapabilityDraft))
	require.False(t, provider.GrantSupports([]string{ScopeGmailRead}, CapabilityDraft))
	require.False(t, provider.GrantSupports([]string{ScopeGmailRead, ScopeGmailDraft}, CapabilitySend))

	in := DraftInput{
		ToAddresses: []string{"Recruiter <recruiter@example.com>"},
		CcAddresses: []string{"cc@example.com"},
		Subject:     "Re: Interview",
		BodyText:    "Thanks, Tuesday works.",
		InReplyTo:   &ReplyRef{ProviderMessageID: "m1", ThreadID: "t1"},
	}
	result, err := provider.CreateDraft(ctx, "access", "candidate@example.com", in)
	require.NoError(t, err)
	require.Equal(t, "draft-1", result.ProviderDraftID)
	require.Equal(t, "draft-msg-1", result.ProviderMessageID)
	require.Equal(t, "t1", result.ThreadID)
	message := createPayload["message"].(map[string]any)
	require.Equal(t, "t1", message["threadId"])
	rawBytes, err := base64.RawURLEncoding.DecodeString(message["raw"].(string))
	require.NoError(t, err)
	raw := string(rawBytes)
	require.Contains(t, raw, "From: candidate@example.com")
	require.Contains(t, raw, "recruiter@example.com")
	require.Contains(t, raw, "In-Reply-To: <orig@example.com>")
	require.Contains(t, raw, "References: <root@example.com> <orig@example.com>")
	require.Contains(t, raw, "Subject: Re: Interview")

	updateCapsIn := in
	updateCapsIn.BodyText = "Edited reply"
	updated, err := provider.UpdateDraft(ctx, "access", "candidate@example.com", "draft-1", updateCapsIn)
	require.NoError(t, err)
	require.Equal(t, "draft-1", updated.ProviderDraftID)
	require.NotNil(t, updatePayload["message"])
	require.NoError(t, provider.DeleteDraft(ctx, "access", "draft-1"))
	require.Equal(t, "/gmail/v1/users/me/drafts/draft-1", deletedPath)
}

func TestMicrosoftAdapter_DraftsAndCapabilities(t *testing.T) {
	ctx := context.Background()
	var patched map[string]any
	var created map[string]any
	var deleted string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/me/messages/ms-m1/createReply":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "draft-ms-1", "conversationId": "conv-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/me/messages":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&created))
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "draft-ms-2", "conversationId": "conv-2"})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1.0/me/messages/draft-ms-1":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&patched))
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "draft-ms-1", "conversationId": "conv-1"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1.0/me/messages/draft-ms-1":
			deleted = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	provider := NewMicrosoft(MicrosoftConfig{
		ClientID: "id", ClientSecret: "secret", RedirectURI: "https://api.test/cb",
		Tenant: "common", AuthBaseURL: srv.URL, GraphBaseURL: srv.URL + "/v1.0",
		HTTPClient: srv.Client(), Now: func() time.Time { return time.Unix(0, 0) },
	})
	require.Equal(t, CapabilityRead|CapabilityDraft, provider.Capabilities()&(CapabilityRead|CapabilityDraft))
	authURL, err := url.Parse(provider.AuthURL("s", "c", "", CapabilityDraft))
	require.NoError(t, err)
	require.Equal(t, "offline_access User.Read Mail.ReadWrite", authURL.Query().Get("scope"))
	require.NotContains(t, authURL.Query().Get("scope"), "Mail.Send")
	require.True(t, provider.GrantSupports([]string{"Mail.ReadWrite"}, CapabilityDraft))
	require.False(t, provider.GrantSupports([]string{"Mail.Read"}, CapabilityDraft))
	require.False(t, provider.GrantSupports([]string{"Mail.ReadWrite"}, CapabilitySend))

	result, err := provider.CreateDraft(ctx, "access", "candidate@example.com", DraftInput{
		ToAddresses: []string{"recruiter@example.com"},
		Subject:     "Re: Interview",
		BodyText:    "Thanks, Tuesday works.",
		InReplyTo:   &ReplyRef{ProviderMessageID: "ms-m1", ThreadID: "conv-1"},
	})
	require.NoError(t, err)
	require.Equal(t, "draft-ms-1", result.ProviderDraftID)
	require.Equal(t, "conv-1", result.ThreadID)
	require.Equal(t, "Re: Interview", patched["subject"])
	body := patched["body"].(map[string]any)
	require.Equal(t, "Thanks, Tuesday works.", body["content"])
	to := patched["toRecipients"].([]any)
	require.Len(t, to, 1)
	require.Equal(t, "recruiter@example.com", to[0].(map[string]any)["emailAddress"].(map[string]any)["address"])

	newDraft, err := provider.CreateDraft(ctx, "access", "", DraftInput{
		ToAddresses: []string{"other@example.com"}, Subject: "Hello", BodyText: "New draft",
	})
	require.NoError(t, err)
	require.Equal(t, "draft-ms-2", newDraft.ProviderDraftID)
	require.Equal(t, "Hello", created["subject"])

	updated, err := provider.UpdateDraft(ctx, "access", "", "draft-ms-1", DraftInput{
		ToAddresses: []string{"recruiter@example.com"}, Subject: "Re: Interview", BodyText: "Edited",
	})
	require.NoError(t, err)
	require.Equal(t, "draft-ms-1", updated.ProviderDraftID)
	require.NoError(t, provider.DeleteDraft(ctx, "access", "draft-ms-1"))
	require.Equal(t, "/v1.0/me/messages/draft-ms-1", deleted)
}

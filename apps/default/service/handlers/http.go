// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/pitabwire/util"

	"github.com/antinvestor/service-mailbox/apps/default/service/business"
)

// Edge hosts the public provider callback and notification webhooks. These
// endpoints are not Connect RPCs because browsers and providers call them.
type Edge struct {
	Engine        *business.Engine
	WebhookSecret string
}

// OAuthCallback completes a provider consent flow and redirects the browser
// to the consumer's return_url with mailbox_status=connected or error.
func (e *Edge) OAuthCallback(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	oauthErr := r.URL.Query().Get("error")
	if oauthErr != "" && r.URL.Query().Get("error_description") != "" {
		oauthErr = oauthErr + ": " + r.URL.Query().Get("error_description")
	}
	redirectURL, err := e.Engine.CompleteOAuth(r.Context(), provider, state, code, oauthErr)
	if redirectURL != "" {
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}
	if err != nil {
		util.Log(r.Context()).WithError(err).WithField("provider", provider).Warn("mailbox oauth callback rejected")
	}
	http.Error(w, "mailbox authorization could not be completed", http.StatusBadRequest)
}

// ProviderWebhook triggers a bounded sync pass for Gmail Pub/Sub pushes or
// Microsoft Graph change notifications. Provider validation handshakes are
// answered inline. If a secret is configured it must match the header or
// query parameter.
func (e *Edge) ProviderWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if validationToken := r.URL.Query().Get("validationToken"); validationToken != "" {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(validationToken))
		return
	}
	if strings.TrimSpace(e.WebhookSecret) != "" {
		provided := r.Header.Get("X-Mailbox-Webhook-Secret")
		if provided == "" {
			provided = r.URL.Query().Get("secret")
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(e.WebhookSecret)) != 1 {
			http.Error(w, "unauthorised webhook", http.StatusUnauthorized)
			return
		}
	}
	provider := r.PathValue("provider")
	summary, err := e.Engine.RunSync(r.Context(), "", 10)
	if err != nil {
		util.Log(r.Context()).WithError(err).WithField("provider", provider).Warn("mailbox webhook sync failed")
		http.Error(w, "sync failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "accepted",
		"connections":      summary.Connections,
		"messages_added":   summary.MessagesAdded,
		"messages_updated": summary.MessagesUpdated,
	})
}

// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/pitabwire/util"
)

// Crypto encrypts transient local data only: the OAuth PKCE verifier and the
// short-lived message body cache. Mailbox credentials (OAuth tokens and
// IMAP/SMTP passwords) are stored in the Settings Service, not here.
type Crypto struct {
	key []byte
}

// NewCrypto parses a 32-byte key from hex or base64. 16/24-byte keys are
// accepted for local development; production configuration should use 32.
func NewCrypto(raw string) (*Crypto, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("MAILBOX_ENCRYPTION_KEY is required")
	}
	var key []byte
	if len(raw) == 64 {
		if decoded, err := hex.DecodeString(raw); err == nil {
			key = decoded
		}
	}
	if key == nil {
		if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
			key = decoded
		}
	}
	if key == nil {
		if decoded, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
			key = decoded
		}
	}
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, errors.New("MAILBOX_ENCRYPTION_KEY must decode to 16, 24 or 32 bytes")
	}
	return &Crypto{key: key}, nil
}

// Encrypt returns base64 ciphertext, or "" for empty plaintext.
func (c *Crypto) Encrypt(plaintext string) (string, error) {
	if c == nil {
		return "", errors.New("mailbox crypto is not configured")
	}
	if plaintext == "" {
		return "", nil
	}
	raw, err := util.EncryptValue(c.key, []byte(plaintext))
	if err != nil {
		return "", fmt.Errorf("encrypt: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// Decrypt reverses Encrypt. Empty ciphertext returns "". Never include the
// ciphertext in an error message.
func (c *Crypto) Decrypt(ciphertext string) (string, error) {
	if strings.TrimSpace(ciphertext) == "" {
		return "", nil
	}
	if c == nil {
		return "", errors.New("mailbox crypto is not configured")
	}
	raw, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	plain, err := util.DecryptValue(c.key, raw)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	return string(plain), nil
}

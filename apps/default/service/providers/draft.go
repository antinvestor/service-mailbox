// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package providers

import (
	"encoding/base64"
	"fmt"
	"net/mail"
	"strings"
)

// normaliseAddressList validates and canonicalises addresses for a provider
// payload. It rejects header injection attempts rather than passing them on.
func normaliseAddressList(addresses []string) ([]string, error) {
	out := make([]string, 0, len(addresses))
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
		out = append(out, parsed.String())
	}
	return out, nil
}

func safeHeaderValue(value string) (string, error) {
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("invalid header value")
	}
	return strings.TrimSpace(value), nil
}

func foldedBase64(text string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(text))
	var out strings.Builder
	for len(encoded) > 76 {
		out.WriteString(encoded[:76])
		out.WriteString("\r\n")
		encoded = encoded[76:]
	}
	out.WriteString(encoded)
	return out.String()
}

// buildPlainTextRFC822 builds a simple text/plain message for providers that
// accept raw RFC 822 (for example Gmail drafts).
func buildPlainTextRFC822(from string, in DraftInput, inReplyTo, references string) (string, error) {
	return buildPlainTextRFC822WithID(from, in, inReplyTo, references, "")
}

// buildPlainTextRFC822WithID builds a raw text/plain message with an optional
// RFC 5322 Message-ID header (used by IMAP draft lookup and threading).
func buildPlainTextRFC822WithID(from string, in DraftInput, inReplyTo, references, messageID string) (string, error) {
	to, err := normaliseAddressList(in.ToAddresses)
	if err != nil {
		return "", err
	}
	cc, err := normaliseAddressList(in.CcAddresses)
	if err != nil {
		return "", err
	}
	bcc, err := normaliseAddressList(in.BccAddresses)
	if err != nil {
		return "", err
	}
	if len(to) == 0 {
		return "", fmt.Errorf("at least one recipient is required")
	}
	subject, err := safeHeaderValue(in.Subject)
	if err != nil {
		return "", err
	}
	inReplyTo, err = safeHeaderValue(inReplyTo)
	if err != nil {
		return "", err
	}
	references, err = safeHeaderValue(references)
	if err != nil {
		return "", err
	}
	messageID, err = safeHeaderValue(messageID)
	if err != nil {
		return "", err
	}
	headers := make([]string, 0, 12)
	if messageID != "" {
		headers = append(headers, "Message-ID: "+messageID)
	}
	if from != "" {
		fromHeader, fromErr := safeHeaderValue(from)
		if fromErr != nil {
			return "", fromErr
		}
		headers = append(headers, "From: "+fromHeader)
	}
	headers = append(headers, "To: "+strings.Join(to, ", "))
	if len(cc) > 0 {
		headers = append(headers, "Cc: "+strings.Join(cc, ", "))
	}
	if len(bcc) > 0 {
		headers = append(headers, "Bcc: "+strings.Join(bcc, ", "))
	}
	headers = append(headers, "Subject: "+subject)
	if inReplyTo != "" {
		headers = append(headers, "In-Reply-To: "+inReplyTo)
	}
	if references != "" {
		headers = append(headers, "References: "+references)
	}
	headers = append(headers,
		"MIME-Version: 1.0",
		`Content-Type: text/plain; charset="UTF-8"`,
		"Content-Transfer-Encoding: base64",
	)
	return strings.Join(headers, "\r\n") + "\r\n\r\n" + foldedBase64(in.BodyText) + "\r\n", nil
}

func appendReference(existing, messageID string) string {
	existing = strings.TrimSpace(existing)
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		return existing
	}
	if existing == "" {
		return messageID
	}
	for _, part := range strings.Fields(existing) {
		if part == messageID {
			return existing
		}
	}
	return existing + " " + messageID
}

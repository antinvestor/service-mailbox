// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package models

import (
	"time"

	"github.com/pitabwire/frame/v3/data"
)

const (
	ProviderGmail      = "gmail"
	ProviderMicrosoft  = "microsoft"
	ProviderForwarding = "forwarding"
	ProviderImap       = "imap"

	StatusPending = "pending"
	StatusActive  = "active"
	StatusPaused  = "paused"
	StatusError   = "error"
	StatusRevoked = "revoked"

	GrantActive  = "active"
	GrantRevoked = "revoked"
	GrantExpired = "expired"

	DirectionInbound  = "inbound"
	DirectionOutbound = "outbound"

	EventConnectionConnected    = "connection.connected"
	EventConnectionDisconnected = "connection.disconnected"
	EventConnectionPaused       = "connection.paused"
	EventConnectionResumed      = "connection.resumed"
	EventMessageReceived        = "message.received"
	EventMessageUpdated         = "message.updated"
	EventMessageDeleted         = "message.deleted"
)

// Connection is one connected mailbox owned by a profile. OAuth tokens and
// IMAP/SMTP passwords are secret settings in the Settings Service, keyed by
// the connection; they are never stored on this row or returned by any API.
type Connection struct {
	data.BaseModel
	ProfileID          string     `gorm:"type:varchar(80);not null;index"`
	Provider           string     `gorm:"type:varchar(20);not null"`
	Address            string     `gorm:"type:varchar(320);not null"`
	Status             string     `gorm:"type:varchar(20);not null"`
	ProviderScopes     string     `gorm:"type:jsonb;not null;default:'[]'"`
	BackfillWindowDays int        `gorm:"not null;default:90"`
	ImapConfig         string     `gorm:"type:jsonb;not null;default:'{}'"`
	TokenExpiresAt     *time.Time `gorm:"column:token_expires_at"`
	SyncCursor         string     `gorm:"type:text;not null;default:''"`
	LastSyncAt         *time.Time `gorm:"column:last_sync_at"`
	LastErrorCode      string     `gorm:"type:varchar(80);not null;default:''"`
	VerifiedAt         *time.Time `gorm:"column:verified_at"`
}

func (Connection) TableName() string { return "mailbox_connections" }

// Grant is a user-consented consumer service's access to one connection. It is
// bound to the service subject that initiated consent so another service cannot
// reuse it.
type Grant struct {
	data.BaseModel
	ConnectionID string     `gorm:"type:varchar(50);not null;index"`
	Consumer     string     `gorm:"type:varchar(80);not null"`
	Purpose      string     `gorm:"type:varchar(300);not null;default:''"`
	Scopes       string     `gorm:"type:jsonb;not null;default:'[]'"`
	Status       string     `gorm:"type:varchar(20);not null"`
	OwnerSubject string     `gorm:"type:varchar(200);not null;index"`
	RevokedAt    *time.Time `gorm:"column:revoked_at"`
}

func (Grant) TableName() string { return "mailbox_consumer_grants" }

// OAuthState is a short-lived, single-use provider consent state with PKCE.
type OAuthState struct {
	data.BaseModel
	StateHash          string     `gorm:"type:varchar(64);not null;uniqueIndex"`
	ProfileID          string     `gorm:"type:varchar(80);not null"`
	OwnerSubject       string     `gorm:"type:varchar(200);not null"`
	Provider           string     `gorm:"type:varchar(20);not null"`
	Consumer           string     `gorm:"type:varchar(80);not null"`
	Purpose            string     `gorm:"type:varchar(300);not null;default:''"`
	Scopes             string     `gorm:"type:jsonb;not null;default:'[]'"`
	ReturnURL          string     `gorm:"type:text;not null"`
	BackfillWindowDays int        `gorm:"not null;default:90"`
	LoginHint          string     `gorm:"type:varchar(320);not null;default:''"`
	PKCEVerifierCipher string     `gorm:"type:text;not null"`
	ExpiresAt          time.Time  `gorm:"not null"`
	ConsumedAt         *time.Time `gorm:"column:consumed_at"`
}

func (OAuthState) TableName() string { return "mailbox_oauth_states" }

// Message is normalised provider metadata. BodyCipher is a short-lived
// encrypted cache populated only when a consumer fetches a message body.
type Message struct {
	data.BaseModel
	ConnectionID      string     `gorm:"type:varchar(50);not null;index"`
	ProfileID         string     `gorm:"type:varchar(80);not null;index"`
	ProviderMessageID string     `gorm:"type:varchar(320);not null"`
	ThreadID          string     `gorm:"type:varchar(320);not null;default:''"`
	Direction         string     `gorm:"type:varchar(20);not null;default:'inbound'"`
	FromAddress       string     `gorm:"type:varchar(320);not null;default:''"`
	ToAddresses       string     `gorm:"type:jsonb;not null;default:'[]'"`
	CcAddresses       string     `gorm:"type:jsonb;not null;default:'[]'"`
	Subject           string     `gorm:"type:text;not null;default:''"`
	Snippet           string     `gorm:"type:text;not null;default:''"`
	Labels            string     `gorm:"type:jsonb;not null;default:'[]'"`
	AttachmentCount   int        `gorm:"not null;default:0"`
	ReceivedAt        time.Time  `gorm:"not null"`
	IsDeleted         bool       `gorm:"not null;default:false"`
	BodyCipher        string     `gorm:"type:text;not null;default:''"`
	BodyExpiresAt     *time.Time `gorm:"column:body_expires_at"`
}

func (Message) TableName() string { return "mailbox_messages" }

// Draft is a provider-side draft or reply draft created by a consumer. The
// service never sends drafts; body_cipher holds the user-visible text for
// listing and editing until the draft is deleted.
type Draft struct {
	data.BaseModel
	ConnectionID       string `gorm:"type:varchar(50);not null;index"`
	ProfileID          string `gorm:"type:varchar(80);not null;index"`
	ProviderDraftID    string `gorm:"type:varchar(320);not null"`
	ProviderMessageID  string `gorm:"type:varchar(320);not null;default:''"`
	ThreadID           string `gorm:"type:varchar(320);not null;default:''"`
	InReplyToMessageID string `gorm:"type:varchar(50);not null;default:''"`
	ToAddresses        string `gorm:"type:jsonb;not null;default:'[]'"`
	CcAddresses        string `gorm:"type:jsonb;not null;default:'[]'"`
	BccAddresses       string `gorm:"type:jsonb;not null;default:'[]'"`
	Subject            string `gorm:"type:text;not null;default:''"`
	BodyCipher         string `gorm:"type:text;not null;default:''"`
	IdempotencyKey     string `gorm:"type:varchar(200);not null;default:''"`
}

func (Draft) TableName() string { return "mailbox_drafts" }

// Event is an ordered, idempotent record on a connection stream. Sequence is
// assigned by the datastore and is monotonic for consumer cursors.
type Event struct {
	data.BaseModel
	ConnectionID string     `gorm:"type:varchar(50);not null;index"`
	ProfileID    string     `gorm:"type:varchar(80);not null;index"`
	Type         string     `gorm:"type:varchar(40);not null"`
	MessageID    string     `gorm:"type:varchar(50);not null;default:''"`
	ThreadID     string     `gorm:"type:varchar(320);not null;default:''"`
	OccurredAt   time.Time  `gorm:"not null"`
	DedupeKey    string     `gorm:"type:varchar(200);not null;default:''"`
	DataJSON     string     `gorm:"type:jsonb;not null;default:'{}'"`
	PublishedAt  *time.Time `gorm:"column:published_at"`
	Sequence     int64      `gorm:"column:sequence;not null;index"`
}

func (Event) TableName() string { return "mailbox_events" }

// NewBase builds base tenancy/audit fields copied onto rows owned by a
// connection or state.
func NewBase(id, actor, tenantID, partitionID, accessID string, now time.Time) data.BaseModel {
	return data.BaseModel{
		ID:          id,
		CreatedAt:   now,
		ModifiedAt:  now,
		CreatedBy:   actor,
		ModifiedBy:  actor,
		TenantID:    tenantID,
		PartitionID: partitionID,
		AccessID:    accessID,
	}
}

// All is the AutoMigrate list. Partial unique indexes live in SQL only.
func All() []any {
	return []any{&Connection{}, &Grant{}, &OAuthState{}, &Message{}, &Draft{}, &Event{}}
}

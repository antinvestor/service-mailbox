// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import "errors"

var (
	ErrInvalid   = errors.New("invalid request")
	ErrNotFound  = errors.New("not found")
	ErrForbidden = errors.New("forbidden")
	ErrConflict  = errors.New("conflict")
	ErrProvider  = errors.New("mail provider error")
)

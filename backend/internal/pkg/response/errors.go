package response

import "errors"

var (
	ErrInvalidOperation = errors.New("invalid operation")
	ErrResourceInUse    = errors.New("resource is in use")
	ErrProtectedRole    = errors.New("protected system role")
)

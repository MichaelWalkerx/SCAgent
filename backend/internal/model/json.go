package model

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
)

// JSONB stores PostgreSQL jsonb values without exposing them as base64 in JSON APIs.
type JSONB json.RawMessage

func (j JSONB) Value() (driver.Value, error) {
	if len(j) == 0 {
		return []byte("null"), nil
	}
	if !json.Valid(j) {
		return nil, errors.New("invalid JSONB value")
	}
	return []byte(j), nil
}

func (j *JSONB) Scan(value interface{}) error {
	if value == nil {
		*j = nil
		return nil
	}
	switch typed := value.(type) {
	case []byte:
		*j = append((*j)[:0], typed...)
		return nil
	case string:
		*j = append((*j)[:0], typed...)
		return nil
	default:
		return errors.New("unsupported JSONB database value")
	}
}

func (j JSONB) MarshalJSON() ([]byte, error) {
	if len(j) == 0 {
		return []byte("null"), nil
	}
	return j, nil
}

func (j *JSONB) UnmarshalJSON(data []byte) error {
	if !json.Valid(data) {
		return errors.New("invalid JSON")
	}
	*j = append((*j)[:0], data...)
	return nil
}

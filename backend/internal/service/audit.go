package service

import (
	"context"
	"encoding/json"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
)

func WriteAudit(ctx context.Context, db *gorm.DB, userID *int64, username, action, resource, resourceID, ip string, detail interface{}) error {
	if detail == nil {
		detail = map[string]interface{}{}
	}
	encoded, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	entry := &model.AuditLog{
		UserID: userID, Username: username, Action: action, Resource: resource,
		ResourceID: resourceID, IPAddress: ip, DetailJSON: model.JSONB(encoded),
	}
	return db.WithContext(ctx).Create(entry).Error
}

package repository

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"gorm.io/gorm"
	"scagent/backend/internal/middleware"
)

var ErrDataScopeDenied = errors.New("resource is outside the principal data scope")

type OwnedResource struct {
	ID        int64
	DeptID    int64
	CreatedBy int64
}

// ApplyDataScope adds the same visibility rule to every department-owned resource.
func ApplyDataScope(db *gorm.DB, principal *middleware.Principal, deptColumn, creatorColumn string) *gorm.DB {
	switch principal.DataScope {
	case "ALL":
		return db
	case "DEPT_AND_CHILD":
		prefix := principal.User.Department.Ancestors + "," + strconv.FormatInt(principal.User.DeptID, 10)
		return db.Where(deptColumn+" IN (SELECT id FROM departments WHERE deleted_at IS NULL AND (id = ? OR ancestors LIKE ?))", principal.User.DeptID, prefix+",%")
	case "DEPT_ONLY":
		return db.Where(deptColumn+" = ?", principal.User.DeptID)
	default:
		return db.Where(creatorColumn+" = ?", principal.User.ID)
	}
}

func Visible(principal *middleware.Principal, resource OwnedResource, descendantIDs []int64) bool {
	switch principal.DataScope {
	case "ALL":
		return true
	case "DEPT_AND_CHILD":
		if resource.DeptID == principal.User.DeptID {
			return true
		}
		for _, id := range descendantIDs {
			if id == resource.DeptID {
				return true
			}
		}
		return false
	case "DEPT_ONLY":
		return resource.DeptID == principal.User.DeptID
	default:
		return resource.CreatedBy == principal.User.ID
	}
}

func CheckAccess(ctx context.Context, db *gorm.DB, principal *middleware.Principal, resource OwnedResource) error {
	if principal.DataScope != "DEPT_AND_CHILD" {
		if Visible(principal, resource, nil) {
			return nil
		}
		return ErrDataScopeDenied
	}
	var ids []int64
	prefix := principal.User.Department.Ancestors + "," + strconv.FormatInt(principal.User.DeptID, 10)
	if err := db.WithContext(ctx).Table("departments").Where("deleted_at IS NULL AND (id = ? OR ancestors LIKE ?)", principal.User.DeptID, prefix+",%").Pluck("id", &ids).Error; err != nil {
		return err
	}
	if !Visible(principal, resource, ids) {
		return ErrDataScopeDenied
	}
	return nil
}

func DepartmentIDs(ctx context.Context, db *gorm.DB, rootID int64) ([]int64, error) {
	var root struct {
		Ancestors string
	}
	if err := db.WithContext(ctx).Table("departments").Select("ancestors").Where("id = ? AND deleted_at IS NULL", rootID).Take(&root).Error; err != nil {
		return nil, err
	}
	var ids []int64
	prefix := root.Ancestors + "," + strconv.FormatInt(rootID, 10) + ",%"
	err := db.WithContext(ctx).Table("departments").Where("deleted_at IS NULL AND (id = ? OR ancestors LIKE ?)", rootID, prefix).Order("id").Pluck("id", &ids).Error
	return ids, err
}

func PathContains(ancestors string, departmentID int64) bool {
	needle := strconv.FormatInt(departmentID, 10)
	for _, part := range strings.Split(ancestors, ",") {
		if part == needle {
			return true
		}
	}
	return false
}

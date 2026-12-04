package handler

import (
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
)

type DepartmentHandler struct{ db *gorm.DB }

func NewDepartmentHandler(db *gorm.DB) *DepartmentHandler { return &DepartmentHandler{db: db} }

func (h *DepartmentHandler) Tree(c *gin.Context) {
	var departments []model.Department
	if err := h.db.WithContext(c.Request.Context()).Order("sort_order, id").Find(&departments).Error; writeError(c, err, "部门不存在") {
		return
	}
	response.OK(c, buildDepartmentTree(departments, 0))
}

func buildDepartmentTree(departments []model.Department, parentID int64) []model.Department {
	children := make([]model.Department, 0)
	for _, department := range departments {
		if department.ParentID == parentID {
			department.Children = buildDepartmentTree(departments, department.ID)
			children = append(children, department)
		}
	}
	sort.SliceStable(children, func(i, j int) bool {
		if children[i].SortOrder == children[j].SortOrder {
			return children[i].ID < children[j].ID
		}
		return children[i].SortOrder < children[j].SortOrder
	})
	return children
}

type departmentInput struct {
	ParentID  *int64 `json:"parent_id"`
	Name      string `json:"name"`
	Code      string `json:"code"`
	SortOrder *int   `json:"sort_order"`
	Status    *int16 `json:"status"`
}

func validateDepartmentInput(input departmentInput) (string, string, bool) {
	name, code := required(input.Name), required(input.Code)
	if name == "" || code == "" || len(name) > 128 || len(code) > 64 {
		return name, code, false
	}
	return name, code, input.Status == nil || *input.Status == 0 || *input.Status == 1
}

func (h *DepartmentHandler) Create(c *gin.Context) {
	var input departmentInput
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	name, code, valid := validateDepartmentInput(input)
	if !valid {
		response.BadRequest(c, "部门名称、编码或状态不合法", nil)
		return
	}
	parentID := int64(0)
	if input.ParentID != nil {
		parentID = *input.ParentID
	}
	department := model.Department{ParentID: parentID, Name: name, Code: code}
	if input.SortOrder != nil {
		department.SortOrder = *input.SortOrder
	}
	department.Status = 1
	if input.Status != nil {
		department.Status = *input.Status
	}
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if parentID == 0 {
			department.Ancestors = "0"
		} else {
			var parent model.Department
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&parent, parentID).Error; err != nil {
				return err
			}
			department.Ancestors = parent.Ancestors + "," + strconv.FormatInt(parent.ID, 10)
		}
		return tx.Create(&department).Error
	})
	if writeError(c, err, "父部门不存在") {
		return
	}
	p, _ := principal(c)
	audit(c, h.db, p, "DEPARTMENT_CREATE", "department", strconv.FormatInt(department.ID, 10), map[string]interface{}{"name": department.Name, "code": department.Code})
	response.OK(c, department)
}

func (h *DepartmentHandler) Update(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	var input departmentInput
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	name, code, valid := validateDepartmentInput(input)
	if !valid {
		response.BadRequest(c, "部门名称、编码或状态不合法", nil)
		return
	}
	var department model.Department
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var departments []model.Department
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Find(&departments).Error; err != nil {
			return err
		}
		byID := make(map[int64]*model.Department, len(departments))
		for i := range departments {
			byID[departments[i].ID] = &departments[i]
		}
		current, found := byID[id]
		if !found {
			return gorm.ErrRecordNotFound
		}
		parentID := current.ParentID
		if input.ParentID != nil {
			parentID = *input.ParentID
		}
		if id == 1 && parentID != 0 {
			return fmt.Errorf("root department cannot be moved: %w", response.ErrInvalidOperation)
		}
		newAncestors := "0"
		if parentID != 0 {
			parent, exists := byID[parentID]
			if !exists {
				return gorm.ErrRecordNotFound
			}
			if parentID == id || isDepartmentDescendant(parent, current) {
				return response.ErrInvalidOperation
			}
			newAncestors = parent.Ancestors + "," + strconv.FormatInt(parent.ID, 10)
		}
		oldPrefix := current.Ancestors + "," + strconv.FormatInt(id, 10)
		newPrefix := newAncestors + "," + strconv.FormatInt(id, 10)
		for i := range departments {
			d := &departments[i]
			newPath := ""
			if d.ID == id {
				newPath = newAncestors
			} else if len(d.Ancestors) > len(oldPrefix) && d.Ancestors[:len(oldPrefix)+1] == oldPrefix+"," {
				newPath = newPrefix + d.Ancestors[len(oldPrefix):]
			}
			if newPath != "" && newPath != d.Ancestors {
				if err := tx.Model(&model.Department{}).Where("id = ?", d.ID).Update("ancestors", newPath).Error; err != nil {
					return err
				}
			}
		}
		updates := map[string]interface{}{"parent_id": parentID, "ancestors": newAncestors, "name": name, "code": code}
		if input.SortOrder != nil {
			updates["sort_order"] = *input.SortOrder
		}
		if input.Status != nil {
			updates["status"] = *input.Status
		}
		if id == 1 {
			updates["status"] = int16(1)
		}
		return tx.Model(&model.Department{}).Where("id = ?", id).Updates(updates).Error
	})
	if errors.Is(err, response.ErrInvalidOperation) {
		response.BadRequest(c, "根部门不可移动，且父部门不能是自身或其子部门", nil)
		return
	}
	if writeError(c, err, "部门或父部门不存在") {
		return
	}
	if err := h.db.WithContext(c.Request.Context()).First(&department, id).Error; writeError(c, err, "部门不存在") {
		return
	}
	p, _ := principal(c)
	audit(c, h.db, p, "DEPARTMENT_UPDATE", "department", strconv.FormatInt(id, 10), map[string]interface{}{"name": name, "code": code})
	response.OK(c, department)
}

func isDepartmentDescendant(department, parent *model.Department) bool {
	parentPath := parent.Ancestors + "," + strconv.FormatInt(parent.ID, 10)
	prefix := parentPath + ","
	return department.Ancestors == parentPath || len(department.Ancestors) > len(prefix) && department.Ancestors[:len(prefix)] == prefix
}

func (h *DepartmentHandler) Delete(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	if id == 1 {
		response.Conflict(c, "根部门不可删除")
		return
	}
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var department model.Department
		if err := tx.First(&department, id).Error; err != nil {
			return err
		}
		var children, users int64
		if err := tx.Model(&model.Department{}).Where("parent_id = ?", id).Count(&children).Error; err != nil {
			return err
		}
		if err := tx.Model(&model.User{}).Where("dept_id = ?", id).Count(&users).Error; err != nil {
			return err
		}
		if children > 0 || users > 0 {
			return response.ErrResourceInUse
		}
		return tx.Delete(&department).Error
	})
	if errors.Is(err, response.ErrResourceInUse) {
		response.Conflict(c, "该部门存在子部门或直属用户，无法删除")
		return
	}
	if writeError(c, err, "部门不存在") {
		return
	}
	p, _ := principal(c)
	audit(c, h.db, p, "DEPARTMENT_DELETE", "department", strconv.FormatInt(id, 10), nil)
	response.OK(c, gin.H{"deleted": true})
}

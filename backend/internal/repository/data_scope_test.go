package repository

import (
	"testing"

	"scagent/backend/internal/middleware"
	"scagent/backend/internal/model"
)

func TestDataScopeVisibility(t *testing.T) {
	t.Parallel()
	resource := OwnedResource{ID: 20, DeptID: 12, CreatedBy: 8}
	tests := []struct {
		scope       string
		dept        int64
		user        int64
		descendants []int64
		want        bool
	}{
		{"ALL", 1, 2, nil, true},
		{"DEPT_AND_CHILD", 10, 2, []int64{10, 11, 12}, true},
		{"DEPT_AND_CHILD", 10, 2, []int64{10, 11}, false},
		{"DEPT_AND_CHILD", 12, 2, nil, true},
		{"DEPT_ONLY", 12, 2, nil, true},
		{"DEPT_ONLY", 10, 8, nil, false},
		{"SELF_ONLY", 12, 8, nil, true},
		{"SELF_ONLY", 12, 7, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.scope, func(t *testing.T) {
			p := middleware.NewPrincipal(&model.User{ID: tt.user, DeptID: tt.dept, Roles: []model.Role{{DataScope: tt.scope}}})
			if got := Visible(p, resource, tt.descendants); got != tt.want {
				t.Fatalf("Visible() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPathContainsUsesWholePathSegment(t *testing.T) {
	t.Parallel()
	if !PathContains("0,1,12", 12) || PathContains("0,1,12", 1) && PathContains("0,1,12", 2) {
		t.Fatal("department path matching must use complete numeric segments")
	}
	if PathContains("0,1,120", 12) {
		t.Fatal("a partial department ID must not grant access")
	}
}

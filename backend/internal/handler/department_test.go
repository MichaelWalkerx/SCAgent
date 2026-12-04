package handler

import (
	"testing"

	"scagent/backend/internal/model"
)

func TestBuildDepartmentTree(t *testing.T) {
	t.Parallel()
	tree := buildDepartmentTree([]model.Department{
		{ID: 1, ParentID: 0, Ancestors: "0", Name: "总公司"},
		{ID: 3, ParentID: 2, Ancestors: "0,1,2", Name: "后端组"},
		{ID: 2, ParentID: 1, Ancestors: "0,1", Name: "研发部"},
	}, 0)
	if len(tree) != 1 || len(tree[0].Children) != 1 || len(tree[0].Children[0].Children) != 1 {
		t.Fatalf("unexpected department tree: %#v", tree)
	}
	if tree[0].Children[0].Children[0].Name != "后端组" {
		t.Fatal("nested child was not preserved")
	}
}

func TestDepartmentDescendantUsesMaterializedPath(t *testing.T) {
	t.Parallel()
	parent := model.Department{ID: 2, Ancestors: "0,1"}
	if !isDepartmentDescendant(&model.Department{ID: 3, Ancestors: "0,1,2"}, &parent) {
		t.Fatal("expected child to be detected")
	}
	if isDepartmentDescendant(&model.Department{ID: 4, Ancestors: "0,1,20"}, &parent) {
		t.Fatal("partial path IDs must not be treated as descendants")
	}
}

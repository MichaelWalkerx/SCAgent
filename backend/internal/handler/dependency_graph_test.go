package handler

import (
	"reflect"
	"testing"

	"scagent/backend/internal/model"
)

func TestDependencyGraphGroupsProjectLevelDependenciesByManifest(t *testing.T) {
	t.Parallel()
	components := []model.TaskComponent{
		{ID: 1, TaskID: 9, Name: "direct", PURL: "pkg:npm/direct@1.0.0", IsDirect: true, ManifestPath: "package-lock.json"},
		{ID: 2, TaskID: 9, Name: "nested", PURL: "pkg:npm/nested@1.0.0", ParentPURL: "pkg:npm/direct@1.0.0", ManifestPath: "package-lock.json"},
		{ID: 3, TaskID: 9, Name: "hoisted", PURL: "pkg:npm/hoisted@1.0.0", ParentPURL: "pkg:npm/project@1.0.0", ManifestPath: "package-lock.json"},
	}
	graph := dependencyGraph(components, components, false)
	if got, want := graph["root_ids"], []int64{1, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected roots: got %#v want %#v", got, want)
	}
	if got, want := graph["edges"], []dependencyEdge{{ParentID: 1, ChildID: 2}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected edges: got %#v want %#v", got, want)
	}
	manifests := graph["manifests"].([]dependencyManifest)
	if len(manifests) != 1 || manifests[0].ManifestPath != "package-lock.json" || !reflect.DeepEqual(manifests[0].RootIDs, []int64{1, 3}) {
		t.Fatalf("project-level dependency was not grouped by manifest: %#v", manifests)
	}
}

func TestDependencyGraphFilterKeepsMatchedNodeAncestors(t *testing.T) {
	t.Parallel()
	components := []model.TaskComponent{
		{ID: 1, Name: "root", PURL: "pkg:npm/root@1.0.0", IsDirect: true, ManifestPath: "package-lock.json"},
		{ID: 2, Name: "parent", PURL: "pkg:npm/parent@1.0.0", ParentPURL: "pkg:npm/root@1.0.0", ManifestPath: "package-lock.json"},
		{ID: 3, Name: "match", PURL: "pkg:npm/match@1.0.0", ParentPURL: "pkg:npm/parent@1.0.0", ManifestPath: "package-lock.json"},
		{ID: 4, Name: "unrelated", PURL: "pkg:npm/unrelated@1.0.0", IsDirect: true, ManifestPath: "package-lock.json"},
	}
	graph := dependencyGraph(components, []model.TaskComponent{components[2]}, true)
	items := graph["items"].([]model.TaskComponent)
	if got, want := []int64{items[0].ID, items[1].ID, items[2].ID}, []int64{1, 2, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("filter did not preserve the complete ancestor chain: %#v", items)
	}
	if got, want := graph["matched_ids"], []int64{3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected matched IDs: %#v", got)
	}
	if got, want := graph["edges"], []dependencyEdge{{ParentID: 1, ChildID: 2}, {ParentID: 2, ChildID: 3}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered graph lost parent edges: %#v", got)
	}
}

func TestDependencyGraphFilterCanReturnNoMatches(t *testing.T) {
	t.Parallel()
	components := []model.TaskComponent{{ID: 1, Name: "root", IsDirect: true, ManifestPath: "pom.xml"}}
	graph := dependencyGraph(components, nil, true)
	if got := len(graph["items"].([]model.TaskComponent)); got != 0 {
		t.Fatalf("expected no visible items, got %d", got)
	}
	if graph["total"] != 1 || graph["matched_total"] != 0 || graph["filtered"] != true {
		t.Fatalf("incorrect empty-filter metadata: %#v", graph)
	}
}

func TestDependencyGraphExposesCyclesWithoutRecursingForever(t *testing.T) {
	t.Parallel()
	components := []model.TaskComponent{
		{ID: 1, Name: "a", PURL: "pkg:npm/a@1.0.0", ParentPURL: "pkg:npm/b@1.0.0", ManifestPath: "package-lock.json"},
		{ID: 2, Name: "b", PURL: "pkg:npm/b@1.0.0", ParentPURL: "pkg:npm/a@1.0.0", ManifestPath: "package-lock.json"},
	}
	graph := dependencyGraph(components, components, false)
	if got, want := graph["root_ids"], []int64{1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cycle should have one deterministic entry: got %#v want %#v", got, want)
	}
	if got := len(graph["edges"].([]dependencyEdge)); got != 2 {
		t.Fatalf("cycle edges should remain visible, got %d", got)
	}
	if got := len(graph["items"].([]model.TaskComponent)); got != 2 {
		t.Fatalf("cycle components must not disappear, got %d", got)
	}
}

package component

import (
	"context"
	"testing"
)

type fakeResolver struct {
	request AIResolveRequest
}

func (r *fakeResolver) ResolveDependencyVersions(_ context.Context, request AIResolveRequest) ([]AIResolvedDependency, error) {
	r.request = request
	return []AIResolvedDependency{{Ecosystem: "generic", Name: "zlib", ManifestPath: "CMakeLists.txt", InferredVersion: "1.3.1", Confidence: 0.9, Evidence: "version macro"}}, nil
}

func TestResolveUnresolvedOnlyChangesEligibleEvidenceBackedItems(t *testing.T) {
	t.Parallel()
	resolver := &fakeResolver{}
	items := []Component{
		{Ecosystem: "generic", Name: "zlib", ManifestPath: "CMakeLists.txt", UnresolvedReason: "cmake_no_version"},
		{Ecosystem: "generic", Name: "curl", Version: "8.0.0", PURL: "pkg:generic/curl@8.0.0", UnresolvedReason: ""},
	}
	resolved, err := ResolveUnresolved(context.Background(), t.TempDir(), items, resolver, func(item Component) bool { return item.UnresolvedReason == "cmake_no_version" })
	if err != nil {
		t.Fatal(err)
	}
	if len(resolver.request.Items) != 1 || resolved[0].Version != "1.3.1" || resolved[0].ResolutionSource != "AI_INFERRED" || resolved[0].Confidence != 0.9 || resolved[1].Version != "8.0.0" {
		t.Fatalf("unexpected AI resolution: request=%#v components=%#v", resolver.request, resolved)
	}
}

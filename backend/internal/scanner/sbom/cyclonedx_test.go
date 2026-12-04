package sbom

import (
	"encoding/json"
	"testing"

	"scagent/backend/internal/scanner/parser"
)

func TestGenerateDeduplicatesBOMRefs(t *testing.T) {
	t.Parallel()
	components := []parser.Component{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}, {Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}}
	document := Generate("SCA-TEST-DEDUP", components)
	if len(document.Components) != 1 {
		t.Fatalf("duplicate bom-ref generated: %+v", document.Components)
	}
}

func TestGeneratePreservesManifestOccurrencesAndUnresolvedConstraints(t *testing.T) {
	t.Parallel()
	components := []parser.Component{
		{Ecosystem: "composer", Name: "monolog/monolog", Version: "2.9.0", PURL: "pkg:composer/monolog/monolog@2.9.0", ManifestPath: "composer.json", IsDirect: true},
		{Ecosystem: "composer", Name: "monolog/monolog", Version: "2.9.0", PURL: "pkg:composer/monolog/monolog@2.9.0", ManifestPath: "composer.lock", IsDirect: true},
		{Ecosystem: "npm", Name: "example", Version: "^1.0.0", ManifestPath: "package.json", IsDirect: true},
	}
	document := Generate("SCA-TEST-OCCURRENCES", components)
	if len(document.Components) != len(components) {
		t.Fatalf("components = %d, want %d: %#v", len(document.Components), len(components), document.Components)
	}
	refs := map[string]bool{document.Metadata.Component.BOMRef: true}
	for _, component := range document.Components {
		if component.BOMRef == "" || refs[component.BOMRef] {
			t.Fatalf("empty or duplicate bom-ref: %#v", document.Components)
		}
		refs[component.BOMRef] = true
	}
	for _, dependency := range document.Dependencies {
		for _, ref := range dependency.DependsOn {
			if !refs[ref] {
				t.Errorf("dependency contains unknown or empty ref %q", ref)
			}
		}
	}
}

func TestGenerateCycloneDX(t *testing.T) {
	t.Parallel()
	document := Generate("SCA-20261202-0001", []parser.Component{
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", License: "MIT", IsDirect: true, DependencyDepth: 1},
		{Ecosystem: "npm", Name: "b", Version: "2.0.0", PURL: "pkg:npm/b@2.0.0", License: "UNKNOWN", ParentPURL: "pkg:npm/a@1.0.0", DependencyDepth: 2},
	})
	if document.BOMFormat != "CycloneDX" || document.SpecVersion != "1.7" || len(document.Components) != 2 {
		t.Fatalf("invalid CycloneDX document: %#v", document)
	}
	if len(document.Dependencies) != 2 {
		t.Fatalf("root and library dependencies must be represented: %#v", document.Dependencies)
	}
	if _, err := json.Marshal(document); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateIncludesMavenResolutionMetadata(t *testing.T) {
	t.Parallel()
	document := Generate("SCA-MAVEN-META", []parser.Component{{Ecosystem: "maven", Name: "org.example:a", Version: "1.0.0", PURL: "pkg:maven/org.example/a@1.0.0", ResolutionSource: "DEPS_DEV", Scope: "runtime", IsDirect: false, DependencyDepth: 2}})
	if len(document.Components) != 1 || len(document.Components[0].Properties) != 2 {
		t.Fatalf("missing Maven SBOM properties: %#v", document.Components)
	}
	properties := document.Components[0].Properties
	if properties[0].Name != "scagent:resolution_source" || properties[0].Value != "DEPS_DEV" || properties[1].Name != "scagent:scope" || properties[1].Value != "runtime" {
		t.Fatalf("incorrect Maven SBOM properties: %#v", properties)
	}
}

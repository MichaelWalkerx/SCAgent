package nuget

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"scagent/backend/internal/scanner/parser/component"
)

func TestN1LockFrameworksProjectFilteringAndGraph(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeNugetFixture(t, root, "packages.App.lock.json", `{
  "dependencies": {
    "net8.0": {
      "Internal.Project": {"type":"Project","dependencies":{"Serilog":"3.0.0"}},
      "Newtonsoft.Json": {"type":"Direct","requested":"13.0.*","resolved":"13.0.3","dependencies":{"System.Runtime":"6.0.0"}},
      "System.Runtime": {"type":"Transitive","resolved":"6.0.0"},
      "Serilog": {"type":"Transitive","resolved":"3.0.0"}
    },
    "netstandard2.0": {
      "Newtonsoft.Json": {"type":"Direct","resolved":"13.0.3"},
      "System.Runtime": {"type":"Transitive","resolved":"6.0.0"}
    }
  }
}`)
	components, err := NewScanner(ScanOptions{}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]component.Component{}
	for _, item := range components {
		byName[item.Name] = item
	}
	if len(components) != 3 || byName["Newtonsoft.Json"].Version != "13.0.3" || byName["Newtonsoft.Json"].PURL != "pkg:nuget/Newtonsoft.Json@13.0.3" {
		t.Fatalf("framework deduplication or resolved version failed: %#v", components)
	}
	if _, found := byName["Internal.Project"]; found {
		t.Fatal("project reference must not be reported as an external package")
	}
	if !byName["Newtonsoft.Json"].IsDirect || !byName["Serilog"].IsDirect {
		t.Fatalf("direct/project-child dependencies not preserved: %#v", components)
	}
	if byName["System.Runtime"].IsDirect || byName["System.Runtime"].ParentPURL != "pkg:nuget/Newtonsoft.Json@13.0.3" || byName["System.Runtime"].DependencyDepth != 2 {
		t.Fatalf("transitive relationship failed: %#v", byName["System.Runtime"])
	}
}

func TestN2CentralPackageManagementAndMSBuildVariables(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeNugetFixture(t, root, "Directory.Build.props", `<Project><PropertyGroup><NewtonsoftVersion>13.0.3</NewtonsoftVersion></PropertyGroup></Project>`)
	writeNugetFixture(t, root, "Directory.Packages.props", `<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="$(NewtonsoftVersion)" /><PackageVersion Include="StyleCop.Analyzers" Version="1.1.118" /></ItemGroup></Project>`)
	writeNugetFixture(t, root, "src/App/App.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" /><PackageReference Include="StyleCop.Analyzers" PrivateAssets="all" /></ItemGroup></Project>`)
	components, err := NewScanner(ScanOptions{}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]component.Component{}
	for _, item := range components {
		byName[item.Name] = item
	}
	if byName["Newtonsoft.Json"].Version != "13.0.3" || byName["Newtonsoft.Json"].PURL == "" {
		t.Fatalf("central version/property resolution failed: %#v", components)
	}
	if byName["StyleCop.Analyzers"].Scope != "dev" {
		t.Fatalf("PrivateAssets=all must be dev scope: %#v", byName["StyleCop.Analyzers"])
	}
}

func TestN3LegacyPackagesConfigAndDepsDev(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/systems/nuget/packages/Newtonsoft.Json/versions/13.0.3:dependencies" {
			t.Errorf("unexpected deps.dev path: %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"nodes":[{"versionKey":{"system":"nuget","name":"Newtonsoft.Json","version":"13.0.3"},"relation":"SELF"},{"versionKey":{"system":"nuget","name":"System.Runtime","version":"6.0.0"},"relation":"DIRECT"}],"edges":[{"fromNode":0,"toNode":1}]}`)
	}))
	defer server.Close()
	root := t.TempDir()
	writeNugetFixture(t, root, "packages.config", `<packages><package id="Newtonsoft.Json" version="13.0.3" developmentDependency="false" /></packages>`)
	components, err := NewScanner(ScanOptions{EnableDepsDev: true, DepsDevBaseURL: server.URL + "/v3", HTTPClient: server.Client()}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]component.Component{}
	for _, item := range components {
		byName[item.Name] = item
	}
	if !byName["Newtonsoft.Json"].IsDirect || byName["System.Runtime"].ResolutionSource != "DEPS_DEV" || byName["System.Runtime"].ParentPURL != "pkg:nuget/Newtonsoft.Json@13.0.3" {
		t.Fatalf("legacy dependency expansion failed: %#v", components)
	}
}

func writeNugetFixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

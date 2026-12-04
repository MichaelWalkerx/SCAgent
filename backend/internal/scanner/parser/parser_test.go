package parser

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scagent/backend/internal/scanner/parser/maven"
)

func TestLanguageManifestParsers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, file, content, parser, expectedPURL string
	}{
		{"Maven properties", "pom.xml", `<project><groupId>com.example</groupId><artifactId>demo</artifactId><version>1.0</version><properties><log4j.version>2.14.1</log4j.version></properties><dependencyManagement><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-api</artifactId><version>${log4j.version}</version></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency><dependency><groupId>org.junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency></dependencies></project>`, "maven", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{"Gradle lock", "gradle.lockfile", "org.springframework:spring-core:5.3.20=compileClasspath\n", "maven", "pkg:maven/org.springframework/spring-core@5.3.20"},
		{"Gradle Kotlin", "build.gradle.kts", `dependencies { implementation("com.squareup.okhttp3:okhttp:4.9.3") }`, "maven", "pkg:maven/com.squareup.okhttp3/okhttp@4.9.3"},
		{"Poetry", "poetry.lock", "[[package]]\nname = \"Django\"\nversion = \"4.2.7\"\n[package.dependencies]\nsqlparse = \">=0.3.1\"\n[[package]]\nname = \"sqlparse\"\nversion = \"0.4.4\"\n", "pypi", "pkg:pypi/django@4.2.7"},
		{"uv lock", "uv.lock", "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n", "pypi", "pkg:pypi/requests@2.31.0"},
		{"Pipfile lock", "Pipfile.lock", `{"default":{"Flask":{"version":"==2.3.3"}}}`, "pypi", "pkg:pypi/flask@2.3.3"},
		{"requirements recursive", "requirements.txt", "-r requirements-prod.txt\nDjango>=4.2.7 --hash=sha256:abc\n", "pypi", "pkg:pypi/requests@2.31.0"},
		{"pyproject", "pyproject.toml", "[project]\ndependencies = [\"fastapi==0.104.1\"]\n", "pypi", "pkg:pypi/fastapi@0.104.1"},
		{"Composer lock", "composer.lock", `{"packages":[{"name":"symfony/http-foundation","version":"v6.3.4","license":["MIT"],"require":{"symfony/polyfill-mbstring":"*"}},{"name":"symfony/polyfill-mbstring","version":"v1.28.0","license":["MIT"]}]}`, "composer", "pkg:composer/symfony/http-foundation@6.3.4"},
		{"Composer manifest", "composer.json", `{"require":{"php":">=8.1","monolog/monolog":"3.5.0"}}`, "composer", "pkg:composer/monolog/monolog@3.5.0"},
		{"Go module replace", "go.mod", "module example.com/demo\n\ngo 1.23\nrequire (\n github.com/gin-gonic/gin v1.9.1\n example.com/old v1.0.0 // indirect\n)\nreplace example.com/old => example.com/new v1.2.0\n", "golang", "pkg:golang/github.com/gin-gonic/gin@v1.9.1"},
		{"npm lock tree", "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"@babel/core":"^7.23.0"}},"node_modules/@babel/core":{"version":"7.23.0","license":"MIT","dependencies":{"semver":"6.3.1"}},"node_modules/semver":{"version":"6.3.1","license":"ISC"}}}`, "npm", "pkg:npm/%40babel/core@7.23.0"},
		{"pnpm lock", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      react:\n        version: 18.2.0\npackages:\n  /react@18.2.0:\n    dependencies:\n      loose-envify: 1.4.0\n  /loose-envify@1.4.0: {}\n", "npm", "pkg:npm/react@18.2.0"},
		{"yarn lock", "yarn.lock", "# yarn lockfile v1\n\"@babel/core@^7.23.0\":\n  version \"7.23.0\"\n  dependencies:\n    semver \"^6.3.1\"\nsemver@^6.3.1:\n  version \"6.3.1\"\n", "npm", "pkg:npm/%40babel/core@7.23.0"},
		{"npm manifest", "package.json", `{"dependencies":{"lodash":"4.17.20"},"license":"MIT"}`, "npm", "pkg:npm/lodash@4.17.20"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tt.file, tt.content)
			if tt.file == "requirements.txt" {
				writeFixture(t, root, "requirements-prod.txt", "requests==2.31.0\n")
			}
			if tt.file == "poetry.lock" {
				writeFixture(t, root, "pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.11\"\nDjango = \"^4.2\"\n")
			}
			if tt.file == "composer.lock" {
				writeFixture(t, root, "composer.json", `{"require":{"symfony/http-foundation":"^6.3"}}`)
			}
			if tt.file == "yarn.lock" {
				writeFixture(t, root, "package.json", `{"dependencies":{"@babel/core":"^7.23.0"}}`)
			}
			components, err := ParseDirectoryWithOptions(context.Background(), root, []string{tt.parser}, DirectoryOptions{Maven: maven.ScanOptions{EnableMvnCLI: false, EnableDepsDev: false, EnableAIResolve: false}})
			if err != nil {
				t.Fatal(err)
			}
			var found *Component
			for i := range components {
				if components[i].PURL == tt.expectedPURL {
					found = &components[i]
				}
			}
			if found == nil {
				t.Fatalf("missing %s in %#v", tt.expectedPURL, components)
			}
			if found.ManifestPath != filepath.ToSlash(tt.file) {
				t.Fatalf("wrong manifest path: %q", found.ManifestPath)
			}
			if tt.name == "npm lock tree" && !found.IsDirect {
				t.Fatal("direct npm dependency was not marked")
			}
			if tt.name == "Maven properties" && len(components) != 1 {
				t.Fatalf("test dependency should be excluded: %#v", components)
			}
		})
	}
}

func TestNpmNestedDependencyPath(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "package-lock.json", `{"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"a":"1.0.0"}},"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1.0.0"}},"node_modules/a/node_modules/b":{"version":"1.0.0"}}}`)
	components, err := ParseDirectory(context.Background(), root, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	if len(components) != 2 || components[1].ParentPURL != "pkg:npm/a@1.0.0" || components[1].DependencyDepth != 2 {
		t.Fatalf("nested npm relationship not preserved: %#v", components)
	}
}

func TestManifestVersionConstraintsAreNotExactVersions(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"dependencies":{"lodash":"^4.17.20","exact":"1.0.0"}}`)
	writeFixture(t, root, "requirements.txt", "Django>=4.2.7,<5\nrequests==2.31.0\nFlask==2.3.*\n")
	writeFixture(t, root, "composer.json", `{"require":{"monolog/monolog":"^3.5"}}`)
	components, err := ParseDirectory(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]struct{ version, purl string }{
		"lodash": {"^4.17.20", ""}, "exact": {"1.0.0", "pkg:npm/exact@1.0.0"},
		"django": {">=4.2.7,<5", ""}, "requests": {"2.31.0", "pkg:pypi/requests@2.31.0"},
		"flask": {"==2.3.*", ""}, "monolog/monolog": {"^3.5", ""},
	}
	if len(components) != len(expected) {
		t.Fatalf("unexpected components: %#v", components)
	}
	for _, component := range components {
		want, found := expected[component.Name]
		if !found || component.Version != want.version || component.PURL != want.purl {
			t.Errorf("constraint was incorrectly resolved: %#v", component)
		}
	}
}

func TestPURLStandardization(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ ecosystem, name, version, expected string }{
		{"npm", "@babel/core", "7.23.0", "pkg:npm/%40babel/core@7.23.0"},
		{"maven", "org.springframework:spring-core", "5.3.20", "pkg:maven/org.springframework/spring-core@5.3.20"},
		{"golang", "github.com/gin-gonic/gin", "v1.9.1", "pkg:golang/github.com/gin-gonic/gin@v1.9.1"},
		{"pypi", "Django", "4.2.7", "pkg:pypi/Django@4.2.7"},
	} {
		if got := PURL(tt.ecosystem, tt.name, tt.version); got != tt.expected {
			t.Errorf("PURL() = %q, expected %q", got, tt.expected)
		}
	}
}

func TestSkippedDependencyDirectories(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"dependencies":{"lodash":"4.17.20"}}`)
	writeFixture(t, root, "node_modules/injected/package.json", `{"dependencies":{"malicious":"1.0.0"}}`)
	components, err := ParseDirectory(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range components {
		if strings.Contains(component.ManifestPath, "node_modules") {
			t.Fatal("node_modules contents must not be parsed")
		}
	}
}

func TestManifestPathsStayRelativeWithSlashMixedRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"dependencies":{"lodash":"4.17.20"}}`)
	components, err := ParseDirectory(context.Background(), filepath.ToSlash(root), []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	if len(components) != 1 || components[0].ManifestPath != "package.json" || filepath.IsAbs(components[0].ManifestPath) {
		t.Fatalf("manifest path must be relative and portable: %#v", components)
	}
}

func writeFixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

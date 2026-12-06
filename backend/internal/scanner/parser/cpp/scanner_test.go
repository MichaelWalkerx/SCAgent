package cpp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scagent/backend/internal/scanner/parser/component"
)

func TestC1Conan1And2Locks(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeCppFixture(t, root, "v2/conan.lock", `{"version":"0.5","requires":["zlib/1.3.1#905c3f0%1675278126"],"build_requires":["cmake/3.28.1#rev%1675278126"]}`)
	writeCppFixture(t, root, "v1/conan.lock", `{"graph_lock":{"nodes":{"0":{"ref":"app","requires":["1"]},"1":{"ref":"openssl/1.1.1w@user/channel#revision%1675278126","requires":["2"]},"2":{"ref":"zlib/1.3.1#revision%1675278126"}}}}`)
	components, err := NewScanner(ScanOptions{}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var v2Zlib, buildTool, openssl, transitive *component.Component
	for index := range components {
		item := &components[index]
		switch {
		case item.ManifestPath == "v2/conan.lock" && item.Name == "zlib":
			v2Zlib = item
		case item.Name == "cmake":
			buildTool = item
		case item.Name == "openssl":
			openssl = item
		case item.ManifestPath == "v1/conan.lock" && item.Name == "zlib":
			transitive = item
		}
		if strings.Contains(item.Version, "#") || strings.Contains(item.Version, "%") || strings.Contains(item.Version, "@") {
			t.Errorf("revision metadata was not stripped: %#v", item)
		}
	}
	if v2Zlib == nil || v2Zlib.PURL != "pkg:conan/zlib@1.3.1" || buildTool == nil || buildTool.Scope != "build" {
		t.Fatalf("Conan 2 parsing failed: %#v", components)
	}
	if openssl == nil || !openssl.IsDirect || openssl.PURL != "pkg:conan/openssl@1.1.1w" || transitive == nil || transitive.ParentPURL != openssl.PURL || transitive.DependencyDepth != 2 {
		t.Fatalf("Conan 1 graph parsing failed: %#v", components)
	}
}

func TestC2VcpkgOverridesAndCMakeFetchContent(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	commit := "0123456789abcdef0123456789abcdef01234567"
	writeCppFixture(t, root, "vcpkg.json", `{"builtin-baseline":"abc123","dependencies":["zlib",{"name":"openssl","version>=":"3.0.0"}],"overrides":[{"name":"openssl","version-semver":"3.1.0"}]}`)
	writeCppFixture(t, root, "CMakeLists.txt", `set(CURL_VERSION v8.0.0)
FetchContent_Declare(googletest GIT_REPOSITORY https://github.com/google/googletest.git GIT_TAG `+commit+`)
FetchContent_Declare(curl GIT_REPOSITORY https://github.com/curl/curl.git GIT_TAG ${CURL_VERSION})
ExternalProject_Add(libxml2 URL https://example.com/libxml2-2.12.0.tar.gz)
find_package(OpenSSL REQUIRED)
`)
	components, err := NewScanner(ScanOptions{}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string][]component.Component{}
	for _, item := range components {
		byName[strings.ToLower(item.Name)] = append(byName[strings.ToLower(item.Name)], item)
	}
	var vcpkgOpenSSL, cmakeOpenSSL *component.Component
	for index := range byName["openssl"] {
		item := &byName["openssl"][index]
		if item.ManifestPath == "vcpkg.json" {
			vcpkgOpenSSL = item
		} else if item.ManifestPath == "CMakeLists.txt" {
			cmakeOpenSSL = item
		}
	}
	if len(byName["openssl"]) != 2 || vcpkgOpenSSL == nil || vcpkgOpenSSL.Version != "3.1.0" {
		t.Fatalf("vcpkg override not applied: %#v", byName["openssl"])
	}
	if len(byName["zlib"]) != 1 || byName["zlib"][0].UnresolvedReason != "vcpkg_baseline_only" {
		t.Fatalf("baseline-only dependency not marked: %#v", byName["zlib"])
	}
	if len(byName["googletest"]) != 1 || byName["googletest"][0].GitCommit != commit {
		t.Fatalf("FetchContent commit not retained: %#v", byName["googletest"])
	}
	if len(byName["curl"]) != 1 || byName["curl"][0].Version != "8.0.0" || byName["curl"][0].PURL != "pkg:generic/curl@8.0.0" {
		t.Fatalf("CMake variable/tag not resolved: %#v", byName["curl"])
	}
	if len(byName["libxml2"]) != 1 || byName["libxml2"][0].Version != "2.12.0" {
		t.Fatalf("ExternalProject version not extracted: %#v", byName["libxml2"])
	}
	if cmakeOpenSSL == nil || cmakeOpenSSL.UnresolvedReason != "cmake_no_version" {
		t.Fatalf("find_package without version not retained: %#v", byName["openssl"])
	}
}

func writeCppFixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

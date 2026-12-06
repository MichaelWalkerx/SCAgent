package parser

import (
	"context"
	"testing"
)

func TestNewEcosystemsRunThroughDirectoryScanner(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "Cargo.lock", `version = 3
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde"]
[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
`)
	writeFixture(t, root, "packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"}}}}`)
	writeFixture(t, root, "conan.lock", `{"version":"0.5","requires":["zlib/1.3.1#revision%1675278126"]}`)
	components, err := ParseDirectoryWithOptions(context.Background(), root, []string{"rust", "nuget", "cpp"}, DirectoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]bool{"pkg:cargo/serde@1.0.210": false, "pkg:nuget/Newtonsoft.Json@13.0.3": false, "pkg:conan/zlib@1.3.1": false}
	for _, item := range components {
		if _, found := expected[item.PURL]; found {
			expected[item.PURL] = true
		}
	}
	for purl, found := range expected {
		if !found {
			t.Errorf("directory scanner did not return %s: %#v", purl, components)
		}
	}
}

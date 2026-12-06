package parser

import "testing"

func TestNPMInstallScriptMarker(t *testing.T) {
	components, err := parsePackageLock([]byte(`{"lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"hooked":"1.0.0"}},"node_modules/hooked":{"version":"1.0.0","hasInstallScript":true,"license":"MIT"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(components) != 1 || !components[0].HasInstallScript {
		t.Fatalf("install script marker was not preserved: %#v", components)
	}
}

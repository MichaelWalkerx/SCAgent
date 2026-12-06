package service

import (
	"reflect"
	"testing"
)

func TestAssetVersionConstraints(t *testing.T) {
	constraints, err := parseVersionConstraints(">=2.14,<2.17.1")
	if err != nil {
		t.Fatal(err)
	}
	for version, expected := range map[string]bool{"2.14.0": true, "2.16.0": true, "2.17.1": false, "2.13.9": false} {
		if actual := matchesVersionConstraints(version, constraints); actual != expected {
			t.Errorf("version %s match = %t, expected %t", version, actual, expected)
		}
	}
	if _, err := parseVersionRangesForTest("not a range"); err == nil {
		t.Fatal("invalid version range was accepted")
	}
}

func parseVersionRangesForTest(value string) ([]versionConstraint, error) {
	return parseVersionConstraints(value)
}

func TestSummarizeAssetRows(t *testing.T) {
	rows := []AssetComponentRow{{TaskID: 1, DeptID: 1, Version: "2.14.1"}, {TaskID: 1, DeptID: 1, Version: "2.14.1"}, {TaskID: 2, DeptID: 2, Version: "2.17.0"}}
	stats := summarizeAssetRows(rows)
	if stats.AffectedTasks != 2 || stats.Departments != 2 || len(stats.Versions) != 2 {
		t.Fatalf("unexpected stats: %#v", stats)
	}
	expected := []AssetVersionCount{{Version: "2.14.1", Count: 2}, {Version: "2.17.0", Count: 1}}
	if !reflect.DeepEqual(stats.Versions, expected) {
		t.Fatalf("versions = %#v, expected %#v", stats.Versions, expected)
	}
}

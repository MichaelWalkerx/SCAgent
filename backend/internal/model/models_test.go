package model

import (
	"encoding/json"
	"sync"
	"testing"

	"gorm.io/gorm/schema"
)

func TestJSONBRoundTrip(t *testing.T) {
	var value JSONB
	if err := value.Scan([]byte(`["osv","ghsa"]`)); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `["osv","ghsa"]` {
		t.Fatalf("unexpected JSON: %s", encoded)
	}
	if _, err := value.Value(); err != nil {
		t.Fatal(err)
	}
}

func TestJSONBRejectsInvalidInput(t *testing.T) {
	var value JSONB
	if err := json.Unmarshal([]byte(`not-json`), &value); err == nil {
		t.Fatal("expected invalid JSON error")
	}
}

func TestScanTaskSBOMColumnMatchesMigration(t *testing.T) {
	parsed, err := schema.Parse(&ScanTask{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatal(err)
	}
	field := parsed.LookUpField("SBOMCycloneDX")
	if field == nil || field.DBName != "sbom_cyclonedx" {
		t.Fatalf("GORM column does not match the PostgreSQL DDL: %#v", field)
	}
}

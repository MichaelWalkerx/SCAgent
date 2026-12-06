package sbom

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"scagent/backend/internal/scanner/parser"
)

type Document struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

type Metadata struct {
	Timestamp time.Time  `json:"timestamp"`
	Tools     []Tool     `json:"tools"`
	Component *Component `json:"component,omitempty"`
}

type Tool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	PURL       string     `json:"purl,omitempty"`
	Licenses   []License  `json:"licenses,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type License struct {
	License LicenseID `json:"license"`
}

type LicenseID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func Generate(taskNumber string, components []parser.Component) Document {
	document := Document{
		BOMFormat: "CycloneDX", SpecVersion: "1.7", SerialNumber: "urn:uuid:" + uuid(), Version: 1,
		Metadata:   Metadata{Timestamp: time.Now().UTC(), Tools: []Tool{{Vendor: "SCAgent", Name: "SCAgent", Version: "1.0.0"}}, Component: &Component{Type: "application", BOMRef: taskNumber, Name: taskNumber}},
		Components: make([]Component, 0, len(components)), Dependencies: make([]Dependency, 0),
	}
	type occurrence struct {
		component parser.Component
		ref       string
	}
	occurrences := make([]occurrence, 0, len(components))
	identities := map[string]bool{}
	canonicalRefs := map[string]string{}
	for _, component := range components {
		identity := component.Ecosystem + "\x00" + component.Name + "\x00" + component.Version + "\x00" + component.PURL + "\x00" + component.ManifestPath + "\x00" + component.ParentPURL
		if identities[identity] {
			continue
		}
		identities[identity] = true
		ref := component.PURL
		if ref == "" {
			ref = "urn:scagent:unresolved:" + hex.EncodeToString([]byte(identity))
		} else if canonicalRefs[component.PURL] != "" {
			// The same package may occur in multiple manifests; each dependency edge needs its own ref.
			ref += "#" + hex.EncodeToString([]byte(identity))
		} else {
			canonicalRefs[component.PURL] = ref
		}
		license := LicenseID{Name: component.License}
		if component.License != "" && component.License != "UNKNOWN" {
			license = LicenseID{ID: component.License}
		}
		properties := make([]Property, 0, 3)
		if component.ResolutionSource != "" {
			properties = append(properties, Property{Name: "scagent:resolution_source", Value: component.ResolutionSource})
		}
		if component.Scope != "" {
			properties = append(properties, Property{Name: "scagent:scope", Value: component.Scope})
		}
		if component.GitCommit != "" {
			properties = append(properties, Property{Name: "scagent:git_commit", Value: component.GitCommit})
		}
		document.Components = append(document.Components, Component{Type: "library", BOMRef: ref, Name: component.Name, Version: component.Version, PURL: component.PURL, Licenses: []License{{License: license}}, Properties: properties})
		occurrences = append(occurrences, occurrence{component: component, ref: ref})
	}
	for _, occurrence := range occurrences {
		component := occurrence.component
		parent := canonicalRefs[component.ParentPURL]
		if parent == "" || component.IsDirect {
			parent = taskNumber
		}
		index := -1
		for i := range document.Dependencies {
			if document.Dependencies[i].Ref == parent {
				index = i
				break
			}
		}
		if index < 0 {
			document.Dependencies = append(document.Dependencies, Dependency{Ref: parent, DependsOn: []string{}})
			index = len(document.Dependencies) - 1
		}
		document.Dependencies[index].DependsOn = appendUnique(document.Dependencies[index].DependsOn, occurrence.ref)
	}
	return document
}

func appendUnique(values []string, value string) []string {
	for _, current := range values {
		if current == value {
			return values
		}
	}
	return append(values, value)
}

func uuid() string {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	data[6] = data[6]&0x0f | 0x40
	data[8] = data[8]&0x3f | 0x80
	encoded := hex.EncodeToString(data)
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

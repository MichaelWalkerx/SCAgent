package nuget

import (
	"encoding/xml"
	"strings"

	"scagent/backend/internal/scanner/parser/component"
)

type legacyPackage struct {
	ID                    string `xml:"id,attr"`
	Version               string `xml:"version,attr"`
	DevelopmentDependency string `xml:"developmentDependency,attr"`
}

func parseLegacy(path, manifestPath string) ([]component.Component, error) {
	var document struct {
		Packages []legacyPackage `xml:"package"`
	}
	if err := decodeXML(path, &document); err != nil {
		return nil, err
	}
	components := make([]component.Component, 0, len(document.Packages))
	for _, item := range document.Packages {
		if item.ID == "" {
			continue
		}
		version := strings.TrimSpace(item.Version)
		scope := "prod"
		if strings.EqualFold(strings.TrimSpace(item.DevelopmentDependency), "true") {
			scope = "dev"
		}
		components = append(components, component.Component{
			Ecosystem: "nuget", Name: item.ID, Version: version,
			PURL: component.ResolvedPURL("nuget", item.ID, version), IsDirect: true,
			ManifestPath: manifestPath, DependencyDepth: 1, Scope: scope,
			ResolutionSource: "STATIC_MANIFEST", Confidence: 1,
		})
	}
	return components, nil
}

var _ = xml.Name{}

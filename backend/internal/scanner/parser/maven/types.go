package maven

import (
	"context"
	"encoding/xml"
	"net/http"
)

type ResolutionSource string

const (
	SourceMvnTree    ResolutionSource = "MVN_TREE"
	SourceStaticPOM  ResolutionSource = "STATIC_POM"
	SourceDepsDev    ResolutionSource = "DEPS_DEV"
	SourceAIInferred ResolutionSource = "AI_INFERRED"
)

type ScanOptions struct {
	EnableMvnCLI        bool
	MvnBinary           string
	MvnTimeoutSec       int
	SettingsXMLPath     string
	MavenRepoLocal      string
	IncludeTestScope    bool
	EnableDepsDev       bool
	DepsDevBaseURL      string
	DepsDevConc         int
	MavenCentralBaseURL string
	EnableAIResolve     bool
	AIResolver          AIResolver
	HTTPClient          *http.Client
}

func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		EnableMvnCLI: true, MvnBinary: "mvn", MvnTimeoutSec: 180,
		EnableDepsDev: true, DepsDevBaseURL: "https://api.deps.dev/v3", DepsDevConc: 8,
		MavenCentralBaseURL: "https://repo1.maven.org/maven2", EnableAIResolve: true,
	}
}

type ResolvedComponent struct {
	GroupID          string
	ArtifactID       string
	Version          string
	Scope            string
	PURL             string
	ManifestPath     string
	ParentPURL       string
	Depth            int
	IsDirect         bool
	ResolutionSource ResolutionSource
	Confidence       float64
	UnresolvedReason string
}

type ScanResult struct {
	ModeUsed     string
	DowngradeMsg string
	Components   []ResolvedComponent
	InternalGAVs map[string]struct{}
}

type AIResolveItem struct {
	GroupID          string   `json:"group_id"`
	ArtifactID       string   `json:"artifact_id"`
	RequestedVersion string   `json:"requested_version"`
	ManifestPath     string   `json:"manifest_path"`
	POMSnippet       string   `json:"pom_snippet"`
	BuildContext     string   `json:"build_context"`
	ImportSamples    []string `json:"import_samples"`
}

type AIResolveRequest struct {
	Items []AIResolveItem `json:"unresolved_items"`
}

type AIResolvedCoordinate struct {
	GroupID         string  `json:"group_id"`
	ArtifactID      string  `json:"artifact_id"`
	InferredVersion string  `json:"inferred_version"`
	Confidence      float64 `json:"confidence"`
	Evidence        string  `json:"evidence"`
}

type AIResolveResponse struct {
	ResolvedItems []AIResolvedCoordinate `json:"resolved_items"`
}

type AIResolver interface {
	ResolveMavenCoordinates(context.Context, AIResolveRequest) ([]AIResolvedCoordinate, error)
}

type mavenCoordinates struct {
	GroupID      string  `xml:"groupId"`
	ArtifactID   string  `xml:"artifactId"`
	Version      string  `xml:"version"`
	RelativePath *string `xml:"relativePath"`
}

type mavenExclusion struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
}

type mavenDependency struct {
	GroupID    string           `xml:"groupId"`
	ArtifactID string           `xml:"artifactId"`
	Version    string           `xml:"version"`
	Scope      string           `xml:"scope"`
	Optional   string           `xml:"optional"`
	Type       string           `xml:"type"`
	Classifier string           `xml:"classifier"`
	Exclusions []mavenExclusion `xml:"exclusions>exclusion"`
}

type mavenDependencyManagement struct {
	Dependencies []mavenDependency `xml:"dependencies>dependency"`
}

type mavenProfile struct {
	ID                   string                    `xml:"id"`
	Properties           mavenProperties           `xml:"properties"`
	Dependencies         []mavenDependency         `xml:"dependencies>dependency"`
	DependencyManagement mavenDependencyManagement `xml:"dependencyManagement"`
	Activation           struct {
		ActiveByDefault bool `xml:"activeByDefault"`
	} `xml:"activation"`
}

type mavenProject struct {
	XMLName              xml.Name                  `xml:"project"`
	GroupID              string                    `xml:"groupId"`
	ArtifactID           string                    `xml:"artifactId"`
	Version              string                    `xml:"version"`
	Packaging            string                    `xml:"packaging"`
	Parent               mavenCoordinates          `xml:"parent"`
	Properties           mavenProperties           `xml:"properties"`
	Modules              []string                  `xml:"modules>module"`
	Dependencies         []mavenDependency         `xml:"dependencies>dependency"`
	DependencyManagement mavenDependencyManagement `xml:"dependencyManagement"`
	Profiles             []mavenProfile            `xml:"profiles>profile"`
}

type mavenProperties struct{ Values map[string]string }

func (p *mavenProperties) UnmarshalXML(decoder *xml.Decoder, start xml.StartElement) error {
	p.Values = map[string]string{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch value := token.(type) {
		case xml.StartElement:
			var content string
			if err := decoder.DecodeElement(&content, &value); err != nil {
				return err
			}
			p.Values[value.Name.Local] = content
		case xml.EndElement:
			if value.Name == start.Name {
				return nil
			}
		}
	}
}

type discoveredPOM struct {
	path         string
	manifestPath string
	project      mavenProject
}

type directDependency struct {
	component  ResolvedComponent
	exclusions []mavenExclusion
}

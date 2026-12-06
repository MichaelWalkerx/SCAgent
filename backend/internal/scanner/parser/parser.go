package parser

import (
	"context"
	"io/fs"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"scagent/backend/internal/scanner/license"
	"scagent/backend/internal/scanner/parser/component"
	"scagent/backend/internal/scanner/parser/cpp"
	"scagent/backend/internal/scanner/parser/maven"
	"scagent/backend/internal/scanner/parser/nuget"
	"scagent/backend/internal/scanner/parser/rust"
)

type Component = component.Component

type PackageParser interface {
	Ecosystem() string
	Match(filePath string) bool
	Parse(ctx context.Context, rootDir string, filePath string) ([]Component, error)
}

type DirectoryOptions struct {
	Maven maven.ScanOptions
	Rust  rust.ScanOptions
	NuGet nuget.ScanOptions
	CPP   cpp.ScanOptions
}

var skippedDirectories = map[string]bool{
	".git": true, ".scagent": true, "node_modules": true, "vendor": true, "target": true,
	"dist": true, "build": true, "__pycache__": true, ".venv": true, "venv": true,
}

func ParseDirectory(ctx context.Context, rootDir string, ecosystems []string) ([]Component, error) {
	return ParseDirectoryWithOptions(ctx, rootDir, ecosystems, DirectoryOptions{Maven: maven.DefaultScanOptions(), Rust: rust.DefaultScanOptions(), NuGet: nuget.DefaultScanOptions(), CPP: cpp.DefaultScanOptions()})
}

func ParseDirectoryWithOptions(ctx context.Context, rootDir string, ecosystems []string, options DirectoryOptions) ([]Component, error) {
	components, _, err := ParseDirectoryOutcome(ctx, rootDir, ecosystems, options)
	return components, err
}

func ParseDirectoryOutcome(ctx context.Context, rootDir string, ecosystems []string, options DirectoryOptions) ([]Component, *maven.ScanResult, error) {
	selected := map[string]bool{}
	for _, ecosystem := range ecosystems {
		selected[strings.ToLower(ecosystem)] = true
	}
	components := make([]Component, 0)
	var mavenResult *maven.ScanResult
	if len(selected) == 0 || selected["maven"] || selected["java"] {
		result, err := maven.NewScanner(options.Maven).Scan(ctx, rootDir)
		if err != nil {
			return nil, nil, err
		}
		mavenResult = &result
		for _, resolved := range result.Components {
			depth := resolved.Depth
			if depth > 32767 {
				depth = 32767
			}
			components = append(components, Component{
				Ecosystem: "maven", Name: resolved.GroupID + ":" + resolved.ArtifactID,
				Version: resolved.Version, PURL: resolved.PURL, IsDirect: resolved.IsDirect,
				ManifestPath: resolved.ManifestPath, ParentPURL: resolved.ParentPURL,
				DependencyDepth: int16(depth), Scope: resolved.Scope,
				ResolutionSource: string(resolved.ResolutionSource), Confidence: resolved.Confidence,
				UnresolvedReason: resolved.UnresolvedReason,
			})
		}
	}
	if len(selected) == 0 || selected["rust"] || selected["cargo"] {
		scanned, err := rust.NewScanner(options.Rust).Scan(ctx, rootDir)
		if err != nil {
			return nil, nil, err
		}
		components = append(components, scanned...)
	}
	if len(selected) == 0 || selected["nuget"] || selected["dotnet"] || selected["csharp"] {
		scanned, err := nuget.NewScanner(options.NuGet).Scan(ctx, rootDir)
		if err != nil {
			return nil, nil, err
		}
		components = append(components, scanned...)
	}
	if len(selected) == 0 || selected["cpp"] || selected["conan"] || selected["vcpkg"] || selected["cmake"] {
		scanned, err := cpp.NewScanner(options.CPP).Scan(ctx, rootDir)
		if err != nil {
			return nil, nil, err
		}
		components = append(components, scanned...)
	}
	parsers := []PackageParser{NewJavaParser(), NewPythonParser(), NewComposerParser(), NewGoParser(), NewNPMParser(), NewJavaArchiveParser(JavaArchiveOptions{EnableDepsDev: options.Maven.EnableDepsDev, DepsDevBaseURL: options.Maven.DepsDevBaseURL, HTTPClient: options.Maven.HTTPClient})}
	files := make([]string, 0)
	if err := filepath.WalkDir(rootDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if path != rootDir && skippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink == 0 && entry.Type().IsRegular() {
			files = append(files, path)
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	for _, file := range files {
		relativePath, err := filepath.Rel(rootDir, file)
		if err != nil {
			return nil, nil, err
		}
		relative := filepath.ToSlash(relativePath)
		for _, languageParser := range parsers {
			if len(selected) > 0 && !selected[languageParser.Ecosystem()] && !selected[languageAlias(languageParser.Ecosystem())] {
				continue
			}
			if languageParser.Ecosystem() == "maven" && filepath.Base(file) == "pom.xml" {
				continue
			}
			if !languageParser.Match(file) {
				continue
			}
			parsed, err := languageParser.Parse(ctx, rootDir, file)
			if err != nil {
				return nil, nil, err
			}
			for _, component := range parsed {
				if component.ManifestPath == "" {
					component.ManifestPath = relative
				}
				components = append(components, component)
			}
		}
	}
	for index := range components {
		component := &components[index]
		if component.License == "" {
			component.License = "UNKNOWN"
		}
		if component.LicenseRisk == "" {
			component.LicenseRisk = license.Classify(component.License)
		}
		if component.DependencyDepth < 1 {
			component.DependencyDepth = 1
		}
		if component.PURL == "" {
			component.PURL = resolvedPURL(component.Ecosystem, component.Name, component.Version)
		}
		if component.Scope == "" {
			component.Scope = "compile"
		}
		if component.ResolutionSource == "" {
			component.ResolutionSource = string(maven.SourceStaticPOM)
		}
		if component.Confidence == 0 && component.ResolutionSource != string(maven.SourceAIInferred) {
			component.Confidence = 1
		}
	}
	return Deduplicate(components), mavenResult, nil
}

func languageAlias(ecosystem string) string {
	return map[string]string{"maven": "java", "pypi": "python", "composer": "php", "golang": "go", "npm": "node"}[ecosystem]
}

func Deduplicate(components []Component) []Component {
	unique := map[string]Component{}
	for _, component := range components {
		key := component.Ecosystem + "\x00" + component.Name + "\x00" + component.Version + "\x00" + component.PURL + "\x00" + component.ManifestPath + "\x00" + component.ParentPURL
		if existing, found := unique[key]; found {
			existing.IsDirect = existing.IsDirect || component.IsDirect
			if existing.DependencyDepth > component.DependencyDepth {
				existing.DependencyDepth = component.DependencyDepth
			}
			if existing.License == "UNKNOWN" {
				existing.License = component.License
			}
			unique[key] = existing
		} else {
			unique[key] = component
		}
	}
	result := make([]Component, 0, len(unique))
	for _, component := range unique {
		result = append(result, component)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ManifestPath != result[j].ManifestPath {
			return result[i].ManifestPath < result[j].ManifestPath
		}
		if result[i].PURL != result[j].PURL {
			return result[i].PURL < result[j].PURL
		}
		return result[i].ParentPURL < result[j].ParentPURL
	})
	return result
}

func PURL(ecosystem, name, version string) string {
	if name == "" || version == "" {
		return ""
	}
	typ := map[string]string{"java": "maven", "python": "pypi", "php": "composer", "go": "golang", "rust": "cargo", "cpp": "generic"}[ecosystem]
	if typ == "" {
		typ = ecosystem
	}
	var namespace, packageName string
	switch typ {
	case "maven", "composer":
		parts := strings.SplitN(name, ":", 2)
		if typ == "composer" {
			parts = strings.SplitN(name, "/", 2)
		}
		if len(parts) != 2 {
			return ""
		}
		namespace, packageName = parts[0], parts[1]
	case "npm":
		if strings.HasPrefix(name, "@") {
			parts := strings.SplitN(strings.TrimPrefix(name, "@"), "/", 2)
			if len(parts) != 2 {
				return ""
			}
			namespace, packageName = "@"+parts[0], parts[1]
		} else {
			packageName = name
		}
	default:
		index := strings.LastIndex(name, "/")
		if index >= 0 {
			namespace, packageName = name[:index], name[index+1:]
		} else {
			packageName = name
		}
	}
	result := "pkg:" + typ + "/"
	if namespace != "" {
		result += strings.Join(escapeSegments(namespace), "/") + "/"
	}
	result += escape(packageName) + "@" + escape(version)
	return result
}

func escapeSegments(value string) []string {
	parts := strings.Split(value, "/")
	for i := range parts {
		parts[i] = escape(parts[i])
	}
	return parts
}

func escape(value string) string {
	return strings.ReplaceAll(url.PathEscape(value), "@", "%40")
}

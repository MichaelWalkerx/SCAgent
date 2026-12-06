package parser

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxJavaArchiveDepth = 3
	maxJavaArchiveBytes = 100 << 20
	maxJavaArchiveTotal = 1 << 30
	maxJavaArchiveFiles = 50000
)

type JavaArchiveOptions struct {
	EnableDepsDev  bool
	DepsDevBaseURL string
	HTTPClient     *http.Client
}

type JavaArchiveParser struct {
	options JavaArchiveOptions
}

func NewJavaArchiveParser(options JavaArchiveOptions) *JavaArchiveParser {
	if options.DepsDevBaseURL == "" {
		options.DepsDevBaseURL = "https://api.deps.dev/v3"
	}
	if options.HTTPClient == nil {
		options.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &JavaArchiveParser{options: options}
}

func (p *JavaArchiveParser) Ecosystem() string { return "maven" }
func (p *JavaArchiveParser) Match(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jar", ".war", ".ear":
		return true
	default:
		return false
	}
}

type javaArchiveBudget struct {
	files int
	bytes int64
}

func (p *JavaArchiveParser) Parse(ctx context.Context, rootDir, path string) ([]Component, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxJavaArchiveBytes {
		return nil, fmt.Errorf("Java archive exceeds 100 MB: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	relative, _ := filepath.Rel(rootDir, path)
	components, err := p.parseArchive(ctx, data, filepath.ToSlash(relative), 0, &javaArchiveBudget{})
	if err != nil {
		return nil, err
	}
	for index := range components {
		if components[index].License == "" {
			components[index].License = "UNKNOWN"
		}
		if components[index].DependencyDepth < 1 {
			components[index].DependencyDepth = 1
		}
	}
	return components, nil
}

func (p *JavaArchiveParser) parseArchive(ctx context.Context, data []byte, displayPath string, depth int, budget *javaArchiveBudget) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if depth > maxJavaArchiveDepth {
		return nil, nil
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("open Java archive %s: %w", displayPath, err)
	}
	components := make([]Component, 0)
	nested := make([]*zip.File, 0)
	for _, entry := range reader.File {
		budget.files++
		if budget.files > maxJavaArchiveFiles {
			return nil, fmt.Errorf("Java archive contains more than 50000 entries")
		}
		budget.bytes += int64(entry.UncompressedSize64)
		if budget.bytes > maxJavaArchiveTotal || entry.UncompressedSize64 > maxJavaArchiveBytes {
			return nil, fmt.Errorf("Java archive exceeds decompression limits")
		}
		name := filepath.ToSlash(entry.Name)
		if strings.HasSuffix(name, "/pom.properties") && strings.HasPrefix(name, "META-INF/maven/") && entry.UncompressedSize64 <= 64<<10 {
			content, err := readJavaArchiveEntry(entry, 64<<10)
			if err != nil {
				return nil, err
			}
			properties := parseJavaProperties(content)
			groupID, artifactID, version := properties["groupId"], properties["artifactId"], properties["version"]
			if groupID != "" && artifactID != "" && version != "" {
				components = append(components, javaArchiveComponent(groupID+":"+artifactID, version, displayPath, depth, "JAR_MANIFEST", 1))
			}
		}
		if !entry.FileInfo().IsDir() && depth < maxJavaArchiveDepth {
			switch strings.ToLower(filepath.Ext(name)) {
			case ".jar", ".war", ".ear":
				nested = append(nested, entry)
			}
		}
	}
	if len(components) == 0 && p.options.EnableDepsDev {
		if component, found, err := p.queryDepsDev(ctx, data, displayPath, depth); err != nil {
			return nil, err
		} else if found {
			components = append(components, component)
		}
	}
	if len(components) == 0 {
		components = append(components, fallbackJavaArchiveComponent(reader, data, displayPath, depth))
	}
	sort.Slice(nested, func(i, j int) bool { return nested[i].Name < nested[j].Name })
	for _, entry := range nested {
		content, err := readJavaArchiveEntry(entry, maxJavaArchiveBytes)
		if err != nil {
			return nil, err
		}
		children, err := p.parseArchive(ctx, content, displayPath+"!/"+filepath.ToSlash(entry.Name), depth+1, budget)
		if err != nil {
			return nil, err
		}
		components = append(components, children...)
	}
	return components, nil
}

func readJavaArchiveEntry(entry *zip.File, maximum int64) ([]byte, error) {
	reader, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > maximum {
		return nil, fmt.Errorf("Java archive entry exceeds size limit: %s", entry.Name)
	}
	return content, nil
}

func parseJavaProperties(content []byte) map[string]string {
	properties := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if found {
			properties[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return properties
}

func javaArchiveComponent(name, version, manifestPath string, depth int, source string, confidence float64) Component {
	return Component{Ecosystem: "maven", Name: name, Version: version, PURL: PURL("maven", name, version), IsDirect: depth == 0, ManifestPath: manifestPath, DependencyDepth: int16(depth + 1), ResolutionSource: source, Confidence: confidence, Scope: "compile", License: "UNKNOWN"}
}

func (p *JavaArchiveParser) queryDepsDev(ctx context.Context, data []byte, displayPath string, depth int) (Component, bool, error) {
	digest := sha1.Sum(data)
	query := url.Values{"hash.type": {"SHA1"}, "hash.value": {base64.StdEncoding.EncodeToString(digest[:])}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.options.DepsDevBaseURL, "/")+"/query?"+query.Encode(), nil)
	if err != nil {
		return Component{}, false, err
	}
	response, err := p.options.HTTPClient.Do(req)
	if err != nil {
		return Component{}, false, nil
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return Component{}, false, nil
	}
	var decoded struct {
		Results []struct {
			VersionKey struct {
				System  string `json:"system"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"versionKey"`
			Version struct {
				VersionKey struct {
					System  string `json:"system"`
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"versionKey"`
			} `json:"version"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&decoded); err != nil {
		return Component{}, false, nil
	}
	for _, result := range decoded.Results {
		key := result.VersionKey
		if key.Name == "" {
			key = result.Version.VersionKey
		}
		if key.Name != "" && key.Version != "" && strings.Contains(key.Name, ":") && (key.System == "" || strings.EqualFold(key.System, "MAVEN")) {
			return javaArchiveComponent(key.Name, key.Version, displayPath, depth, "JAR_DEPS_DEV", 1), true, nil
		}
	}
	return Component{}, false, nil
}

var archiveVersionPattern = regexp.MustCompile(`^(.+?)-([0-9][0-9A-Za-z.+_-]*)\.(?:jar|war|ear)$`)

func fallbackJavaArchiveComponent(reader *zip.Reader, data []byte, displayPath string, depth int) Component {
	title, version := "", ""
	for _, entry := range reader.File {
		if strings.EqualFold(entry.Name, "META-INF/MANIFEST.MF") && entry.UncompressedSize64 <= 1<<20 {
			content, err := readJavaArchiveEntry(entry, 1<<20)
			if err == nil {
				manifest := parseJavaManifest(content)
				title, version = manifest["Implementation-Title"], manifest["Implementation-Version"]
				if title == "" {
					title = manifest["Bundle-SymbolicName"]
				}
				if title == "" {
					title = manifest["Bundle-Name"]
				}
				if version == "" {
					version = manifest["Bundle-Version"]
				}
			}
			break
		}
	}
	base := filepath.Base(strings.Split(displayPath, "!/")[0])
	if matches := archiveVersionPattern.FindStringSubmatch(strings.ToLower(base)); len(matches) == 3 {
		if title == "" {
			title = matches[1]
		}
		if version == "" {
			version = matches[2]
		}
	}
	if title == "" {
		title = strings.TrimSuffix(base, filepath.Ext(base))
	}
	component := javaArchiveComponent(title, version, displayPath, depth, "JAR_FILENAME", 0.6)
	component.PURL = ""
	component.UnresolvedReason = "JAR 缺少 Maven pom.properties，坐标由 Manifest 或文件名低置信度推断"
	return component
}

func parseJavaManifest(content []byte) map[string]string {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	unfolded := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(line, " ") && len(unfolded) > 0 {
			unfolded[len(unfolded)-1] += strings.TrimPrefix(line, " ")
		} else {
			unfolded = append(unfolded, line)
		}
	}
	values := map[string]string{}
	for _, line := range unfolded {
		key, value, found := strings.Cut(line, ":")
		if found {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values
}

package parser

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

type ComposerParser struct{}

func NewComposerParser() *ComposerParser    { return &ComposerParser{} }
func (p *ComposerParser) Ecosystem() string { return "composer" }
func (p *ComposerParser) Match(path string) bool {
	name := filepath.Base(path)
	return name == "composer.lock" || name == "composer.json"
}
func (p *ComposerParser) Parse(ctx context.Context, root, path string) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if filepath.Base(path) == "composer.json" {
		return parseComposerManifest(data)
	}
	var lock struct {
		Packages []struct {
			Name    string            `json:"name"`
			Version string            `json:"version"`
			License []string          `json:"license"`
			Require map[string]string `json:"require"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	direct := composerDirectDependencies(root, filepath.Dir(path))
	purls := map[string]string{}
	components := make([]Component, 0, len(lock.Packages))
	for _, pkg := range lock.Packages {
		version := strings.TrimPrefix(pkg.Version, "v")
		purls[pkg.Name] = PURL("composer", pkg.Name, version)
		components = append(components, Component{Ecosystem: "composer", Name: pkg.Name, Version: version, PURL: purls[pkg.Name], License: strings.Join(pkg.License, " OR "), IsDirect: direct[pkg.Name], DependencyDepth: 2})
	}
	for i, pkg := range lock.Packages {
		if components[i].IsDirect {
			components[i].DependencyDepth = 1
			continue
		}
		for _, parent := range lock.Packages {
			if _, found := parent.Require[pkg.Name]; found {
				components[i].ParentPURL = purls[parent.Name]
				break
			}
		}
	}
	return components, nil
}

func composerDirectDependencies(root, directory string) map[string]bool {
	data, err := os.ReadFile(filepath.Join(directory, "composer.json"))
	if err != nil {
		return map[string]bool{}
	}
	var manifest struct {
		Require map[string]string `json:"require"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return map[string]bool{}
	}
	direct := map[string]bool{}
	for name := range manifest.Require {
		if name != "php" && !strings.HasPrefix(name, "ext-") && !strings.HasPrefix(name, "lib-") {
			direct[name] = true
		}
	}
	return direct
}

func parseComposerManifest(data []byte) ([]Component, error) {
	var manifest struct {
		Require map[string]string `json:"require"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	components := make([]Component, 0)
	for name, version := range manifest.Require {
		if name == "php" || strings.HasPrefix(name, "ext-") || strings.HasPrefix(name, "lib-") {
			continue
		}
		specification := strings.TrimSpace(version)
		version = strings.TrimPrefix(specification, "v")
		components = append(components, Component{Ecosystem: "composer", Name: name, Version: version, PURL: resolvedPURL("composer", name, specification), License: "UNKNOWN", IsDirect: true, DependencyDepth: 1})
	}
	return components, nil
}

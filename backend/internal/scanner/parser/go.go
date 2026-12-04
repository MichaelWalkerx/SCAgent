package parser

import (
	"context"
	"os"
	"path/filepath"

	"golang.org/x/mod/modfile"
)

type GoParser struct{}

func NewGoParser() *GoParser          { return &GoParser{} }
func (p *GoParser) Ecosystem() string { return "golang" }
func (p *GoParser) Match(path string) bool {
	return filepath.Base(path) == "go.mod"
}
func (p *GoParser) Parse(ctx context.Context, root, path string) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	file, err := modfile.Parse(path, data, nil)
	if err != nil {
		return nil, err
	}
	replacements := map[string]*modfile.Replace{}
	for _, replacement := range file.Replace {
		replacements[replacement.Old.Path] = replacement
	}
	rootPURL := ""
	if file.Module != nil {
		rootPURL = PURL("golang", file.Module.Mod.Path, "v0.0.0")
	}
	components := make([]Component, 0, len(file.Require))
	for _, requirement := range file.Require {
		name, version := requirement.Mod.Path, requirement.Mod.Version
		if replacement, found := replacements[name]; found && replacement.New.Version != "" {
			name, version = replacement.New.Path, replacement.New.Version
		}
		parent := ""
		if requirement.Indirect {
			parent = rootPURL
		}
		components = append(components, Component{Ecosystem: "golang", Name: name, Version: version, PURL: PURL("golang", name, version), License: "UNKNOWN", IsDirect: !requirement.Indirect, ParentPURL: parent, DependencyDepth: map[bool]int16{true: 1, false: 2}[requirement.Indirect]})
	}
	return components, nil
}

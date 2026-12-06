package matcher

import (
	"errors"
	"net/url"
	"strings"
)

type PackageRef struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

func ParsePURL(purl string) (PackageRef, error) {
	if !strings.HasPrefix(purl, "pkg:") || strings.ContainsAny(purl, "\r\n\x00") {
		return PackageRef{}, errors.New("invalid package URL")
	}
	value := strings.TrimPrefix(purl, "pkg:")
	if index := strings.IndexAny(value, "?#"); index >= 0 {
		value = value[:index]
	}
	parts := strings.Split(value, "/")
	if len(parts) < 2 {
		return PackageRef{}, errors.New("package URL must include ecosystem, name and version")
	}
	typ := parts[0]
	last := parts[len(parts)-1]
	index := strings.LastIndex(last, "@")
	if index < 1 {
		return PackageRef{}, errors.New("package URL must include a version")
	}
	version, err := url.PathUnescape(last[index+1:])
	if err != nil || version == "" {
		return PackageRef{}, errors.New("invalid package version")
	}
	parts[len(parts)-1] = last[:index]
	for i := 1; i < len(parts); i++ {
		decoded, err := url.PathUnescape(parts[i])
		if err != nil {
			return PackageRef{}, err
		}
		parts[i] = decoded
	}
	name := strings.Join(parts[1:], "/")
	if typ == "maven" {
		if len(parts) != 3 {
			return PackageRef{}, errors.New("Maven PURL requires group and artifact")
		}
		name = parts[1] + ":" + parts[2]
	}
	ecosystem := map[string]string{"maven": "maven", "pypi": "pypi", "composer": "composer", "golang": "golang", "npm": "npm", "go": "golang", "cargo": "cargo", "nuget": "nuget", "conan": "conan", "generic": "generic"}[typ]
	if ecosystem == "" || name == "" {
		return PackageRef{}, errors.New("unsupported package ecosystem")
	}
	return PackageRef{Ecosystem: ecosystem, Name: name, Version: version}, nil
}

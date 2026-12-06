package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"scagent/backend/internal/model"
)

func componentSearchKeyword(ecosystem, name string) string {
	if ecosystem == "cargo" {
		name = strings.ReplaceAll(name, "-", "_")
	}
	return regexp.QuoteMeta(name)
}

func (t *ReadOnlyTools) searchComponentUsage(ctx context.Context, componentID int64) (interface{}, error) {
	if componentID < 1 {
		return nil, errors.New("component_id must be a positive integer")
	}
	var item model.TaskComponent
	if err := t.db.WithContext(ctx).First(&item, componentID).Error; err != nil {
		return nil, err
	}
	if item.TaskID != t.task.ID {
		return nil, errors.New("component belongs to another task")
	}
	return t.searchComponentSource(ctx, item)
}

func (t *ReadOnlyTools) searchComponentSource(ctx context.Context, item model.TaskComponent) (interface{}, error) {
	if t.workDir == "" {
		return map[string]interface{}{"matches": []interface{}{}, "warning": "当前任务源码不可用，无法验证代码可达性"}, nil
	}
	keyword := componentSearchKeyword(item.Ecosystem, item.Name)
	if keyword == "" {
		return nil, errors.New("component name is empty")
	}
	if item.Ecosystem != "cargo" && item.Ecosystem != "nuget" && item.Ecosystem != "conan" && item.Ecosystem != "generic" {
		return t.searchCode(ctx, regexp.MustCompile(keyword), "")
	}
	pattern := regexp.MustCompile(keyword)
	matches := []map[string]interface{}{}
	files := 0
	err := filepath.WalkDir(t.workDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if ctx.Err() != nil || len(matches) >= 10 || files >= 5000 {
			return filepath.SkipAll
		}
		if entry.IsDir() {
			name := strings.ToLower(entry.Name())
			if map[string]bool{".git": true, "target": true, "node_modules": true, "vendor": true, "dist": true, "build": true, "bin": true, "obj": true, "packages": true, "vcpkg_installed": true}[name] {
				return filepath.SkipDir
			}
			if (item.Ecosystem == "nuget" || item.Ecosystem == "conan" || item.Ecosystem == "generic") && isTestDirectory(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !componentSourceFile(item.Ecosystem, path) {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > 2<<20 {
			return nil
		}
		files++
		data, err := os.ReadFile(path)
		if err != nil || bytes.ContainsRune(data, '\x00') {
			return nil
		}
		lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		for index, line := range lines {
			if !pattern.MatchString(line) {
				continue
			}
			start, end := index-3, index+4
			if start < 0 {
				start = 0
			}
			if end > len(lines) {
				end = len(lines)
			}
			relative, _ := filepath.Rel(t.workDir, path)
			matches = append(matches, map[string]interface{}{"file": filepath.ToSlash(relative), "line": index + 1, "snippet": strings.Join(lines[start:end], "\n")})
			if len(matches) >= 10 {
				break
			}
		}
		return nil
	})
	return map[string]interface{}{"matches": matches, "files_searched": files, "keyword": keyword, "truncated": len(matches) >= 10}, err
}

func componentSourceFile(ecosystem, path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	switch ecosystem {
	case "cargo":
		return extension == ".rs"
	case "nuget":
		if extension == ".json" {
			return strings.HasPrefix(strings.ToLower(filepath.Base(path)), "appsettings")
		}
		return map[string]bool{".cs": true, ".fs": true, ".vb": true}[extension]
	case "conan", "generic":
		return map[string]bool{".c": true, ".cc": true, ".cpp": true, ".cxx": true, ".h": true, ".hpp": true}[extension]
	default:
		return false
	}
}

func isTestDirectory(name string) bool {
	return name == "test" || name == "tests" || strings.HasSuffix(name, "tests") || strings.HasSuffix(name, ".tests")
}

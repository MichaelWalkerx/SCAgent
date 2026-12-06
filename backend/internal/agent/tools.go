package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
)

type ReadOnlyTools struct {
	db      *gorm.DB
	task    *model.ScanTask
	workDir string
}

func NewReadOnlyTools(db *gorm.DB, task *model.ScanTask, workDir string) *ReadOnlyTools {
	return &ReadOnlyTools{db: db, task: task, workDir: workDir}
}

func (t *ReadOnlyTools) Specifications() []ToolSpec {
	definitions := []struct {
		name, description, properties, required string
	}{
		{"get_vuln_detail", "获取当前任务漏洞的描述、别名、CWE、影响范围与修复版本。", `{"task_vuln_id":{"type":"integer","minimum":1}}`, `["task_vuln_id"]`},
		{"get_dependency_path", "获取组件从根清单到当前组件的依赖路径。", `{"component_id":{"type":"integer","minimum":1}}`, `["component_id"]`},
		{"search_code_usage", "在当前任务源码中执行受限 RE2 正则搜索，最多返回 10 个代码证据片段。", `{"keyword":{"type":"string","maxLength":128},"file_ext":{"type":"string","enum":[".java",".py",".php",".go",".js",".jsx",".ts",".tsx",".json",".xml",".gradle",".toml",".mod",".rs",".cs",".fs",".vb",".c",".cc",".cpp",".cxx",".h",".hpp",".cmake"]}}`, `["keyword"]`},
		{"search_component_usage", "按组件 ID 检索生态对应源码；Rust 自动将包名连字符转为下划线，.NET 与 C/C++ 跳过测试目录。", `{"component_id":{"type":"integer","minimum":1}}`, `["component_id"]`},
		{"search_java_code", "仅在 src/main/java 中搜索 Java 包、类或危险方法，跳过测试源码，返回最多 10 条带行号的证据。", `{"keyword":{"type":"string","maxLength":128},"max_results":{"type":"integer","minimum":1,"maximum":10}}`, `["keyword"]`},
		{"search_java_config", "搜索 application 配置、web.xml、log4j2.xml 等 Java 配置中的功能启用证据。", `{"keyword":{"type":"string","maxLength":128},"max_results":{"type":"integer","minimum":1,"maximum":10}}`, `["keyword"]`},
		{"read_manifest_snippet", "读取当前任务中指定依赖清单的受限片段。", `{"manifest_path":{"type":"string","maxLength":512}}`, `["manifest_path"]`},
	}
	result := make([]ToolSpec, 0, len(definitions))
	for _, definition := range definitions {
		parameters, _ := json.Marshal(map[string]interface{}{"type": "object", "properties": json.RawMessage(definition.properties), "required": json.RawMessage(definition.required), "additionalProperties": false})
		result = append(result, ToolSpec{Type: "function", Function: ToolFunction{Name: definition.name, Description: definition.description, Parameters: parameters}})
	}
	return result
}

func (t *ReadOnlyTools) Execute(ctx context.Context, name, arguments string) (interface{}, error) {
	switch name {
	case "get_vuln_detail":
		var input struct {
			TaskVulnerabilityID int64 `json:"task_vuln_id"`
		}
		if err := json.Unmarshal([]byte(arguments), &input); err != nil || input.TaskVulnerabilityID < 1 {
			return nil, errors.New("task_vuln_id must be a positive integer")
		}
		var hit model.TaskVulnerability
		if err := t.db.WithContext(ctx).Preload("Component").Preload("Vulnerability").First(&hit, input.TaskVulnerabilityID).Error; err != nil {
			return nil, err
		}
		if hit.TaskID != t.task.ID {
			return nil, errors.New("vulnerability belongs to another task")
		}
		hit.Vulnerability.RawPayload = nil
		return hit, nil
	case "get_dependency_path":
		var input struct {
			ComponentID int64 `json:"component_id"`
		}
		if err := json.Unmarshal([]byte(arguments), &input); err != nil || input.ComponentID < 1 {
			return nil, errors.New("component_id must be a positive integer")
		}
		var component model.TaskComponent
		if err := t.db.WithContext(ctx).First(&component, input.ComponentID).Error; err != nil {
			return nil, err
		}
		if component.TaskID != t.task.ID {
			return nil, errors.New("component belongs to another task")
		}
		path := []model.TaskComponent{component}
		visited := map[int64]bool{component.ID: true}
		manifestPath := component.ManifestPath
		for len(path) <= 32 && component.ParentPURL != "" {
			var parent model.TaskComponent
			if err := t.db.WithContext(ctx).Where("task_id = ? AND purl = ? AND manifest_path = ?", t.task.ID, component.ParentPURL, component.ManifestPath).First(&parent).Error; err != nil || visited[parent.ID] {
				break
			}
			path = append(path, parent)
			visited[parent.ID] = true
			component = parent
		}
		for left, right := 0, len(path)-1; left < right; left, right = left+1, right-1 {
			path[left], path[right] = path[right], path[left]
		}
		return map[string]interface{}{"manifest_path": manifestPath, "dependency_path": path}, nil
	case "search_code_usage":
		var input struct {
			Keyword string `json:"keyword"`
			FileExt string `json:"file_ext"`
		}
		if err := json.Unmarshal([]byte(arguments), &input); err != nil || input.Keyword == "" || len(input.Keyword) > 128 {
			return nil, errors.New("keyword is required and must not exceed 128 characters")
		}
		pattern, err := regexp.Compile(input.Keyword)
		if err != nil {
			return nil, fmt.Errorf("invalid RE2 expression: %w", err)
		}
		return t.searchCode(ctx, pattern, input.FileExt)
	case "search_component_usage":
		var input struct {
			ComponentID int64 `json:"component_id"`
		}
		if err := json.Unmarshal([]byte(arguments), &input); err != nil {
			return nil, errors.New("component_id must be a positive integer")
		}
		return t.searchComponentUsage(ctx, input.ComponentID)
	case "search_java_code", "search_java_config":
		var input struct {
			Keyword    string `json:"keyword"`
			MaxResults int    `json:"max_results"`
		}
		if err := json.Unmarshal([]byte(arguments), &input); err != nil || input.Keyword == "" || len(input.Keyword) > 128 {
			return nil, errors.New("keyword is required and must not exceed 128 characters")
		}
		if input.MaxResults == 0 {
			input.MaxResults = 10
		}
		if input.MaxResults < 1 || input.MaxResults > 10 {
			return nil, errors.New("max_results must be between 1 and 10")
		}
		pattern, err := regexp.Compile(input.Keyword)
		if err != nil {
			return nil, fmt.Errorf("invalid RE2 expression: %w", err)
		}
		return t.searchJava(ctx, pattern, input.MaxResults, name == "search_java_config")
	case "read_manifest_snippet":
		var input struct {
			ManifestPath string `json:"manifest_path"`
		}
		if err := json.Unmarshal([]byte(arguments), &input); err != nil {
			return nil, err
		}
		return t.readManifest(input.ManifestPath)
	default:
		return nil, errors.New("unknown read-only tool")
	}
}

func (t *ReadOnlyTools) searchCode(ctx context.Context, pattern *regexp.Regexp, extension string) (interface{}, error) {
	allowed := map[string]bool{".java": true, ".py": true, ".php": true, ".go": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".json": true, ".xml": true, ".gradle": true, ".toml": true, ".mod": true, ".rs": true, ".cs": true, ".fs": true, ".vb": true, ".c": true, ".cc": true, ".cpp": true, ".cxx": true, ".h": true, ".hpp": true, ".cmake": true}
	if extension != "" && !allowed[extension] {
		return nil, errors.New("unsupported source file extension")
	}
	if t.workDir == "" {
		return map[string]interface{}{"matches": []interface{}{}, "warning": "当前任务源码不可用，无法验证代码可达性"}, nil
	}
	matches := []map[string]interface{}{}
	files := 0
	err := filepath.WalkDir(t.workDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil || len(matches) >= 10 || files >= 5000 {
			return filepath.SkipAll
		}
		if entry.IsDir() {
			if map[string]bool{".git": true, "node_modules": true, "vendor": true, "target": true, "dist": true, "build": true, ".venv": true, "venv": true}[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || extension != "" && filepath.Ext(path) != extension || extension == "" && !allowed[filepath.Ext(path)] {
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
		for i, line := range lines {
			if !pattern.MatchString(line) {
				continue
			}
			start, end := i-3, i+4
			if start < 0 {
				start = 0
			}
			if end > len(lines) {
				end = len(lines)
			}
			snippet := strings.Join(lines[start:end], "\n")
			if len(snippet) > 4000 {
				snippet = snippet[:4000]
			}
			relative, _ := filepath.Rel(t.workDir, path)
			matches = append(matches, map[string]interface{}{"file": filepath.ToSlash(relative), "line": i + 1, "snippet": snippet})
			if len(matches) >= 10 {
				break
			}
		}
		return nil
	})
	return map[string]interface{}{"matches": matches, "files_searched": files, "truncated": len(matches) >= 10}, err
}

func (t *ReadOnlyTools) searchJava(ctx context.Context, pattern *regexp.Regexp, maxResults int, configuration bool) (interface{}, error) {
	if t.workDir == "" {
		return map[string]interface{}{"matches": []interface{}{}, "warning": "当前任务源码不可用，无法验证 Java 可达性"}, nil
	}
	matches := []map[string]interface{}{}
	files := 0
	err := filepath.WalkDir(t.workDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil || len(matches) >= maxResults || files >= 5000 {
			return filepath.SkipAll
		}
		if entry.IsDir() {
			if map[string]bool{".git": true, "node_modules": true, "vendor": true, "target": true, "dist": true, "build": true}[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		relative, _ := filepath.Rel(t.workDir, path)
		relative = filepath.ToSlash(relative)
		name := strings.ToLower(entry.Name())
		if configuration {
			extension := filepath.Ext(name)
			applicationConfig := strings.HasPrefix(name, "application") && map[string]bool{".yml": true, ".yaml": true, ".properties": true}[extension]
			if !applicationConfig && !map[string]bool{"web.xml": true, "log4j2.xml": true, "log4j.xml": true, "log4j.properties": true}[name] {
				return nil
			}
		} else if filepath.Ext(name) != ".java" || !strings.Contains("/"+relative, "/src/main/java/") {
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
			start, end := index-5, index+6
			if start < 0 {
				start = 0
			}
			if end > len(lines) {
				end = len(lines)
			}
			snippet := strings.Join(lines[start:end], "\n")
			if len(snippet) > 4000 {
				snippet = snippet[:4000]
			}
			matches = append(matches, map[string]interface{}{"file": relative, "line": index + 1, "snippet": snippet})
			if len(matches) >= maxResults {
				break
			}
		}
		return nil
	})
	return map[string]interface{}{"matches": matches, "files_searched": files, "truncated": len(matches) >= maxResults}, err
}

func (t *ReadOnlyTools) readManifest(manifestPath string) (interface{}, error) {
	if manifestPath == "" || filepath.IsAbs(manifestPath) || strings.ContainsRune(manifestPath, '\x00') {
		return nil, errors.New("invalid manifest path")
	}
	name := filepath.Base(manifestPath)
	lowerName := strings.ToLower(name)
	allowed := map[string]bool{"pom.xml": true, "build.gradle": true, "build.gradle.kts": true, "gradle.lockfile": true, "package.json": true, "package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "composer.json": true, "composer.lock": true, "go.mod": true, "pyproject.toml": true, "poetry.lock": true, "uv.lock": true, "Pipfile.lock": true, "cargo.toml": true, "cargo.lock": true, "packages.lock.json": true, "packages.config": true, "directory.build.props": true, "directory.packages.props": true, "vcpkg.json": true, "conan.lock": true, "conanfile.txt": true, "conanfile.py": true, "cmakelists.txt": true}
	extension := strings.ToLower(filepath.Ext(name))
	if !allowed[name] && !allowed[lowerName] && !(strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")) && !(strings.HasPrefix(lowerName, "packages.") && strings.HasSuffix(lowerName, ".lock.json")) && !map[string]bool{".csproj": true, ".fsproj": true, ".vbproj": true, ".props": true, ".cmake": true}[extension] {
		return nil, errors.New("file is not a supported dependency manifest")
	}
	target := filepath.Join(t.workDir, filepath.FromSlash(manifestPath))
	relative, err := filepath.Rel(t.workDir, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return nil, errors.New("manifest path escapes the task workspace")
	}
	root, err := filepath.EvalSymlinks(t.workDir)
	if err != nil {
		return nil, errors.New("analysis workspace is unavailable")
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, err
	}
	resolvedRelative, err := filepath.Rel(root, resolved)
	if err != nil || resolvedRelative == ".." || strings.HasPrefix(resolvedRelative, ".."+string(os.PathSeparator)) {
		return nil, errors.New("manifest symlink escapes the task workspace")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("manifest is not a regular file")
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(io.LimitReader(file, 128<<10))
	lines := make([]string, 0, 200)
	for scanner.Scan() && len(lines) < 200 {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return map[string]interface{}{"manifest_path": filepath.ToSlash(manifestPath), "snippet": strings.Join(lines, "\n"), "truncated": len(lines) == 200}, nil
}

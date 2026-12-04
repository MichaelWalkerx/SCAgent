package maven

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

type MavenScanner struct {
	options ScanOptions
	runner  mavenTreeRunner
}

func NewScanner(options ScanOptions) *MavenScanner {
	if options.MvnBinary == "" {
		options.MvnBinary = "mvn"
	}
	if options.MvnTimeoutSec <= 0 {
		options.MvnTimeoutSec = 180
	}
	if options.DepsDevBaseURL == "" {
		options.DepsDevBaseURL = "https://api.deps.dev/v3"
	}
	if options.DepsDevConc <= 0 {
		options.DepsDevConc = 8
	}
	if options.DepsDevConc > 64 {
		options.DepsDevConc = 64
	}
	if options.MavenCentralBaseURL == "" {
		options.MavenCentralBaseURL = "https://repo1.maven.org/maven2"
	}
	if options.HTTPClient == nil {
		options.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &MavenScanner{options: options, runner: commandTreeRunner{}}
}

func (s *MavenScanner) Scan(ctx context.Context, rootDirectory string) (ScanResult, error) {
	result := ScanResult{ModeUsed: "L3_STATIC_ONLY", InternalGAVs: map[string]struct{}{}}
	root, err := filepath.Abs(rootDirectory)
	if err != nil {
		return result, err
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return result, fmt.Errorf("Maven 扫描工作目录不可用")
	}
	discovered, internal, discoveryWarnings, err := discoverPOMs(ctx, root)
	if err != nil {
		return result, err
	}
	result.InternalGAVs = internal
	messages := append([]string{}, discoveryWarnings...)
	if len(discovered) == 0 {
		result.DowngradeMsg = joinDowngradeMessages(messages)
		return result, nil
	}
	if s.options.EnableMvnCLI {
		if rootPOM, err := os.Stat(filepath.Join(root, "pom.xml")); err == nil && rootPOM.Mode().IsRegular() {
			outputs, runErr := s.runner.Run(ctx, root, s.options)
			if runErr == nil {
				result.ModeUsed = "L1_MVN_TREE"
				result.Components = normalizeComponents(flattenMavenTrees(outputs, internal, s.options.IncludeTestScope), internal)
				result.DowngradeMsg = joinDowngradeMessages(messages)
				return result, nil
			}
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			messages = append(messages, "L1 Maven 动态解析已降级："+runErr.Error())
		} else {
			messages = append(messages, "L1 Maven 动态解析已降级：源码根目录没有 pom.xml，改走逐模块静态解析")
		}
	}
	resolver := staticPOMResolver{root: root, all: discovered, options: s.options, client: s.options.HTTPClient}
	staticDependencies, warnings := resolver.resolve(ctx)
	messages = append(messages, warnings...)
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	expanded := make([]ResolvedComponent, 0)
	if s.options.EnableDepsDev {
		client := depsDevClient{baseURL: s.options.DepsDevBaseURL, client: s.options.HTTPClient}
		group, groupContext := errgroup.WithContext(ctx)
		group.SetLimit(s.options.DepsDevConc)
		var mutex sync.Mutex
		successful := 0
		for _, dependency := range staticDependencies {
			dependency := dependency
			component := dependency.component
			if component.PURL == "" || component.Version == "" || strings.Contains(component.Version, "${") {
				continue
			}
			if _, found := internal[component.GroupID+":"+component.ArtifactID]; found {
				continue
			}
			group.Go(func() error {
				components, err := client.expand(groupContext, dependency, internal)
				mutex.Lock()
				defer mutex.Unlock()
				if err != nil {
					messages = append(messages, "deps.dev 传递依赖展开降级："+err.Error())
					return nil
				}
				successful++
				expanded = append(expanded, components...)
				return nil
			})
		}
		_ = group.Wait()
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if successful > 0 {
			result.ModeUsed = "L2_STATIC_DEPSDEV"
		}
	}
	staticDependencies, warnings = applyAIResolution(ctx, root, staticDependencies, s.options)
	messages = append(messages, warnings...)
	components := make([]ResolvedComponent, 0, len(staticDependencies)+len(expanded))
	for _, dependency := range staticDependencies {
		components = append(components, dependency.component)
	}
	components = append(components, expanded...)
	result.Components = normalizeComponents(components, internal)
	result.DowngradeMsg = joinDowngradeMessages(messages)
	return result, nil
}

func joinDowngradeMessages(messages []string) string {
	joined := strings.Join(messages, "；")
	if len(joined) > 4000 {
		joined = joined[len(joined)-4000:]
	}
	return joined
}

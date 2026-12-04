package maven

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type treeRunnerFunc func(context.Context, string, ScanOptions) ([]mavenTreeOutputFile, error)

func (f treeRunnerFunc) Run(ctx context.Context, root string, options ScanOptions) ([]mavenTreeOutputFile, error) {
	return f(ctx, root, options)
}

type aiResolverFunc func(context.Context, AIResolveRequest) ([]AIResolvedCoordinate, error)

func (f aiResolverFunc) ResolveMavenCoordinates(ctx context.Context, request AIResolveRequest) ([]AIResolvedCoordinate, error) {
	return f(ctx, request)
}

func TestT1MavenTreeJSONProducesCompleteDependencyPath(t *testing.T) {
	root := t.TempDir()
	writeMavenFixture(t, root, "pom.xml", `<project><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version></project>`)
	scanner := NewScanner(ScanOptions{EnableMvnCLI: true, EnableDepsDev: false, EnableAIResolve: false})
	scanner.runner = treeRunnerFunc(func(_ context.Context, directory string, _ ScanOptions) ([]mavenTreeOutputFile, error) {
		data := `{"groupId":"com.example","artifactId":"app","version":"1.0.0","children":[{"groupId":"org.example","artifactId":"direct","version":"1.2.3","scope":"compile","children":[{"groupId":"org.example","artifactId":"transitive","version":"2.0.0","scope":"runtime"}]}]}`
		if err := os.WriteFile(filepath.Join(directory, mavenTreeOutput), []byte(data), 0o600); err != nil {
			return nil, err
		}
		return readMavenTreeOutputs(directory)
	})
	result, err := scanner.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if result.ModeUsed != "L1_MVN_TREE" || len(result.Components) != 2 {
		t.Fatalf("unexpected L1 result: %+v", result)
	}
	direct := findComponent(t, result.Components, "org.example:direct")
	transitive := findComponent(t, result.Components, "org.example:transitive")
	if direct.Depth != 1 || !direct.IsDirect || direct.ResolutionSource != SourceMvnTree {
		t.Fatalf("invalid direct dependency: %+v", direct)
	}
	if transitive.Depth != 2 || transitive.IsDirect || transitive.ParentPURL != direct.PURL || transitive.Scope != "runtime" || transitive.ResolutionSource != SourceMvnTree {
		t.Fatalf("invalid transitive dependency: %+v", transitive)
	}
}

func TestT2MavenFailureDowngradesWithoutFailingScan(t *testing.T) {
	root := t.TempDir()
	writeMavenFixture(t, root, "pom.xml", `<project><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version><dependencies><dependency><groupId>org.example</groupId><artifactId>library</artifactId><version>1.0.0</version></dependency></dependencies></project>`)
	scanner := NewScanner(ScanOptions{EnableMvnCLI: true, EnableDepsDev: false, EnableAIResolve: false})
	scanner.runner = treeRunnerFunc(func(context.Context, string, ScanOptions) ([]mavenTreeOutputFile, error) {
		return nil, fmt.Errorf("simulated Maven failure: credentials unavailable")
	})
	result, err := scanner.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if result.ModeUsed != "L3_STATIC_ONLY" || !strings.Contains(result.DowngradeMsg, "simulated Maven failure") {
		t.Fatalf("missing downgrade evidence: %+v", result)
	}
	component := findComponent(t, result.Components, "org.example:library")
	if component.ResolutionSource != SourceStaticPOM || component.Version != "1.0.0" {
		t.Fatalf("static fallback was not retained: %+v", component)
	}
}

func TestT3MultiModuleParentPropertiesManagementAndInternalExclusion(t *testing.T) {
	root := t.TempDir()
	writeMavenFixture(t, root, "pom.xml", `<project><groupId>com.example</groupId><artifactId>root</artifactId><version>1.0.0</version><packaging>pom</packaging><modules><module>service</module><module>library</module></modules><properties><base.version>4.5.6</base.version><library.version>${base.version}</library.version><revision>1.0.0</revision></properties><dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>managed</artifactId><version>${library.version}</version></dependency></dependencies></dependencyManagement></project>`)
	writeMavenFixture(t, root, "library/pom.xml", `<project><parent><groupId>com.example</groupId><artifactId>root</artifactId><version>1.0.0</version></parent><artifactId>library</artifactId><version>${revision}</version></project>`)
	writeMavenFixture(t, root, "service/pom.xml", `<project><parent><groupId>com.example</groupId><artifactId>root</artifactId><version>1.0.0</version><relativePath>../pom.xml</relativePath></parent><artifactId>service</artifactId><dependencies><dependency><groupId>com.example</groupId><artifactId>library</artifactId><version>${revision}</version></dependency><dependency><groupId>org.example</groupId><artifactId>managed</artifactId></dependency><dependency><groupId>org.example</groupId><artifactId>tests</artifactId><version>1.0.0</version><scope>test</scope></dependency></dependencies></project>`)
	scanner := NewScanner(ScanOptions{EnableMvnCLI: false, EnableDepsDev: false, EnableAIResolve: false})
	result, err := scanner.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Components) != 1 {
		t.Fatalf("internal modules or test dependencies leaked into results: %+v", result.Components)
	}
	component := findComponent(t, result.Components, "org.example:managed")
	if component.Version != "4.5.6" || component.ManifestPath != "service/pom.xml" || component.PURL != "pkg:maven/org.example/managed@4.5.6" {
		t.Fatalf("inheritance or nested properties failed: %+v", component)
	}
	for _, gav := range []string{"com.example:root", "com.example:service", "com.example:library"} {
		if _, found := result.InternalGAVs[gav]; !found {
			t.Errorf("internal GAV %s was not discovered", gav)
		}
	}
}

func TestT4DepsDevExpansionURLExclusionsAndDependencyChain(t *testing.T) {
	root := t.TempDir()
	writeMavenFixture(t, root, "pom.xml", `<project><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.squareup.okhttp3</groupId><artifactId>okhttp</artifactId><version>4.9.3</version><exclusions><exclusion><groupId>com.squareup</groupId><artifactId>excluded</artifactId></exclusion></exclusions></dependency></dependencies></project>`)
	var requestURI string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestURI = request.RequestURI
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"nodes":[{"versionKey":{"system":"MAVEN","name":"com.squareup.okhttp3:okhttp","version":"4.9.3"},"relation":"SELF"},{"versionKey":{"system":"MAVEN","name":"com.squareup.okio:okio","version":"2.8.0"},"relation":"DIRECT"},{"versionKey":{"system":"MAVEN","name":"com.squareup:excluded","version":"1.0.0"},"relation":"DIRECT"},{"versionKey":{"system":"MAVEN","name":"org.jetbrains:annotations","version":"13.0"},"relation":"INDIRECT"}],"edges":[{"fromNode":0,"toNode":1},{"fromNode":0,"toNode":2},{"fromNode":1,"toNode":3}]}`))
	}))
	defer server.Close()
	scanner := NewScanner(ScanOptions{EnableMvnCLI: false, EnableDepsDev: true, DepsDevBaseURL: server.URL, DepsDevConc: 2, EnableAIResolve: false, HTTPClient: server.Client()})
	result, err := scanner.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if result.ModeUsed != "L2_STATIC_DEPSDEV" || !strings.Contains(requestURI, "com.squareup.okhttp3%3Aokhttp") {
		t.Fatalf("deps.dev request or mode incorrect: mode=%s URI=%s", result.ModeUsed, requestURI)
	}
	if len(result.Components) != 3 {
		t.Fatalf("exclusion was not applied: %+v", result.Components)
	}
	direct := findComponent(t, result.Components, "com.squareup.okhttp3:okhttp")
	child := findComponent(t, result.Components, "com.squareup.okio:okio")
	grandchild := findComponent(t, result.Components, "org.jetbrains:annotations")
	if child.Depth != 2 || child.ParentPURL != direct.PURL || child.ResolutionSource != SourceDepsDev {
		t.Fatalf("invalid deps.dev child: %+v", child)
	}
	if grandchild.Depth != 3 || grandchild.ParentPURL != child.PURL || grandchild.Confidence != 1 {
		t.Fatalf("invalid deps.dev grandchild: %+v", grandchild)
	}
}

func TestT5PrivatePackage404AndOfflineModeRetainDirectDependency(t *testing.T) {
	for _, online := range []bool{true, false} {
		t.Run(fmt.Sprintf("online=%t", online), func(t *testing.T) {
			root := t.TempDir()
			writeMavenFixture(t, root, "pom.xml", `<project><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.private</groupId><artifactId>sdk</artifactId><version>2.0.0</version></dependency></dependencies></project>`)
			options := ScanOptions{EnableMvnCLI: false, EnableDepsDev: false, EnableAIResolve: false}
			var server *httptest.Server
			if online {
				server = httptest.NewServer(http.NotFoundHandler())
				options.EnableDepsDev = true
				options.DepsDevBaseURL = server.URL
				options.HTTPClient = server.Client()
				defer server.Close()
			}
			result, err := NewScanner(options).Scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			component := findComponent(t, result.Components, "com.private:sdk")
			if result.ModeUsed != "L3_STATIC_ONLY" || component.Version != "2.0.0" || component.ResolutionSource != SourceStaticPOM {
				t.Fatalf("offline/private fallback failed: %+v", result)
			}
			if online && !strings.Contains(result.DowngradeMsg, "HTTP 404") {
				t.Fatalf("missing 404 downgrade message: %s", result.DowngradeMsg)
			}
		})
	}
}

func TestT6AIOnlyResolvesMissingVersionsAndRejectsLowConfidence(t *testing.T) {
	root := t.TempDir()
	writeMavenFixture(t, root, "pom.xml", `<project><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.example</groupId><artifactId>known</artifactId><version>1.0.0</version></dependency><dependency><groupId>com.example</groupId><artifactId>missing</artifactId><version>${unknown}</version></dependency><dependency><groupId>com.example</groupId><artifactId>low-confidence</artifactId></dependency></dependencies></project>`)
	calls := 0
	resolver := aiResolverFunc(func(_ context.Context, request AIResolveRequest) ([]AIResolvedCoordinate, error) {
		calls++
		if len(request.Items) != 2 {
			t.Fatalf("AI received a resolved coordinate or missed an unresolved one: %+v", request.Items)
		}
		for _, item := range request.Items {
			if item.ArtifactID == "known" || item.POMSnippet == "" {
				t.Fatalf("invalid AI context: %+v", item)
			}
		}
		return []AIResolvedCoordinate{
			{GroupID: "com.example", ArtifactID: "known", InferredVersion: "9.9.9", Confidence: 1, Evidence: "must be rejected"},
			{GroupID: "com.example", ArtifactID: "missing", InferredVersion: "2.4.0", Confidence: 0.75, Evidence: "build evidence"},
			{GroupID: "com.example", ArtifactID: "low-confidence", InferredVersion: "3.0.0", Confidence: 0.49, Evidence: "weak evidence"},
		}, nil
	})
	scanner := NewScanner(ScanOptions{EnableMvnCLI: false, EnableDepsDev: false, EnableAIResolve: true, AIResolver: resolver})
	result, err := scanner.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(result.Components) != 3 {
		t.Fatalf("AI gating failed: calls=%d result=%+v", calls, result.Components)
	}
	known := findComponent(t, result.Components, "com.example:known")
	inferred := findComponent(t, result.Components, "com.example:missing")
	low := findComponent(t, result.Components, "com.example:low-confidence")
	if known.Version != "1.0.0" || known.ResolutionSource != SourceStaticPOM {
		t.Fatalf("AI modified a deterministic coordinate: %+v", known)
	}
	if inferred.Version != "2.4.0" || inferred.ResolutionSource != SourceAIInferred || inferred.Confidence != 0.75 || inferred.PURL == "" {
		t.Fatalf("accepted AI coordinate is not labeled: %+v", inferred)
	}
	if low.Version != "" || low.PURL != "" || low.ResolutionSource == SourceAIInferred || !strings.Contains(low.UnresolvedReason, "低于 0.50") {
		t.Fatalf("low-confidence AI version was not discarded: %+v", low)
	}
}

func TestBOMImportRecursivelyProvidesManagedVersion(t *testing.T) {
	root := t.TempDir()
	writeMavenFixture(t, root, "pom.xml", `<project><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version><dependencyManagement><dependencies><dependency><groupId>com.example.boms</groupId><artifactId>platform</artifactId><version>1.0.0</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>bom-managed</artifactId></dependency></dependencies></project>`)
	var mutex sync.Mutex
	bomHits := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/com/example/boms/platform/1.0.0/platform-1.0.0.pom") {
			mutex.Lock()
			bomHits++
			mutex.Unlock()
			_, _ = writer.Write([]byte(`<project><groupId>com.example.boms</groupId><artifactId>platform</artifactId><version>1.0.0</version><properties><managed.version>7.8.9</managed.version></properties><dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>bom-managed</artifactId><version>${managed.version}</version></dependency></dependencies></dependencyManagement></project>`))
			return
		}
		http.NotFound(writer, request)
	}))
	defer server.Close()
	scanner := NewScanner(ScanOptions{EnableMvnCLI: false, EnableDepsDev: true, DepsDevBaseURL: server.URL, MavenCentralBaseURL: server.URL, EnableAIResolve: false, HTTPClient: server.Client()})
	result, err := scanner.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	component := findComponent(t, result.Components, "org.example:bom-managed")
	if component.Version != "7.8.9" || bomHits != 1 {
		t.Fatalf("BOM import failed: component=%+v hits=%d messages=%s", component, bomHits, result.DowngradeMsg)
	}
}

func findComponent(t *testing.T, components []ResolvedComponent, name string) ResolvedComponent {
	t.Helper()
	for _, component := range components {
		if component.GroupID+":"+component.ArtifactID == name {
			return component
		}
	}
	t.Fatalf("component %s not found in %+v", name, components)
	return ResolvedComponent{}
}

func writeMavenFixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

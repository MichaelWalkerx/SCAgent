package matcher

import (
	"context"
	"testing"

	"scagent/backend/internal/model"
)

type commitRecordingProvider struct {
	name    string
	queried []model.TaskComponent
}

func (p *commitRecordingProvider) Name() string { return p.name }
func (p *commitRecordingProvider) MatchBatch(_ context.Context, components []model.TaskComponent) (map[string][]MatchedVuln, error) {
	p.queried = append(p.queried, components...)
	return map[string][]MatchedVuln{}, nil
}

func TestCommitOnlyComponentUsesOSVButNotPURLProviders(t *testing.T) {
	t.Parallel()
	osv := &commitRecordingProvider{name: "osv"}
	snyk := &commitRecordingProvider{name: "snyk"}
	aggregator := NewAggregator(nil, "", nil)
	_, failures := aggregator.queryProviders(context.Background(), []VulnProvider{osv, snyk}, []model.TaskComponent{{Ecosystem: "generic", Name: "openssl", IsDirect: true, GitCommit: "0123456789abcdef0123456789abcdef01234567"}}, func(_, _ string) {})
	if len(failures) != 0 || len(osv.queried) != 1 || len(snyk.queried) != 0 {
		t.Fatalf("commit routing failed: OSV=%#v Snyk=%#v failures=%#v", osv.queried, snyk.queried, failures)
	}
}

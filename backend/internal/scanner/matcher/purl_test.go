package matcher

import "testing"

func TestParsePURLSupportsEveryEcosystem(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ purl, ecosystem, name, version string }{
		{"pkg:npm/lodash@4.17.20", "npm", "lodash", "4.17.20"},
		{"pkg:npm/%40babel/core@7.24.0", "npm", "@babel/core", "7.24.0"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		{"pkg:pypi/django@4.2.0", "pypi", "django", "4.2.0"},
		{"pkg:composer/monolog/monolog@2.9.0", "composer", "monolog/monolog", "2.9.0"},
		{"pkg:golang/github.com/pkg/errors@v0.9.1", "golang", "github.com/pkg/errors", "v0.9.1"},
	} {
		parsed, err := ParsePURL(test.purl)
		if err != nil || parsed.Ecosystem != test.ecosystem || parsed.Name != test.name || parsed.Version != test.version {
			t.Errorf("ParsePURL(%q) = %+v, %v", test.purl, parsed, err)
		}
	}
	for _, invalid := range []string{"pkg:npm/lodash", "https://npmjs.com/lodash@1.0.0", "pkg:maven/artifact@1.0.0", "pkg:unknown/name@1.0.0"} {
		if _, err := ParsePURL(invalid); err == nil {
			t.Errorf("accepted invalid PURL %q", invalid)
		}
	}
}

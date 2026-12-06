package matcher

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func CanonicalID(vulnerability MatchedVuln) string {
	ids := append([]string{vulnerability.VulnID}, vulnerability.Aliases...)
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if cvePattern.MatchString(id) {
			return id
		}
	}
	for _, id := range ids {
		if strings.HasPrefix(strings.ToUpper(id), "GHSA-") {
			return strings.ToUpper(id)
		}
	}
	return strings.ToUpper(vulnerability.VulnID)
}

func SeverityFromScore(score *float64) string {
	if score == nil {
		return "UNKNOWN"
	}
	switch {
	case *score >= 9:
		return "CRITICAL"
	case *score >= 7:
		return "HIGH"
	case *score >= 4:
		return "MEDIUM"
	case *score > 0:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func NormalizeSeverity(value string) string {
	switch strings.ToUpper(value) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func MergeVulnerabilities(input []MatchedVuln) []MatchedVuln {
	merged := make([]MatchedVuln, 0, len(input))
	aliases := make([]map[string]bool, 0)
	for _, vulnerability := range input {
		vulnerability.VulnID = CanonicalID(vulnerability)
		vulnerability.Aliases = normalizeIDs(append(vulnerability.Aliases, vulnerability.VulnID))
		current := map[string]bool{}
		for _, id := range vulnerability.Aliases {
			current[id] = true
		}
		matching := []int{}
		for i := range merged {
			if intersects(aliases[i], current) {
				matching = append(matching, i)
			}
		}
		if len(matching) == 0 {
			merged = append(merged, vulnerability)
			aliases = append(aliases, current)
			continue
		}
		first := matching[0]
		merged[first] = mergeTwo(merged[first], vulnerability)
		for id := range current {
			aliases[first][id] = true
		}
		for _, index := range matching[1:] {
			merged[first] = mergeTwo(merged[first], merged[index])
			for id := range aliases[index] {
				aliases[first][id] = true
			}
		}
		if len(matching) > 1 {
			remove := map[int]bool{}
			for _, index := range matching[1:] {
				remove[index] = true
			}
			newMerged, newAliases := merged[:0], aliases[:0]
			for i := range merged {
				if !remove[i] {
					newMerged = append(newMerged, merged[i])
					newAliases = append(newAliases, aliases[i])
				}
			}
			merged, aliases = newMerged, newAliases
		}
		merged[first].VulnID = CanonicalID(merged[first])
		merged[first].Aliases = normalizeIDs(merged[first].Aliases)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].VulnID < merged[j].VulnID })
	return merged
}

func mergeTwo(a, b MatchedVuln) MatchedVuln {
	if len(b.Description) > len(a.Description) {
		a.Description = b.Description
	}
	if a.Title == "" || len(b.Title) > len(a.Title) {
		a.Title = b.Title
	}
	if a.CVSSScore == nil || b.CVSSScore != nil && *b.CVSSScore > *a.CVSSScore {
		a.CVSSScore, a.CVSSVector = b.CVSSScore, b.CVSSVector
	}
	if a.CVSSVector == "" {
		a.CVSSVector = b.CVSSVector
	}
	a.Severity = higherSeverity(a.Severity, b.Severity)
	a.IsMalware = a.IsMalware || b.IsMalware
	if a.IsMalware {
		a.Severity = "CRITICAL"
	}
	a.Aliases = normalizeIDs(append(append(a.Aliases, b.Aliases...), a.VulnID, b.VulnID))
	a.CWEIDs = uniqueStrings(append(a.CWEIDs, b.CWEIDs...))
	a.References = append(a.References, b.References...)
	a.AffectedRange = joinDifferent(a.AffectedRange, b.AffectedRange)
	if a.FixedVersion == "" || b.FixedVersion != "" && compareVersions(b.FixedVersion, a.FixedVersion) < 0 {
		a.FixedVersion = b.FixedVersion
	}
	if a.Source != b.Source {
		a.Source = strings.Join(uniqueStrings(append(strings.Split(a.Source, ","), strings.Split(b.Source, ",")...)), ",")
	}
	return a
}

func normalizeIDs(ids []string) []string {
	result := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" && !seen[id] {
			seen[id] = true
			result = append(result, id)
		}
	}
	sort.Strings(result)
	return result
}
func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
func intersects(a, b map[string]bool) bool {
	for id := range a {
		if b[id] {
			return true
		}
	}
	return false
}
func higherSeverity(a, b string) string {
	rank := map[string]int{"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
	if rank[NormalizeSeverity(b)] > rank[NormalizeSeverity(a)] {
		return NormalizeSeverity(b)
	}
	return NormalizeSeverity(a)
}
func joinDifferent(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" || a == b {
		return a
	}
	return a + " | " + b
}
func compareVersions(a, b string) int {
	normalize := func(value string) string {
		if !strings.HasPrefix(value, "v") {
			return "v" + value
		}
		return value
	}
	if semver.IsValid(normalize(a)) && semver.IsValid(normalize(b)) {
		return semver.Compare(normalize(a), normalize(b))
	}
	return strings.Compare(a, b)
}

// CVSSv3Score calculates the base score for CVSS 3.0 and 3.1 vectors.
func CVSSv3Score(vector string) *float64 {
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return nil
	}
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/")[1:] {
		pieces := strings.SplitN(part, ":", 2)
		if len(pieces) == 2 {
			metrics[pieces[0]] = pieces[1]
		}
	}
	av := map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}[metrics["AV"]]
	ac := map[string]float64{"L": .77, "H": .44}[metrics["AC"]]
	ui := map[string]float64{"N": .85, "R": .62}[metrics["UI"]]
	cia := map[string]float64{"H": .56, "L": .22, "N": 0}
	c, i, a := cia[metrics["C"]], cia[metrics["I"]], cia[metrics["A"]]
	scopeChanged := metrics["S"] == "C"
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}[metrics["PR"]]
	if scopeChanged {
		pr = map[string]float64{"N": .85, "L": .68, "H": .5}[metrics["PR"]]
	}
	if av == 0 || ac == 0 || ui == 0 || pr == 0 {
		return nil
	}
	impact := 1 - (1-c)*(1-i)*(1-a)
	var impactScore, exploitability float64
	if scopeChanged {
		impactScore = 7.52*(impact-.029) - 3.25*math.Pow(impact-.02, 15)
	} else {
		impactScore = 6.42 * impact
	}
	exploitability = 8.22 * av * ac * pr * ui
	var score float64
	if impactScore > 0 {
		if scopeChanged {
			score = math.Min(1.08*(impactScore+exploitability), 10)
		} else {
			score = math.Min(impactScore+exploitability, 10)
		}
	}
	score = math.Ceil(score*10) / 10
	return &score
}

func scoreFromString(value string) *float64 {
	score, err := strconv.ParseFloat(value, 64)
	if err != nil || score < 0 || score > 10 {
		return nil
	}
	return &score
}

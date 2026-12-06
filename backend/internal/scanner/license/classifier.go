package license

import "strings"

const (
	StrongCopyleft = "STRONG_COPYLEFT"
	WeakCopyleft   = "WEAK_COPYLEFT"
	Permissive     = "PERMISSIVE"
	Unknown        = "UNKNOWN"
)

// Unknown deliberately has the highest rank for AND expressions: an
// unrecognized obligation must be reviewed rather than silently treated as
// commercially safe. OR selects the lowest rank among the offered options.
var ranks = map[string]int{Permissive: 0, WeakCopyleft: 1, StrongCopyleft: 2, Unknown: 3}

var identifiers = map[string]string{
	"GPL-2.0": StrongCopyleft, "GPL-2.0-ONLY": StrongCopyleft, "GPL-2.0-OR-LATER": StrongCopyleft,
	"GPL-3.0": StrongCopyleft, "GPL-3.0-ONLY": StrongCopyleft, "GPL-3.0-OR-LATER": StrongCopyleft,
	"AGPL-3.0": StrongCopyleft, "AGPL-3.0-ONLY": StrongCopyleft, "AGPL-3.0-OR-LATER": StrongCopyleft,
	"SSPL-1.0": StrongCopyleft,
	"LGPL-2.1": WeakCopyleft, "LGPL-2.1-ONLY": WeakCopyleft, "LGPL-2.1-OR-LATER": WeakCopyleft,
	"LGPL-3.0": WeakCopyleft, "LGPL-3.0-ONLY": WeakCopyleft, "LGPL-3.0-OR-LATER": WeakCopyleft,
	"MPL-2.0": WeakCopyleft, "EPL-1.0": WeakCopyleft, "EPL-2.0": WeakCopyleft, "CDDL-1.0": WeakCopyleft,
	"MIT": Permissive, "MIT-0": Permissive, "APACHE-2.0": Permissive, "BSD-2-CLAUSE": Permissive,
	"BSD-3-CLAUSE": Permissive, "BSD-4-CLAUSE": Permissive, "ISC": Permissive, "ZLIB": Permissive,
	"UNLICENSE": Permissive, "CC0-1.0": Permissive, "BSL-1.0": Permissive, "PYTHON-2.0": Permissive,
}

// Classify evaluates SPDX AND/OR expressions with parentheses and WITH
// exception suffixes. OR selects the least restrictive available option; AND
// selects the highest obligation among all required terms.
func Classify(expression string) string {
	expression = strings.TrimSpace(expression)
	if expression == "" || strings.EqualFold(expression, "UNKNOWN") || strings.EqualFold(expression, "NOASSERTION") {
		return Unknown
	}
	normalized := strings.ToUpper(expression)
	normalized = strings.NewReplacer("(", " ( ", ")", " ) ", ",", " OR ", "/", " OR ").Replace(normalized)
	tokens := strings.Fields(normalized)
	parser := expressionParser{tokens: tokens}
	risk := parser.parseOR()
	if !parser.valid || parser.position != len(tokens) {
		return Unknown
	}
	return risk
}

type expressionParser struct {
	tokens   []string
	position int
	valid    bool
}

func (p *expressionParser) parseOR() string {
	left := p.parseAND()
	for p.position < len(p.tokens) && p.tokens[p.position] == "OR" {
		p.position++
		right := p.parseAND()
		if ranks[left] < ranks[right] {
			// Keep the less restrictive alternative.
		} else {
			left = right
		}
	}
	return left
}

func (p *expressionParser) parseAND() string {
	left := p.parsePrimary()
	for p.position < len(p.tokens) && p.tokens[p.position] == "AND" {
		p.position++
		right := p.parsePrimary()
		if ranks[right] > ranks[left] {
			left = right
		}
	}
	return left
}

func (p *expressionParser) parsePrimary() string {
	if p.position >= len(p.tokens) {
		p.valid = false
		return Unknown
	}
	p.valid = true
	if p.tokens[p.position] == "(" {
		p.position++
		risk := p.parseOR()
		if p.position >= len(p.tokens) || p.tokens[p.position] != ")" {
			p.valid = false
			return Unknown
		}
		p.position++
		return risk
	}
	identifier := p.tokens[p.position]
	p.position++
	if identifier == ")" || identifier == "AND" || identifier == "OR" {
		p.valid = false
		return Unknown
	}
	if p.position+1 < len(p.tokens) && p.tokens[p.position] == "WITH" {
		p.position += 2
	}
	if risk := identifiers[identifier]; risk != "" {
		return risk
	}
	return classifySpdxFamily(identifier)
}

func classifySpdxFamily(identifier string) string {
	identifier = strings.TrimSuffix(identifier, "+")
	switch {
	case strings.HasPrefix(identifier, "AGPL-"), strings.HasPrefix(identifier, "GPL-"), strings.HasPrefix(identifier, "SSPL-"):
		return StrongCopyleft
	case strings.HasPrefix(identifier, "LGPL-"), strings.HasPrefix(identifier, "MPL-"), strings.HasPrefix(identifier, "EPL-"):
		return WeakCopyleft
	case strings.HasPrefix(identifier, "BSD-"), identifier == "APACHE-2.0", identifier == "MIT":
		return Permissive
	default:
		return Unknown
	}
}

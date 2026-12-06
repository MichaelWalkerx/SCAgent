package license

import "testing"

func TestClassifySPDXExpressions(t *testing.T) {
	tests := []struct {
		expression string
		expected   string
	}{
		{"GPL-3.0", StrongCopyleft},
		{"MIT OR GPL-3.0", Permissive},
		{"MIT AND GPL-3.0", StrongCopyleft},
		{"(MIT OR Apache-2.0) AND LGPL-3.0", WeakCopyleft},
		{"MPL-2.0", WeakCopyleft},
		{"BSD-3-Clause", Permissive},
		{"NOASSERTION", Unknown},
		{"Custom-License", Unknown},
	}
	for _, test := range tests {
		t.Run(test.expression, func(t *testing.T) {
			if actual := Classify(test.expression); actual != test.expected {
				t.Fatalf("Classify(%q) = %s, expected %s", test.expression, actual, test.expected)
			}
		})
	}
}

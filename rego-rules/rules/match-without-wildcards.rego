package policy_linter.rules.match_without_wildcards

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "match-without-wildcards",
	"title": "Match Without Wildcards",
	"category": "BestPractices",
	"severity": "Warning",
}

# Only the case-insensitive variants are reported: match/notMatch are case-sensitive and have no
# exact-match counterpart to suggest.
exact_match_operator := {"matchinsensitively": "equals", "notmatchinsensitively": "notEquals"}

# The pattern characters a match operand can hold. Without any of them the pattern matches exactly
# one string, case-insensitively, which is what equals/notEquals say directly. The pattern is the
# operand as the linter stringifies it, which is also what the message quotes.
pattern_characters := ["#", "?", "."]

findings contains finding if {
	some leaf in tree.of_kind("LeafCondition")
	operator := tree.operator(leaf)
	replacement := exact_match_operator[lower(operator.name)]

	operator.hasLiteralValue
	every character in pattern_characters {
		not contains(operator.stringValue, character)
	}

	finding := report.finding(
		rule,
		operator,
		sprintf(
			"The condition uses the '%s' operator with value '%s' which contains none of '#', '?', or '.'. Use '%s' for exact matching.",
			[operator.name, operator.stringValue, replacement],
		),
	)
}

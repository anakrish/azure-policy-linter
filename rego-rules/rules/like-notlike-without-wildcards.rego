package policy_linter.rules.like_notlike_without_wildcards

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "like-notlike-without-wildcards",
	"title": "like/notLike Without Wildcards",
	"category": "BestPractices",
	"severity": "Warning",
}

exact_match_operator := {"like": "equals", "notlike": "notEquals"}

# Without a '*' the pattern matches exactly one string, which is what equals/notEquals say directly.
# The pattern is the operand as the linter stringifies it, which is also what the message quotes.
findings contains finding if {
	some leaf in tree.of_kind("LeafCondition")
	operator := tree.operator(leaf)
	replacement := exact_match_operator[lower(operator.name)]

	operator.hasLiteralValue
	not contains(operator.stringValue, "*")

	finding := report.finding(
		rule,
		operator,
		sprintf(
			"The condition uses the '%s' operator with value '%s' which contains no wildcard (*). Without a wildcard it behaves identically to '%s'; use '%s' to express exact-match intent.",
			[operator.name, operator.stringValue, replacement, replacement],
		),
	)
}

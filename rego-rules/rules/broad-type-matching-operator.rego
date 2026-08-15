package policy_linter.rules.broad_type_matching_operator

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "broad-type-matching-operator",
	"title": "Broad Type Matching Operator",
	"category": "BestPractices",
	"severity": "Warning",
}

# Operators that match a family of strings rather than a named resource type.
broad_operators := {"like", "match", "matchinsensitively", "contains"}

findings contains finding if {
	some leaf in tree.of_kind("LeafCondition")
	tree.is_field_condition(leaf, "type")

	operator := tree.operator(leaf)
	lower(operator.name) in broad_operators

	finding := report.finding(
		rule,
		operator,
		sprintf(
			"The 'type' field is compared with the broad '%s' operator, which can match resource types you did not intend to target. Use 'equals' or 'in' to target resource types explicitly.",
			[operator.name],
		),
	)
}

package policy_linter.rules.simplify_multiple_notequals_to_notin

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "simplify-multiple-notequals-to-notin",
	"title": "Simplify Multiple NotEquals to NotIn",
	"category": "BestPractices",
	"severity": "Informational",
}

# Several 'notEquals' on the same field inside an 'allOf' is the long form of a single 'notIn'. The
# group is reported once, at its first condition.
findings contains finding if {
	some quantifier in tree.of_kind("Quantifier")
	quantifier.quantifier == "allOf"
	count(quantifier.conditionIds) >= 2

	candidates := [condition |
		some condition in tree.conditions(quantifier)
		is_not_equals_on_literal_field(condition)
	]

	some position, condition in candidates
	field_name := tree.field(condition).value
	not repeats_earlier_field(candidates, position, field_name)

	conditions_on_field := count([other |
		some other in candidates
		lower(tree.field(other).value) == lower(field_name)
	])
	conditions_on_field >= 2

	finding := report.finding(
		rule,
		condition,
		sprintf(
			"The 'allOf' contains %d 'notEquals' conditions on field '%s' that can be simplified to a single 'notIn' condition.",
			[conditions_on_field, field_name],
		),
	)
}

is_not_equals_on_literal_field(condition) if {
	condition.kind == "LeafCondition"
	tree.field(condition).hasLiteralValue
	lower(tree.operator(condition).name) == "notequals"
}

repeats_earlier_field(candidates, position, field_name) if {
	some earlier, other in candidates
	earlier < position
	lower(tree.field(other).value) == lower(field_name)
}

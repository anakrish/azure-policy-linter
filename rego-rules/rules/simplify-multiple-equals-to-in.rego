package policy_linter.rules.simplify_multiple_equals_to_in

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "simplify-multiple-equals-to-in",
	"title": "Simplify Multiple Equals to In",
	"category": "BestPractices",
	"severity": "Informational",
}

# Several 'equals' on the same field inside an 'anyOf' is the long form of a single 'in'. The group
# is reported once, at its first condition.
findings contains finding if {
	some quantifier in tree.of_kind("Quantifier")
	quantifier.quantifier == "anyOf"
	count(quantifier.conditionIds) >= 2

	candidates := [condition |
		some condition in tree.conditions(quantifier)
		is_equals_on_literal_field(condition)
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
			"The 'anyOf' contains %d 'equals' conditions on field '%s' that can be simplified to a single 'in' condition.",
			[conditions_on_field, field_name],
		),
	)
}

is_equals_on_literal_field(condition) if {
	condition.kind == "LeafCondition"
	tree.field(condition).hasLiteralValue
	lower(tree.operator(condition).name) == "equals"
}

repeats_earlier_field(candidates, position, field_name) if {
	some earlier, other in candidates
	earlier < position
	lower(tree.field(other).value) == lower(field_name)
}

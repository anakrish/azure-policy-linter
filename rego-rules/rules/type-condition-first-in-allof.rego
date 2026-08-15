package policy_linter.rules.type_condition_first_in_allof

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "type-condition-first-in-allof",
	"title": "Type Condition First in allOf",
	"category": "BestPractices",
	"severity": "Informational",
}

# Report the first misplaced type condition only: once the reader is told to move it up, the rest of
# the allOf reads the way the convention intends.
findings contains finding if {
	some quantifier in tree.of_kind("Quantifier")
	quantifier.quantifier == "allOf"
	conditions := tree.conditions(quantifier)
	count(conditions) >= 2
	not is_type_condition(conditions[0])

	index := min([position | some position, condition in conditions; is_type_condition(condition)])

	finding := report.finding(
		rule,
		conditions[index],
		sprintf(
			"The type condition at index %d should be moved to the first position in the allOf for readability, so that readers immediately see which resource type the policy targets.",
			[index],
		),
	)
}

is_type_condition(condition) if {
	condition.kind == "LeafCondition"
	tree.is_field_condition(condition, "type")
}

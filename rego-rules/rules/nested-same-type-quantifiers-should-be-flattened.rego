package policy_linter.rules.nested_same_type_quantifiers_should_be_flattened

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "nested-same-type-quantifiers-should-be-flattened",
	"title": "Nested Same-Type Quantifiers Should Be Flattened",
	"category": "BestPractices",
	"severity": "Informational",
}

# Both quantifiers must hold more than one condition: flattening a nested quantifier is only a
# simplification when its conditions merge into existing siblings.
findings contains finding if {
	some parent in tree.of_kind("Quantifier")
	parent.quantifier in {"allOf", "anyOf"}
	count(parent.conditionIds) >= 2

	some nested in tree.conditions(parent)
	nested.quantifier == parent.quantifier
	count(nested.conditionIds) >= 2

	finding := report.finding(
		rule,
		nested,
		sprintf("This '%s' quantifier is nested inside a parent '%s' and can be flattened into it.", [nested.quantifier, parent.quantifier]),
	)
}

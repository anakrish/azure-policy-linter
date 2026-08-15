package policy_linter.rules.effect_parameter_missing_allowed_values

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "effect-parameter-missing-allowed-values",
	"title": "Effect Parameter Missing Allowed Values",
	"category": "BestPractices",
	"severity": "Warning",
}

findings contains finding if {
	effect_parameter := tree.simple_parameter(tree.effect)
	not constrains_allowed_values(effect_parameter.parameter)

	finding := report.finding(
		rule,
		tree.effect,
		sprintf(
			"The effect parameter '%s' does not constrain its allowedValues, so any value can be assigned. Add an allowedValues array to restrict the effect to a known set of values (e.g. ['Audit', 'Deny', 'Disabled']).",
			[effect_parameter.name],
		),
	)
}

constrains_allowed_values(parameter) if {
	is_array(parameter.allowedValues)
	count(parameter.allowedValues) > 0
}

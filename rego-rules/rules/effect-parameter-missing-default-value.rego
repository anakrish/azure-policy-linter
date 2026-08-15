package policy_linter.rules.effect_parameter_missing_default_value

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "effect-parameter-missing-default-value",
	"title": "Effect Parameter Missing Default Value",
	"category": "BestPractices",
	"severity": "Warning",
}

findings contains finding if {
	effect_parameter := tree.simple_parameter(tree.effect)
	effect_parameter.parameter.defaultValue == null

	finding := report.finding(
		rule,
		tree.effect,
		sprintf(
			"The effect parameter '%s' does not define a defaultValue, so the effect must be set on every assignment. Add a defaultValue so the policy behaves predictably when the parameter is not set.",
			[effect_parameter.name],
		),
	)
}

package policy_linter.rules.risky_effect_parameter_default_value

import data.policy_linter.lib.effects
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "risky-effect-parameter-default-value",
	"title": "Risky Effect Parameter Default Value",
	"category": "BestPractices",
	"severity": "Warning",
}

# The default is what an assignment that sets nothing gets, so an enforcement default enforces by
# accident rather than by decision.
findings contains finding if {
	effect_parameter := tree.simple_parameter(tree.effect)
	default_value := effect_parameter.parameter.defaultValue
	is_string(default_value)
	lower(default_value) in effects.enforcement

	finding := report.finding(
		rule,
		tree.effect,
		sprintf(
			"The policy effect is parameterized, but the referenced parameter '%s' defaults to an enforcement effect '%s'. This increases the risk of accidentally assigning the policy with an enforcement effect. Consider setting the parameter default value to '%s'.",
			[effect_parameter.name, default_value, effects.audit_counterpart(default_value)],
		),
	)
}

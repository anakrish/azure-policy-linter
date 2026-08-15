package policy_linter.rules.hard_coded_policy_enforcement_effect

import data.policy_linter.lib.effects
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "hard-coded-policy-enforcement-effect",
	"title": "Hard-Coded Policy Enforcement Effect",
	"category": "BestPractices",
	"severity": "Warning",
}

# A hard-coded enforcement effect leaves an assignment no way to roll the policy out in audit first.
findings contains finding if {
	tree.effect.hasLiteralValue
	is_string(tree.effect.value)
	lower(tree.effect.value) in effects.enforcement

	counterpart := effects.audit_counterpart(tree.effect.value)

	finding := report.finding(
		rule,
		tree.effect,
		sprintf(
			"The policy effect '%s' is hard-coded, so assignments cannot select a non-enforcement effect. Add a string 'effect' parameter with defaultValue '%s' and allowedValues containing '%s', then set the policy effect to \"[parameters('effect')]\".",
			[tree.effect.value, counterpart, concat("', '", [counterpart, tree.effect.value, "disabled"])],
		),
	)
}

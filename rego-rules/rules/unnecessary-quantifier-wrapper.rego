package policy_linter.rules.unnecessary_quantifier_wrapper

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "unnecessary-quantifier-wrapper",
	"title": "Unnecessary Quantifier Wrapper",
	"category": "BestPractices",
	"severity": "Informational",
}

# A quantifier over a single condition adds nothing: the condition can take its place.
findings contains finding if {
	some quantifier in tree.of_kind("Quantifier")
	quantifier.quantifier in {"allOf", "anyOf"}
	count(quantifier.conditionIds) == 1

	finding := report.finding(
		rule,
		quantifier,
		sprintf("The '%s' contains a single expression and can be removed. Use the inner expression directly.", [quantifier.quantifier]),
	)
}

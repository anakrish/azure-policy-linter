package policy_linter.rules.all_parameter_references_must_resolve

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "all-parameter-references-must-resolve",
	"title": "All Parameter References Must Resolve",
	"category": "BestPractices",
	"severity": "Error",
}

# An unresolved reference names no parameter yet, so there is nothing to look up.
findings contains finding if {
	some reference in tree.of_kind("Reference")
	reference.referenceKind == "PolicyParameterName"
	reference.isResolved
	reference.identifier != ""

	not tree.parameters[lower(reference.identifier)]

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"The parameter '%s' is referenced but is not declared in the policy's 'parameters' block, so the reference cannot resolve.",
			[reference.identifier],
		),
	)
}

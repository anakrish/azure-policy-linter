package policy_linter.rules.request_context_identity_is_enforcement_only

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "request-context-identity-is-enforcement-only",
	"title": "Request Context Identity Is Enforcement Only",
	"category": "BestPractices",
	"severity": "Warning",
}

# The identity is only known while a request is being made, so a compliance scan has nothing to
# evaluate. This is a property of the policy rule as a whole, reported once at the first access.
findings contains finding if {
	accesses := [reference.id |
		some if_condition in tree.of_kind("IfCondition")
		some reference in tree.of_kind("Reference")
		tree.within(if_condition, reference)
		accesses_identity(reference)
	]
	count(accesses) > 0

	finding := report.finding(
		rule,
		tree.node(min(accesses)),
		"The policy rule uses the 'requestContext().identity' function. Compliance scans produce no compliance data for the policy. The policy only performs enforcement actions based on its effect.",
	)
}

accesses_identity(reference) if {
	reference.referenceKind == "RequestContextProperty"
	lower(reference.propertySelectionPath.path[0]) == "identity"
}

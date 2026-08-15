package policy_linter.rules.unguarded_request_context_identity_access

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "unguarded-request-context-identity-access",
	"title": "Unguarded Request Context Identity Access",
	"category": "BestPractices",
	"severity": "Warning",
}

# An unresolved path depends on another reference, so its segments aren't known yet; a path that
# stops at 'identity' selects the identity object itself, which is always there. Neither is a finding.
findings contains finding if {
	some reference in tree.of_kind("Reference")
	reference.referenceKind == "RequestContextProperty"

	selection := reference.propertySelectionPath
	selection.isResolved
	count(selection.path) >= 2
	lower(selection.path[0]) == "identity"

	sub_property_path := concat(".", array.slice(selection.path, 1, count(selection.path)))

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"A property beneath 'requestContext().identity' is selected directly (sub-property path: '%s'). If that path is absent from the auth token the expression fails at evaluation, which makes the policy an implicit deny. Use 'tryGet' to select it safely.",
			[sub_property_path],
		),
	)
}

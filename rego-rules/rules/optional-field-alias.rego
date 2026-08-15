package policy_linter.rules.optional_field_alias

import data.policy_linter.lib.aliases
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "optional-field-alias",
	"title": "Optional Field Alias",
	"category": "ResourceFields",
	"severity": "Informational",
}

# An optional property may simply be absent from a request, in which case a condition on it doesn't
# evaluate the way an author reading the alias name expects.
findings contains finding if {
	some reference in tree.alias_references
	count(reference.resourcePropertyMetadata) > 0

	api_versions := aliases.ordered({version |
		some group in reference.resourcePropertyMetadata
		group.exists
		not group.isRequired
		not group.isConditional
		not group.isReadonly
		some version in group.apiVersions
	})
	count(api_versions) > 0

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"The field alias: '%s' maps to a property that is not marked as required in some API versions of resource type: '%s'. API versions: '%s'",
			[reference.identifier, reference.resourcePropertyMetadata[0].resourceType, concat(", ", api_versions)],
		),
	)
}

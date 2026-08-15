package policy_linter.rules.read_only_field_alias

import data.policy_linter.lib.aliases
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "read-only-field-alias",
	"title": "Read-Only Field Alias",
	"category": "ResourceFields",
	"severity": "Warning",
}

# A read-only property is set by the resource provider, so a policy can audit it but never make a
# request satisfy it.
findings contains finding if {
	some reference in tree.alias_references
	count(reference.resourcePropertyMetadata) > 0

	api_versions := aliases.ordered({version |
		some group in reference.resourcePropertyMetadata
		group.exists
		group.isReadonly
		some version in group.apiVersions
	})
	count(api_versions) > 0

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"The field alias: '%s' maps to a property that is marked as read-only in one or more API versions of resource type: '%s'. API versions: '%s'",
			[reference.identifier, reference.resourcePropertyMetadata[0].resourceType, concat(", ", api_versions)],
		),
	)
}

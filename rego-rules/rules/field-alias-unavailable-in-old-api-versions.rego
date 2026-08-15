package policy_linter.rules.field_alias_unavailable_in_old_api_versions

import data.policy_linter.lib.aliases
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "field-alias-unavailable-in-old-api-versions",
	"title": "Field Alias Unavailable In Old API Versions",
	"category": "ResourceFields",
	"severity": "Warning",
}

# The property exists in the newest API version but not in every older one, so a resource created
# against an older version has nothing for the condition to read.
findings contains finding if {
	some reference in tree.alias_references

	aliases.newest_group(reference).exists

	api_versions := aliases.ordered({version |
		some group in reference.resourcePropertyMetadata
		not group.exists
		some version in group.apiVersions
	})
	count(api_versions) > 0

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"The field alias: '%s' maps to a property path that doesn't exist in one or more old API versions of resource type: '%s'. API versions: '%s'",
			[reference.identifier, reference.resourcePropertyMetadata[0].resourceType, concat(", ", api_versions)],
		),
	)
}

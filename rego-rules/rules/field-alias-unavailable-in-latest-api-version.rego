package policy_linter.rules.field_alias_unavailable_in_latest_api_version

import data.policy_linter.lib.aliases
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "field-alias-unavailable-in-latest-api-version",
	"title": "Field Alias Unavailable In Latest API Version",
	"category": "ResourceFields",
	"severity": "Error",
}

# The property is gone from the newest API version but exists in an older one: the alias is
# deprecated. An alias that exists in no API version at all is a different problem.
findings contains finding if {
	some reference in tree.alias_references

	newest_group := aliases.newest_group(reference)
	not newest_group.exists

	some group in reference.resourcePropertyMetadata
	group.exists

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"The field alias: '%s' is referring to a property that doesn't exist in the latest API version (%s) of resource type: '%s'. The policy might not work as intended.",
			[reference.identifier, aliases.newest(newest_group), newest_group.resourceType],
		),
	)
}

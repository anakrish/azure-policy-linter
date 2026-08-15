package policy_linter.rules.conditional_field_alias

import data.policy_linter.lib.aliases
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "conditional-field-alias",
	"title": "Conditional Field Alias",
	"category": "ResourceFields",
	"severity": "Warning",
}

# A conditional property is only present when the resource is shaped a certain way, so a condition on
# it silently evaluates against a missing property the rest of the time.
findings contains finding if {
	some reference in tree.alias_references

	conditional := [group |
		some group in reference.resourcePropertyMetadata
		group.exists
		group.isConditional
	]
	count(conditional) > 0

	api_versions := aliases.ordered({version |
		some group in conditional
		some version in group.apiVersions
	})

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"The field alias: '%s' maps to a property path that only exists in the resource type: '%s' if some conditions are met. In all other cases, the property might be missing. Affected API versions: '%s'",
			[reference.identifier, conditional[0].resourceType, concat(", ", api_versions)],
		),
	)
}

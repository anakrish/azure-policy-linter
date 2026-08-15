package policy_linter.rules.deeply_nested_field_alias

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "deeply-nested-field-alias",
	"title": "Deeply Nested Field Alias",
	"category": "ResourceFields",
	"severity": "Warning",
}

# Up to two 'properties' bodies is an embedded child resource; deeper than that the path has usually
# crossed into a referenced resource that the evaluated request doesn't carry.
max_embedded_nesting_depth := 2

findings contains finding if {
	some reference in tree.alias_references

	default_path := reference.resourcePropertyMetadata[0].aliasDefaultPath
	is_string(default_path)
	default_path != ""

	depth := count([segment |
		some segment in split(default_path, ".")
		lower(segment) == "properties"
	])
	depth > max_embedded_nesting_depth

	finding := report.finding(
		rule,
		reference,
		sprintf(
			"The field alias: '%s' resolves to a property path nested %d levels deep. Deeply nested paths often cross into a referenced resource, so the targeted property may not exist on the evaluated resource. Verify it against the resource provider's REST API documentation.",
			[reference.identifier, depth],
		),
	)
}

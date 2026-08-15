package policy_linter.rules.equality_check_on_numeric_field

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "equality-check-on-numeric-field",
	"title": "Equality Check on Numeric Field",
	"category": "ResourceFields",
	"severity": "Informational",
}

numeric_property_types := {"integer", "number"}

# equals/notEquals compare the string forms of their operands, which is not what a numeric property
# needs.
findings contains finding if {
	some leaf in tree.of_kind("LeafCondition")

	operator := tree.operator(leaf)
	lower(operator.name) in {"equals", "notequals"}
	operator.hasLiteralValue

	reference := tree.field_reference(leaf)
	reference.isResolvedFieldReference
	tree.is_field_alias(reference.identifier)

	some group in reference.resourcePropertyMetadata
	group.exists
	lower(group.type) in numeric_property_types

	finding := report.finding(
		rule,
		operator,
		sprintf(
			"The field alias: '%s' maps to a numeric property, but the '%s' condition compares that property directly against a JSON value. The operator coerces both operands to string, so numerically equal values whose string forms differ (for example '5.0' versus '5') can compare as unequal. Test the policy, or use a 'value' expression for type-accurate equality.",
			[reference.identifier, operator.name],
		),
	)
}

package policy_linter.rules.policy_rule_references_multiple_resource_types

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "policy-rule-references-multiple-resource-types",
	"title": "Policy Rule References Multiple Resource Types",
	"category": "BestPractices",
	"severity": "Informational",
}

# Targeting several related types is a valid pattern, so this reports the fact rather than a fault.
findings contains finding if {
	some if_condition in tree.of_kind("IfCondition")

	resource_types := distinct_ignoring_case(referenced_resource_types(if_condition))
	count(resource_types) > 1

	finding := report.finding(
		rule,
		if_condition,
		sprintf(
			"The policy rule references multiple resource types: %s. Targeting several related types is a valid pattern; if this is unintended, target a single type and group policies with an initiative.",
			[concat(", ", resource_types)],
		),
	)
}

# Resource types the condition names, in the order the policy mentions them: those a field alias
# resolves to, and those a 'type' condition names outright.
referenced_resource_types(if_condition) := [resource_type |
	some node in input.nodes
	tree.within(if_condition, node)
	some resource_type in node_resource_types(node)
]

node_resource_types(reference) := resource_types if {
	reference.kind == "Reference"
	reference.isResolvedFieldReference
	resource_types := [group.resourceType | some group in reference.resourcePropertyMetadata]
}

node_resource_types(leaf) := resource_types if {
	leaf.kind == "LeafCondition"
	tree.is_field_condition(leaf, "type")
	resource_types := [resource_type |
		some value in selected_type_values(leaf)
		resource_type := as_resource_type(value)
	]
}

# An 'equals' names one type and an 'in' names several. A parameterized operand names none: there is
# no literal to read. An odd number of enclosing 'not' quantifiers excludes the types instead of
# selecting them.
selected_type_values(leaf) := values if {
	operator := tree.operator(leaf)
	operator.hasLiteralValue
	tree.negations(leaf) % 2 == 0
	values := operand_values(operator)
}

operand_values(operator) := operator.value if {
	lower(operator.name) == "in"
	is_array(operator.value)
}

operand_values(operator) := [operator.value] if lower(operator.name) == "equals"

# Resource types read "Microsoft.Provider/resourceType[/childType...]".
as_resource_type(value) := value if {
	is_string(value)
	segments := split(value, "/")
	count(segments) >= 2
	contains(segments[0], ".")
}

distinct_ignoring_case(values) := [value |
	some position, value in values
	not repeats_earlier(values, position, value)
]

repeats_earlier(values, position, value) if {
	some earlier, other in values
	earlier < position
	lower(other) == lower(value)
}

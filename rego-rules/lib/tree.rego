# Accessors over the projected policy expression tree.
#
# The linter hands Rego the same expressions its C# rules see: a flat array of nodes in policy visit
# order, where a node's `id` is its index in the array and links between nodes (`operatorId`,
# `conditionIds`, ...) are ids. Everything here is a lookup over that array.
package policy_linter.lib.tree

# Every node of a given kind, in policy visit order.
of_kind(kind) := [candidate | some candidate in input.nodes; candidate.kind == kind]

# The node a link points at. Undefined when the link is absent.
node(id) := input.nodes[id]

# The property holding a leaf condition's operator name and comparison value.
operator(leaf) := node(leaf.operatorId)

# The 'field' property of a field condition.
field(leaf) := node(leaf.fieldId)

# The reference parsed out of a field condition's accessor, e.g. the alias in { "field": "<alias>" }.
field_reference(leaf) := node(field(leaf).fieldReferenceId)

# The 'value' property of a value condition.
value(leaf) := node(leaf.valueId)

# The child conditions of a quantifier, in policy order.
conditions(quantifier) := [node(id) | some id in quantifier.conditionIds]

# The policy's 'then.effect' property.
effect := node(then.effectId) if some then in of_kind("ThenExpression")

# The policy's declared parameters, keyed by lower-cased name: the engine's parameter dictionary is
# case-insensitive, so every parameter lookup goes through this object.
parameters := {lower(parameter.name): parameter | some parameter in of_kind("Parameter")}

# Whether a leaf condition addresses the named field, e.g. tree.is_field_condition(leaf, "type").
is_field_condition(leaf, name) if lower(field_reference(leaf).identifier) == lower(name)

# A field alias addresses a property of the evaluated resource; a plain field ("type", "tags.x")
# doesn't. Mirrors FieldPathHelper.IsFieldAlias.
is_field_alias(identifier) if {
	not startswith(lower(identifier), "tags")
	count([segment | some segment in split(identifier, "/"); segment != ""]) > 1
}

# References to a resolved field alias - what every alias rule iterates.
alias_references := [reference |
	some reference in of_kind("Reference")
	reference.isResolvedFieldReference
	is_field_alias(reference.identifier)
]

# The property is a bare "[parameters('name')]" reference to a declared String parameter - the shape
# Property.HasSimpleParameterizedValue recognizes. Findings quote the name as the expression spells
# it, so the referenced name is returned alongside the parameter it resolves to.
simple_parameter(property) := {"name": expression.parameterName, "parameter": parameter} if {
	count(property.languageExpressionIds) == 1
	expression := node(property.languageExpressionIds[0])
	is_string(expression.parameterName)
	parameter := parameters[lower(expression.parameterName)]
	lower(parameter.type) == "string"
}

# The number of enclosing 'not' quantifiers. An odd count inverts what the condition selects.
negations(expression) := count([segment | some segment in expression.pathSegments; lower(segment) == "not"])

# Whether a node sits inside a subtree. Every node's path is its parent's path plus its own segment,
# so a prefix match is containment.
within(root, descendant) if startswith(descendant.path, root.path)

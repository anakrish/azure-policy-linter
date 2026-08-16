# Accessors over the projected policy expression tree.
#
# The linter hands Rego the same expressions its C# rules see: a flat array of nodes in policy visit
# order, where a node's `id` is its index in the array and links between nodes (`operatorId`,
# `conditionIds`, ...) are ids. Everything here is a lookup over that array.
package policy_linter.lib.tree

# Every node of a given kind, in policy visit order. The projection indexes the node ids by kind, so
# this is a lookup rather than a scan.
of_kind(kind) := [input.nodes[id] | some id in object.get(input.nodesByKind, kind, [])]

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

# References to a resolved field alias - what every alias rule iterates. Whether an identifier is an
# alias rather than a plain field ("type", "tags.x") is the linter's answer, not one recomputed here.
alias_references := [reference |
	some reference in of_kind("Reference")
	reference.isResolvedFieldReference
	reference.isFieldAlias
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

# A subtree: the node and everything the linter visits from it, in policy visit order. Ids are
# assigned in visit order, so a subtree is a contiguous id range - the Rego equivalent of visiting an
# expression with a C# rule's visitor.
subtree(root) := [input.nodes[id] | some id in numbers.range(root.id, root.lastDescendantId)]

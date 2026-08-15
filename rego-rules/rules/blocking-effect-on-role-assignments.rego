package policy_linter.rules.blocking_effect_on_role_assignments

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "blocking-effect-on-role-assignments",
	"title": "Blocking Effect on Role Assignments",
	"category": "BestPractices",
	"severity": "Warning",
}

# Creating a role assignment, or activating one through Privileged Identity Management, is how access
# is granted under a scope. A policy that blocks it can leave nobody able to recover access.
lockout_types := {
	"microsoft.authorization/roleassignments",
	"microsoft.authorization/roleassignmentschedulerequests",
}

# Of the enforcement effects, only 'deny' blocks the request outright.
blocking_effects := {"deny"}

negated_operators := {"notequals", "notin", "notlike"}

findings contains finding if {
	effect := blocking_effect

	some leaf in tree.of_kind("LeafCondition")
	targets_lockout_type(leaf)

	finding := report.finding(
		rule,
		tree.effect,
		sprintf(
			"The '%s' effect blocks role assignment creation or PIM activation, which can lock administrators out of the policy scope. Ensure a standing recovery path at a parent scope that does not require creating a new role assignment.",
			[effect],
		),
	)
}

blocking_effect := tree.effect.value if {
	tree.effect.hasLiteralValue
	is_string(tree.effect.value)
	lower(tree.effect.value) in blocking_effects
}

# Without an allow-list the parameter is unconstrained, so an assignment can supply a blocking effect
# whatever the default says.
blocking_effect := "deny" if {
	tree.simple_parameter(tree.effect).parameter.allowedValues == null
}

blocking_effect := blocking[0] if {
	allowed_values := tree.simple_parameter(tree.effect).parameter.allowedValues
	is_array(allowed_values)

	blocking := [value |
		some value in allowed_values
		is_string(value)
		lower(value) in blocking_effects
	]
	count(blocking) > 0
}

# Both an enclosing 'not' quantifier and a negated operator invert the condition. An odd number of
# them together means the type is excluded rather than selected, which is not this rule's concern.
targets_lockout_type(leaf) if {
	tree.is_field_condition(leaf, "type")

	operator := tree.operator(leaf)
	operator.hasLiteralValue

	negations := tree.negations(leaf) + operator_negations(operator)
	negations % 2 == 0

	selects_lockout_type(operator)
}

operator_negations(operator) := 1 if lower(operator.name) in negated_operators

operator_negations(operator) := 0 if not lower(operator.name) in negated_operators

selects_lockout_type(operator) if {
	lower(operator.name) in {"equals", "notequals"}
	is_string(operator.value)
	lower(operator.value) in lockout_types
}

selects_lockout_type(operator) if {
	lower(operator.name) in {"in", "notin"}
	is_array(operator.value)
	some value in operator.value
	is_string(value)
	lower(value) in lockout_types
}

selects_lockout_type(operator) if {
	lower(operator.name) in {"like", "notlike"}
	is_string(operator.value)
	like_matches_lockout_type(operator.value)
}

# 'like' takes a single '*': the text before it must prefix the type and the text after it must
# suffix the type.
like_matches_lockout_type(pattern) if {
	not contains(pattern, "*")
	lower(pattern) in lockout_types
}

like_matches_lockout_type(pattern) if {
	wildcard := indexof(pattern, "*")
	wildcard >= 0
	prefix := lower(substring(pattern, 0, wildcard))
	suffix := lower(substring(pattern, wildcard + 1, -1))

	some target in lockout_types
	startswith(target, prefix)
	endswith(target, suffix)
	count(target) >= count(prefix) + count(suffix)
}

package policy_linter.rules.tryget_use_with_null_coercing_operator

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "tryget-use-with-null-coercing-operator",
	"title": "tryGet Use with Null-Coercing Operator",
	"category": "BestPractices",
	"severity": "Informational",
}

# Operators that turn a null operand into an empty string instead of failing, which hides the
# difference between a missing property and an empty one.
null_coercing_operators := {
	"equals",
	"notequals",
	"in",
	"notin",
	"like",
	"notlike",
	"contains",
	"notcontains",
	"match",
	"notmatch",
	"matchinsensitively",
	"notmatchinsensitively",
}

findings contains finding if {
	some leaf in tree.of_kind("LeafCondition")
	lower(tree.operator(leaf).name) in null_coercing_operators

	value := tree.value(leaf)
	expression := whole_value_expression(value)
	is_tryget(expression)

	finding := report.finding(
		rule,
		value,
		sprintf(
			"The value condition compares the 'tryGet' expression '%s' with '%s'. When 'tryGet' returns null, the operator coerces it to an empty string before evaluating the condition.",
			[expression.expression, tree.operator(leaf).name],
		),
	)
}

is_tryget(expression) if {
	is_string(expression.functionName)
	lower(expression.functionName) == "tryget"
}

# The expression has to be the whole value: "[tryGet(...)]" returns null, but "[concat(tryGet(...))]"
# is a different expression whose own semantics decide what a null does.
whole_value_expression(property) := expression if {
	is_string(property.value)
	count(property.languageExpressionIds) == 1
	expression := tree.node(property.languageExpressionIds[0])
	expression.expression == property.value
}

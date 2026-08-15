package policy_linter.rules.unguarded_tryget_operator_value

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "unguarded-tryget-operator-value",
	"title": "Unguarded tryGet Operator Value",
	"category": "BestPractices",
	"severity": "Error",
}

# Policy evaluation fails when an operator value evaluates to null, which is exactly what 'tryGet'
# returns for a missing property.
findings contains finding if {
	some leaf in tree.of_kind("LeafCondition")
	operator := tree.operator(leaf)

	is_string(operator.value)
	count(operator.languageExpressionIds) == 1
	expression := tree.node(operator.languageExpressionIds[0])
	expression.expression == operator.value
	is_string(expression.functionName)
	lower(expression.functionName) == "tryget"

	finding := report.finding(
		rule,
		operator,
		sprintf(
			"The '%s' operator's value is a 'tryGet(...)' expression, which returns null when the property is missing. Policy evaluation fails when an operator value evaluates to null. Wrap the expression in 'coalesce(..., <fallback>)' so the value is never null.",
			[operator.name],
		),
	)
}

package policy_linter.rules.parameter_missing_display_name

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "parameter-missing-display-name",
	"title": "Parameter Missing Display Name",
	"category": "BestPractices",
	"severity": "Informational",
}

findings contains finding if {
	some parameter in tree.of_kind("Parameter")
	has_no_display_name(parameter)

	finding := report.finding(
		rule,
		parameter,
		sprintf(
			"The parameter '%s' has no 'metadata.displayName'. Without one, whoever assigns the policy sees the raw parameter name instead of a friendly label. Add a 'metadata.displayName'.",
			[parameter.name],
		),
	)
}

has_no_display_name(parameter) if count(display_names(parameter)) == 0

has_no_display_name(parameter) if {
	some display_name in display_names(parameter)
	is_string(display_name)
	trim_space(display_name) == ""
}

# The parameter metadata bag isn't modeled, so the display name is looked up the way the C# rule does:
# case-insensitively, and only on an object. A value that isn't a string is left to whoever wrote it.
display_names(parameter) := [value |
	is_object(parameter.metadata)
	some name, value in parameter.metadata
	lower(name) == "displayname"
]

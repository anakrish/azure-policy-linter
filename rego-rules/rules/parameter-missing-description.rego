package policy_linter.rules.parameter_missing_description

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "parameter-missing-description",
	"title": "Parameter Missing Description",
	"category": "BestPractices",
	"severity": "Informational",
}

findings contains finding if {
	some parameter in tree.of_kind("Parameter")
	has_no_description(parameter)

	finding := report.finding(
		rule,
		parameter,
		sprintf(
			"The parameter '%s' has no 'metadata.description'. Without one, whoever assigns the policy gets no guidance on the parameter's purpose or acceptable values. Add a 'metadata.description'.",
			[parameter.name],
		),
	)
}

has_no_description(parameter) if count(descriptions(parameter)) == 0

has_no_description(parameter) if {
	some description in descriptions(parameter)
	is_string(description)
	trim_space(description) == ""
}

# The parameter metadata bag isn't modeled, so the description is looked up the way the C# rule does:
# case-insensitively, and only on an object. A value that isn't a string is left to whoever wrote it.
descriptions(parameter) := [value |
	is_object(parameter.metadata)
	some name, value in parameter.metadata
	lower(name) == "description"
]

package policy_linter.rules.ordering_operator_on_incompatible_field_type

import data.policy_linter.lib.aliases
import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "ordering-operator-on-incompatible-field-type",
	"title": "Ordering Operator on Incompatible Field Type",
	"category": "ResourceFields",
	"severity": "Error",
}

ordering_operators := {"greater", "greaterorequals", "less", "lessorequals"}

numeric_types := {"integer", "number"}

# Azure Policy throws when an ordering comparison gets operands of different condition types, and a
# policy that throws implicitly denies the request.
findings contains finding if {
	some leaf in tree.of_kind("LeafCondition")

	operator := tree.operator(leaf)
	lower(operator.name) in ordering_operators
	operator.hasLiteralValue

	reference := tree.field_reference(leaf)
	reference.isResolvedFieldReference

	group := aliases.newest_group(reference)
	group.exists
	is_known_type(group.type)

	condition_type := value_type(operator.value)
	not orderable(group.type, condition_type)

	finding := report.finding(
		rule,
		operator,
		sprintf(
			"The field alias '%s' is of type '%s' in the latest API version and cannot be ordered with the '%s' operator against a value of type '%s'. The comparison throws at evaluation, which fails the policy and implicitly denies the resource.",
			[reference.identifier, field_type_name(group.type), operator.name, condition_type],
		),
	)
}

# A numeric field orders only against a number. Dates are stored as strings, so a string field orders
# against a string or a date. Boolean, object and array fields can't be ordered against anything.
orderable(field_type, condition_type) if {
	lower(field_type) in numeric_types
	condition_type == "number"
}

orderable(field_type, condition_type) if {
	lower(field_type) == "string"
	condition_type in {"string", "date"}
}

# An unresolved, unspecified or 'any' alias type can hold a value of any shape, so the rule has
# nothing to decide and stays silent.
is_known_type(field_type) if {
	field_type != ""
	not lower(field_type) in {"notspecified", "any"}
}

# The condition type a literal comparison value produces. It is also how the failure message names it.
value_type(value) := "number" if is_number(value)

value_type(value) := "date" if {
	is_string(value)
	is_utc_iso8601(value)
}

value_type(value) := "string" if {
	is_string(value)
	not is_utc_iso8601(value)
}

value_type(value) := type_name(value) if {
	not is_number(value)
	not is_string(value)
}

field_type_name(field_type) := "number" if lower(field_type) in numeric_types

field_type_name(field_type) := lower(field_type) if not lower(field_type) in numeric_types

# The universal ISO 8601 forms the policy engine reads as a date: seconds precision with an optional
# fraction and a 'Z', or the round-trip form with a seven digit fraction and a UTC offset.
is_utc_iso8601(value) if {
	regex.match(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{1,7})?Z$`, value)
}

is_utc_iso8601(value) if {
	regex.match(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d\.\d{7}[+-]([01]\d|2[0-3]):[0-5]\d$`, value)
}

# Case-insensitive comparison over lists of values.
#
# The policy engine compares names, effects and resource types without regard to case, so a rule that
# de-duplicates such values has to as well. Doing it here keeps every rule's answer the same one.
package policy_linter.lib.text

# The values with the repeats removed, first spelling kept, in their original order - the
# ordinal-insensitive Distinct the C# rules use.
distinct_ignoring_case(values) := [value |
	some position, value in values
	not repeats_earlier(values, position)
]

# Whether an earlier value in the list is the same value, ignoring case. Values that aren't strings
# have no case to ignore and never repeat.
repeats_earlier(values, position) if {
	is_string(values[position])

	some earlier, other in values
	earlier < position
	is_string(other)
	lower(other) == lower(values[position])
}

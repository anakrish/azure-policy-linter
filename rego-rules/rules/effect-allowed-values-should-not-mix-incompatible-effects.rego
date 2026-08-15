package policy_linter.rules.effect_allowed_values_should_not_mix_incompatible_effects

import data.policy_linter.lib.report
import data.policy_linter.lib.tree

rule := {
	"id": "effect-allowed-values-should-not-mix-incompatible-effects",
	"title": "Effect Allowed Values Should Not Mix Incompatible Effects",
	"category": "BestPractices",
	"severity": "Error",
}

# Effects in the same category share a 'then.details' shape, so an assignment can switch between them
# without the definition changing. 'mutate' and 'addToNetworkGroup' are left out on purpose: they are
# dataplane effects, and dataplane modes are skipped altogether.
details_category := {
	"modify": "ModifyDetails",
	"auditifnotexists": "IfNotExistsDetails",
	"deployifnotexists": "IfNotExistsDetails",
	"denyaction": "ActionDetails",
	"auditaction": "ActionDetails",
	"append": "AppendDetails",
	"manual": "ManualDetails",
}

findings contains finding if {
	is_control_plane_mode

	effect_parameter := tree.simple_parameter(tree.effect)
	allowed_values := effect_parameter.parameter.allowedValues
	is_array(allowed_values)

	conflicting := conflicting_effects(allowed_values)

	finding := report.finding(
		rule,
		tree.effect,
		sprintf(
			"The effect parameter '%s' has allowedValues that combine non-interchangeable effects: %s. Use only effects that are interchangeable with the policy's 'then.details' configuration; 'Disabled' can be combined with any effect.",
			[effect_parameter.name, concat(", ", conflicting)],
		),
	)
}

# 'Manual' compliance can't be swapped for any other effect, so any other known effect conflicts with it.
conflicting_effects(allowed_values) := sorted_ignoring_case(known_effects(allowed_values)) if {
	conflicts_with_manual(allowed_values)
}

# Otherwise the conflict is between effects whose 'then.details' shapes differ.
conflicting_effects(allowed_values) := sorted_ignoring_case(categorized_effects(allowed_values)) if {
	not conflicts_with_manual(allowed_values)
	count({details_category[lower(effect)] | some effect in categorized_effects(allowed_values)}) > 1
}

conflicts_with_manual(allowed_values) if {
	effects := known_effects(allowed_values)
	count(effects) > 1
	some effect in effects
	lower(effect) == "manual"
}

# Allowed values that name an effect with a 'then.details' category, duplicates and all.
categorized_effects(allowed_values) := [effect |
	some effect in allowed_values
	is_string(effect)
	details_category[lower(effect)]
]

# Known effects other than 'Disabled', first spelling wins - the C# rule's case-insensitive Distinct.
# Audit and Deny have no details category of their own but still conflict with 'Manual'.
known_effects(allowed_values) := [effect |
	some position, effect in allowed_values
	is_known_effect(effect)
	not repeats_earlier(allowed_values, position, effect)
]

is_known_effect(effect) if {
	is_string(effect)
	details_category[lower(effect)]
}

is_known_effect(effect) if {
	is_string(effect)
	lower(effect) in {"audit", "deny"}
}

repeats_earlier(values, position, value) if {
	some earlier, other in values
	earlier < position
	is_string(other)
	lower(other) == lower(value)
}

# Sorted the way the C# rule sorts, ignoring case, keeping the original order of values that differ
# only by case.
sorted_ignoring_case(values) := [entry[2] |
	some entry in sort([[upper(value), position, value] | some position, value in values])
]

# Dataplane policies can use effects this rule doesn't know about.
is_control_plane_mode if not mode

is_control_plane_mode if {
	is_string(mode.value)
	lower(mode.value) in {"all", "indexed"}
}

mode := tree.node(properties.modeId) if some properties in tree.of_kind("PolicyDefinitionProperties")

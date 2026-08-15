# API version ordering for the resource metadata a field alias resolves to.
#
# Alias metadata arrives grouped by API version range. The linter passes every API version the
# policy's aliases mention, ordered oldest to newest by the resource metadata catalog's own
# comparison, so rules order and compare versions by rank instead of by string.
package policy_linter.lib.aliases

rank := {version: position | some position, version in input.apiVersionOrder}

# API versions ordered oldest to newest, the form they take in a finding's message.
ordered(versions) := [input.apiVersionOrder[position] |
	some position in sort([rank[version] | some version in versions])
]

# The newest API version a metadata group covers.
newest(group) := input.apiVersionOrder[max([rank[version] | some version in group.apiVersions])]

# The metadata group covering the newest API version. Ties keep the first group.
newest_group(reference) := reference.resourcePropertyMetadata[first] if {
	ranks := {position: rank[newest(group)] | some position, group in reference.resourcePropertyMetadata}
	newest_rank := max([value | some value in ranks])
	first := min([position | some position, value in ranks; value == newest_rank])
}

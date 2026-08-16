# The finding shape the linter maps onto its LinterOutput record.
package policy_linter.lib.report

documentation_url_base := "https://github.com/Azure/azure-policy-linter/blob/main/docs/Rules"

# A finding carries the rule's static metadata plus the source location of the node it reports on.
# Pass the most specific node available: it is what the reader is pointed at. The severity is the
# rule's own; use finding_with_severity when a rule grades what it found.
finding(rule, node, description) := {
	"ruleId": rule.id,
	"title": rule.title,
	"category": rule.category,
	"severity": rule.severity,
	"description": description,
	"path": node.path,
	"lineNumber": node.lineNumber,
	"linePosition": node.linePosition,
	"documentationUrl": sprintf("%s/%s.md", [documentation_url_base, rule.id]),
}

# The same finding reported at a severity the rule decided per finding rather than up front - a rule
# whose severity depends on what it matched. The name must be one of the linter's Severity values;
# the linter rejects a bundle that emits anything else rather than quietly grading it down.
finding_with_severity(rule, node, description, severity) := object.union(
	finding(rule, node, description),
	{"severity": severity},
)

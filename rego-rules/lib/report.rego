# The finding shape the linter maps onto its LinterOutput record.
package policy_linter.lib.report

documentation_url_base := "https://github.com/Azure/azure-policy-linter/blob/main/docs/Rules"

# A finding carries the rule's static metadata plus the source location of the node it reports on.
# Pass the most specific node available: it is what the reader is pointed at.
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

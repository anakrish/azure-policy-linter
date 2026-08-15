# Entry point of the Rego rule bundle. The linter evaluates data.policy_linter.findings.
#
# Each rule owns a package under policy_linter.rules and contributes a `findings` set; this file is
# the only place that knows about all of them, so adding a rule is adding one file.
package policy_linter

findings := union({rule.findings | some rule in data.policy_linter.rules})

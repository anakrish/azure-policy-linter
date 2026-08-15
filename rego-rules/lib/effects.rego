# Policy effect facts shared by the effect rules.
package policy_linter.lib.effects

# Effects that change or block the request instead of only reporting on it.
enforcement := {"deployifnotexists", "append", "modify", "deny", "denyaction"}

# The reporting effect that an enforcement effect should default to.
audit_counterpart(effect) := "auditIfNotExists" if lower(effect) == "deployifnotexists"

audit_counterpart(effect) := "auditAction" if lower(effect) == "denyaction"

audit_counterpart(effect) := "audit" if not lower(effect) in {"deployifnotexists", "denyaction"}

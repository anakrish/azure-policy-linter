# The Rego rule bundle

Every rule the linter ships in C# is also expressed here in Rego. The two are meant to report the
same thing: same rule identifier, title, category, severity, message, and source location. The
bundle is loaded on demand with `--rego-rules`, so nothing here runs unless you ask for it.

```
policylinter policy.json --rego-rules ./rego-rules
```

The CLI evaluates the bundle by running [`regorus`](https://github.com/microsoft/regorus), which it
looks for on `PATH`, in `~/.cargo/bin/regorus`, or at `REGORUS_PATH`. Every `.rego` file under the
directory is loaded, and the query is `data.policy_linter.findings`.

Findings from the Rego bundle are added to the findings the C# rules produce. Running both against
the same policy therefore reports each finding twice - the flag adds rules, it doesn't replace them.

## Layout

| Path | What it holds |
|---|---|
| `main.rego` | `data.policy_linter.findings`, the union of every rule package's findings. |
| `lib/tree.rego` | Accessors over the projected policy expression tree. |
| `lib/report.rego` | The finding shape. |
| `lib/aliases.rego` | API version ordering for resolved field aliases. |
| `lib/effects.rego` | Effect facts shared by the effect rules. |
| `rules/<rule-identifier>.rego` | One rule, in `package policy_linter.rules.<rule_identifier>`. |

A rule package defines its own `rule` metadata object and contributes to a `findings` set. Adding a
rule is adding one file; `main.rego` picks it up without being edited.

## The input document

`RegoPolicyProjection` (`src/PolicyLinter.Core/RegoPolicyProjection.cs`) projects the parsed policy
into the document rules evaluate:

| Field | What it holds |
|---|---|
| `filePath` | The absolute path of the policy being linted, or null. |
| `policy` | The original policy JSON, untouched. |
| `apiVersionOrder` | Every API version the policy's aliases mention, oldest to newest by the resource metadata catalog's own comparison. |
| `nodes` | Every policy expression, in the order the engine visits them. |

Nodes are the same expressions the C# rules are dispatched: `PolicyDefinition`,
`PolicyDefinitionProperties`, `PolicyRule`, `IfCondition`, `ThenExpression`, `Quantifier`,
`LeafCondition`, `Count`, `Property`, `Parameter`, `Reference`, `TemplateLanguageExpression`.

Every node carries `id`, `kind`, `path`, `pathSegments`, `lineNumber`, `linePosition` and
`parentId`. A node's `id` is its index in `nodes`, so following a link is an array lookup -
`tree.node(id)`. Links follow the shape of the typed tree: a `LeafCondition` has `fieldId`,
`valueId`, `countId` and `operatorId`; a `Quantifier` has `quantifier` and an ordered
`conditionIds`; a `ThenExpression` has `effectId`; a `Property` has `name`, `value`,
`hasLiteralValue`, `fieldReferenceId` and `languageExpressionIds`; a `Reference` carries
`referenceKind`, `identifier`, `isResolved`, `isResolvedFieldReference`, `propertySelectionPath`
and `resourcePropertyMetadata`.

Anything the linter already resolved is projected rather than recomputed: alias metadata (API
versions, existence, type, read-only/required/conditional flags, default path), whether a reference
resolves to a field, the parsed function name of a template expression, and the parameter name of a
bare `[parameters('x')]` reference.

## The finding contract

A finding is an object with `ruleId`, `title`, `category`, `severity`, `description`, `path`,
`lineNumber`, `linePosition` and `documentationUrl`; `lib/report.rego` composes it. `category` and
`severity` are the names of the linter's `Category` and `Severity` values. A finding may also carry
`details`, an arbitrary JSON object the linter keeps as structured output - the rules in this bundle
don't use it, since they report exactly what their C# counterparts report.

## Parity

`RegoRuleBundleTests` (`src/Tests/LinterTests/`) lints a set of policies with the C# rules and with
this bundle, asserts the two sets of findings are equal, and asserts that the policies between them
trigger every rule the linter ships. The tests skip when `regorus` isn't installed.

Known divergences, all of them in inputs the policy engine wouldn't accept either:

- **Operands that are not JSON strings.** The C# rules stringify an operand before matching it; the
  Rego rules only match string operands. Reachable only with something like
  `{ "field": "type", "like": 5 }`.
- **Date detection.** `ordering-operator-on-incompatible-field-type` recognizes a date operand with
  a regular expression covering the universal ISO 8601 forms .NET accepts. It doesn't check calendar
  validity, so `2024-02-30T00:00:00Z` counts as a date.
- **Ties in API version ordering.** Both sides order API versions with the catalog's comparison; if
  two different version strings compare equal, the order they appear in a message is arbitrary on
  both sides and need not agree.
- **A non-array `in` operand.** `{ "field": "type", "in": "..." }` makes the C#
  `policy-rule-references-multiple-resource-types` rule throw; the Rego rule reads no resource type
  from it and carries on.

## Trying it out

```
policylinter samples/rego-test-policy.json --rego-rules ./rego-rules
policylinter samples/rego-role-assignment-policy.json --rego-rules ./rego-rules
```

To evaluate the bundle directly, without the linter:

```
regorus eval $(find rego-rules -name '*.rego' | sed 's/^/-d /') --input input.json data.policy_linter.findings
```

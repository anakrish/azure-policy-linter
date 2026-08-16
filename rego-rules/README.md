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
A bundle that fails to evaluate is reported as one `system-rule` finding; the findings from the C#
rules are still returned.

## Layout

| Path | What it holds |
|---|---|
| `main.rego` | `data.policy_linter.findings`, the union of every rule package's findings. |
| `lib/tree.rego` | Accessors over the projected policy expression tree. |
| `lib/report.rego` | The finding shape. |
| `lib/aliases.rego` | API version ordering for resolved field aliases. |
| `lib/effects.rego` | Effect facts shared by the effect rules. |
| `lib/text.rego` | Case-insensitive comparison over lists of values. |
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
| `nodesByKind` | The ids of every node of each kind, in visit order. `tree.of_kind` reads it. |
| `nodes` | Every policy expression, in the order the engine visits them. |

Nodes are the same expressions the C# rules are dispatched: `PolicyDefinition`,
`PolicyDefinitionProperties`, `PolicyRule`, `IfCondition`, `ThenExpression`, `Quantifier`,
`LeafCondition`, `Count`, `Property`, `Parameter`, `Reference`, `TemplateLanguageExpression`.

Every node carries `id`, `kind`, `path`, `pathSegments`, `lineNumber`, `linePosition`, and the
structural links `parentId`, `childIds` and `lastDescendantId`. A node's `id` is its index in
`nodes`, so following a link is an array lookup - `tree.node(id)`. Ids are handed out in visit order,
which is a pre-order walk, so a node's subtree is the id range `[id, lastDescendantId]`:
`tree.subtree(node)` enumerates it, and asking whether a node sits inside another's subtree is a
comparison of ids rather than a path prefix match.

Typed links follow the shape of the typed tree: a `LeafCondition` has `fieldId`, `valueId`,
`countId` and `operatorId`; a `Quantifier` has `quantifier` and ordered `conditionIds`; a `Count`
has `enumeratedArrayId`, `nameId`, `whereId`, and `scope` (`type` + `identifier`); a
`ThenExpression` has `effectId`; `PolicyDefinitionProperties` has
`externalEvaluationEnforcementSettingsId`; an `ExternalEvaluationEnforcementSettings` node links to
`missingTokenActionId`, `resultLifespanId`, `roleDefinitionIdsId`, `endpointSettingsId`; an
`EndpointSettings` node links to `kindId` and `detailsId`; a `Property` has `name`, `value`,
`stringValue`, `valueKind`, `hasLiteralValue`, `fieldReferenceId` and `languageExpressionIds`; a
`Reference` carries `referenceKind`, `identifier`, `isResolved`, `isResolvedFieldReference`,
`isFieldAlias`, `isArrayAlias`, `aliasResourceType`, `resolutionDependencyIds`,
`referencedCountExpressionScope`, `propertySelectionPath` (`path`, `isResolved`,
`resolutionDependencyIds`) and `resourcePropertyMetadata`; a `TemplateLanguageExpression` carries
`functionName`, `referenceKind`, `parameterName`, `hasUnresolvedReferences`,
`evaluatedStringValue`, and `referenceIds`.

Anything the linter already decided is projected rather than recomputed, and a rule reads the
projected fact instead of working it out again - that is what keeps the C# and Rego expressions of a
rule from drifting apart:

- Alias metadata (API versions, existence, type, read-only/required/conditional flags, default
  path), and `isFieldAlias`/`isArrayAlias`/`aliasResourceType` - rather than parsing the identifier.
- `valueKind`, which classifies an operand the way the linter does, dates included - rather than a
  regular expression over the value.
- `stringValue`, the operand as the linter stringifies it - rather than matching string operands
  only.
- A template expression's parsed `functionName`, the `parameterName` of a bare `[parameters('x')]`
  reference, and the `evaluatedStringValue` of one the linter can fold on its own - rather than
  reading the expression text.
- The subtree id range - rather than comparing paths.

## The finding contract

A finding is an object with `ruleId`, `title`, `category`, `severity`, `description`, `path`,
`lineNumber`, `linePosition` and `documentationUrl`; `lib/report.rego` composes it. `category` and
`severity` are the names of the linter's `Category` and `Severity` values. A finding may also carry
`details`, an arbitrary JSON object the linter keeps as structured output - the rules in this bundle
don't use it, since they report exactly what their C# counterparts report.

### Severity

A finding's severity is the rule's own metadata: `report.finding(rule, node, description)` reads
`rule.severity`, which is how every rule in this bundle reports, and it is what keeps the bundle at
parity with the C# rules.

A rule that grades what it found reports at a severity it picks per finding instead:

```rego
report.finding_with_severity(rule, node, description, "Error")
```

The override is the finding's severity as written - the linter doesn't reconcile it with the rule's
metadata. It has to name a `Severity` value (`Informational`, `Warning`, `Error`, `Critical`); a
bundle that emits anything else is reported as a failed evaluation rather than quietly graded down
to a warning. A finding that names no severity at all is reported as a warning.

## Parity

`RegoRuleBundleTests` (`src/Tests/LinterTests/`) lints a set of policies with the C# rules and with
this bundle, asserts the two sets of findings are equal, and asserts that the policies between them
trigger every rule - both every rule the linter ships in C# and every rule file in this bundle. The
tests skip when `regorus` isn't installed.

Known divergences, all of them in inputs the policy engine wouldn't accept either:

- **A `type` operand that is not a JSON string.** `policy-rule-references-multiple-resource-types`
  reads a resource type out of a string operand only, where the C# rule stringifies the operand
  first and reads one out of the JSON text of an object or array too: it finds two resource types
  in `{ "field": "type", "in": [ "Microsoft.Storage/storageAccounts", { "a.b": "x/y" } ] }` where
  the Rego rule finds one.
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

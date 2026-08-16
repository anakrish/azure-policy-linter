// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Core
{
    using global::Azure.Deployments.Expression.Engines;
    using global::Azure.Deployments.Expression.Expressions;
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Extensions;
    using global::Azure.Deployments.ResourceMetadata.ApiVersion;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Expressions;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Expressions.EvaluationHelpers;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Metadata;
    using Microsoft.WindowsAzure.ResourceStack.Common.Extensions;
    using Newtonsoft.Json.Linq;

    /// <summary>
    /// Projects a parsed <see cref="PolicyDefinition"/> into the JSON document that Rego rules evaluate.
    /// </summary>
    /// <remarks>
    /// The projection is a flat array of nodes in visit order - the same traversal the engine uses to
    /// dispatch C# rules - so a Rego rule sees exactly the expressions a C# rule targeting the same node
    /// type would see. Every node carries its index as <c>id</c>, which lets a node link to its children
    /// (<c>operatorId</c>, <c>conditionIds</c>, ...) without any path string manipulation in Rego. Visit
    /// order is a pre-order walk, so a node's subtree is the id range <c>[id, lastDescendantId]</c> and
    /// containment is a comparison rather than a search.
    /// </remarks>
    public static class RegoPolicyProjection
    {
        private static readonly IEvaluationContext BuiltInFunctionsOnlyExpressionEvaluationContext = new StaticTemplateFunctionEvaluationContext();

        /// <summary>
        /// Builds the Rego input document for a parsed policy definition.
        /// </summary>
        /// <param name="rawPolicyDefinition">The raw policy definition JSON.</param>
        /// <param name="definition">The parsed policy definition.</param>
        /// <param name="filePath">The path of the file being linted, if any.</param>
        public static JObject Build(string rawPolicyDefinition, PolicyDefinition definition, string? filePath)
        {
            var ids = RegoPolicyProjection.AssignIds(definition);

            var nodes = new JArray();
            definition.Visit(new PolicyExpressionVisitor
            {
                Visit = expression => nodes.Add(RegoPolicyProjection.Project(expression, ids)),
            });

            if (nodes.Count != ids.Count)
            {
                // An expression the tree visits twice is numbered once but projected twice, which shifts
                // every id after it away from its array index and silently mislinks the whole document.
                throw new LinterException(BuiltinLinterOutputs.RegoRuleEvaluationFailure(
                    $"projected {nodes.Count} nodes for {ids.Count} expressions, so a node's id is no longer its index. This indicates a bug in the linter itself"));
            }

            RegoPolicyProjection.LinkSubtrees(nodes);

            return new JObject
            {
                ["filePath"] = filePath,
                ["policy"] = JToken.Parse(rawPolicyDefinition),
                ["apiVersionOrder"] = RegoPolicyProjection.ApiVersionOrder(definition),
                ["nodesByKind"] = RegoPolicyProjection.NodesByKind(nodes),
                ["nodes"] = nodes,
            };
        }

        /// <summary>
        /// Numbers every expression in visit order, so a node's id is also its index in the projected array.
        /// </summary>
        private static Dictionary<PolicyExpression, int> AssignIds(PolicyDefinition definition)
        {
            var ids = new Dictionary<PolicyExpression, int>(ReferenceEqualityComparer.Instance);
            definition.Visit(new PolicyExpressionVisitor
            {
                // TryAdd, so a repeated visit keeps the expression's first number instead of renumbering it
                // and handing the same number to the next expression as well.
                Visit = expression => ids.TryAdd(expression, ids.Count),
            });

            return ids;
        }

        /// <summary>
        /// Fills in the links that are only known once every node exists: each node's parent, and the last
        /// id in its subtree.
        /// </summary>
        /// <remarks>
        /// Ids are assigned in visit order, which is a pre-order walk, so a node's subtree is the contiguous
        /// id range <c>[id, lastDescendantId]</c>. That range is what Rego tests containment with - a path
        /// prefix match would report <c>allOf[10]</c> as sitting inside <c>allOf[1]</c>.
        /// </remarks>
        private static void LinkSubtrees(JArray nodes)
        {
            // Children are visited after their parent, so walking backwards means a node's own subtree is
            // already resolved by the time it is folded into its parent's.
            for (var id = nodes.Count - 1; id >= 0; id--)
            {
                var lastDescendantId = id;
                foreach (var childId in nodes[id]["childIds"]!.Values<int>())
                {
                    nodes[childId]["parentId"] = id;
                    lastDescendantId = Math.Max(lastDescendantId, nodes[childId].Value<int>("lastDescendantId"));
                }

                nodes[id]["lastDescendantId"] = lastDescendantId;
            }
        }

        /// <summary>
        /// Indexes the node ids by node kind, in visit order. Selecting every node of a kind is the first
        /// thing almost every rule does, so the projection indexes it instead of having each rule scan.
        /// </summary>
        private static JObject NodesByKind(JArray nodes)
        {
            return new JObject(nodes
                .GroupBy(node => node.Value<string>("kind")!)
                .Select(kind => new JProperty(kind.Key, new JArray(kind.Select(node => node.Value<int>("id")).ToArray())))
                .ToArray());
        }

        /// <summary>
        /// Collects every API version mentioned by the policy's resolved aliases, ordered from oldest to
        /// newest. Rego rules order and compare API versions by their position in this array instead of
        /// reimplementing the metadata catalog's version comparison.
        /// </summary>
        private static JArray ApiVersionOrder(PolicyDefinition definition)
        {
            var apiVersions = new HashSet<string>();
            definition.Visit(new PolicyExpressionVisitor
            {
                Visit = expression =>
                {
                    if (expression is Reference reference)
                    {
                        apiVersions.UnionWith(reference.ResourcePropertyMetadata.SelectMany(metadata => metadata.ApiVersions));
                    }
                },
            });

            return new JArray(apiVersions.OrderBy(version => version, comparer: SuffixAwareApiVersionComparer.Instance));
        }

        private static JObject Project(PolicyExpression expression, Dictionary<PolicyExpression, int> ids)
        {
            var links = new NodeLinks(Ids: ids, ChildIds: new List<int>());

            var node = new JObject
            {
                ["id"] = ids[expression],
                ["kind"] = expression.GetType().Name,
                ["path"] = expression.Path,
                ["pathSegments"] = new JArray(expression.PathSegments.AsEnumerable()),
                ["lineNumber"] = expression.LineNumber,
                ["linePosition"] = expression.LinePosition,
                ["parentId"] = JValue.CreateNull(),
                ["lastDescendantId"] = JValue.CreateNull(),
            };

            switch (expression)
            {
                case PolicyDefinition definition:
                    node["nameId"] = RegoPolicyProjection.Child(definition.Name, links);
                    node["propertiesId"] = RegoPolicyProjection.Child(definition.Properties, links);
                    break;

                case PolicyDefinitionProperties properties:
                    node["displayNameId"] = RegoPolicyProjection.Child(properties.DisplayName, links);
                    node["descriptionId"] = RegoPolicyProjection.Child(properties.Description, links);
                    node["policyTypeId"] = RegoPolicyProjection.Child(properties.PolicyType, links);
                    node["modeId"] = RegoPolicyProjection.Child(properties.Mode, links);
                    node["metadataId"] = RegoPolicyProjection.Child(properties.Metadata, links);
                    node["versionId"] = RegoPolicyProjection.Child(properties.Version, links);
                    node["policyRuleId"] = RegoPolicyProjection.Child(properties.PolicyRule, links);
                    node["parameterIds"] = RegoPolicyProjection.Children(properties.Parameters?.Values, links);
                    node["externalEvaluationEnforcementSettingsId"] =
                        RegoPolicyProjection.Child(properties.ExternalEvaluationEnforcementSettings, links);
                    break;

                case PolicyRule policyRule:
                    node["ifId"] = RegoPolicyProjection.Child(policyRule.If, links);
                    node["thenId"] = RegoPolicyProjection.Child(policyRule.Then, links);
                    break;

                case IfCondition ifCondition:
                    node["conditionId"] = RegoPolicyProjection.Child(ifCondition.Condition, links);
                    break;

                case ThenExpression then:
                    node["effectId"] = RegoPolicyProjection.Child(then.Effect, links);
                    break;

                case Quantifier quantifier:
                    node["quantifier"] = RegoPolicyProjection.QuantifierName(quantifier);
                    node["conditionIds"] = RegoPolicyProjection.Children(RegoPolicyProjection.QuantifierConditions(quantifier), links);
                    break;

                case LeafCondition leaf:
                    node["fieldId"] = RegoPolicyProjection.Child(leaf.Field, links);
                    node["valueId"] = RegoPolicyProjection.Child(leaf.Value, links);
                    node["countId"] = RegoPolicyProjection.Child(leaf.Count, links);
                    node["operatorId"] = RegoPolicyProjection.Child(leaf.Operator, links);
                    break;

                case Count count:
                    node["enumeratedArrayId"] = RegoPolicyProjection.Child(count.EnumeratedArray, links);
                    node["nameId"] = RegoPolicyProjection.Child(count.Name, links);
                    node["whereId"] = RegoPolicyProjection.Child(count.Where, links);
                    node["scope"] = RegoPolicyProjection.CountScope(count.CountExpressionScope);
                    break;

                case Property property:
                    node["name"] = property.Name;
                    node["value"] = property.Value?.DeepClone();
                    node["stringValue"] = property.Value?.ToString();
                    node["valueKind"] = RegoPolicyProjection.ClassifyValue(property.Value);
                    node["hasLiteralValue"] = property.HasLiteralValue;
                    node["fieldReferenceId"] = RegoPolicyProjection.Child(property.FieldAccessorReference, links);
                    node["languageExpressionIds"] = RegoPolicyProjection.Children(property.LanguageExpressions, links);
                    break;

                case Parameter parameter:
                    node["name"] = parameter.Name;
                    node["type"] = parameter.Type;
                    node["allowedValues"] = parameter.AllowedValues == null
                        ? null
                        : new JArray(parameter.AllowedValues.Select(value => value.DeepClone()));
                    node["defaultValue"] = parameter.DefaultValue?.DeepClone();
                    node["metadata"] = parameter.Metadata?.DeepClone();
                    break;

                case Reference reference:
                    node["referenceKind"] = reference.Kind.ToString();
                    node["identifier"] = reference.Identifier;
                    node["isResolved"] = reference.IsResolved;
                    node["isResolvedFieldReference"] = reference.IsResolvedFieldReference();
                    node["isFieldAlias"] = FieldPathHelper.IsFieldAlias(reference.Identifier);
                    node["isArrayAlias"] = FieldPathHelper.IsArrayAlias(reference.Identifier);
                    node["aliasResourceType"] = FieldPathHelper.FieldAliasHasFullyQualifiedResourceType(reference.Identifier)
                        ? FieldPathHelper.GetFieldAliasFullyQualifiedResourceType(reference.Identifier)
                        : null;
                    node["resolutionDependencyIds"] = RegoPolicyProjection.Children(reference.ResolutionDependencies, links);
                    node["referencedCountExpressionScope"] = RegoPolicyProjection.CountScope(reference.ReferencedCountExpressionScope);
                    node["propertySelectionPath"] = RegoPolicyProjection.PropertySelectionPath(reference, links);
                    node["resourcePropertyMetadata"] = new JArray(
                        reference.ResourcePropertyMetadata.Select(RegoPolicyProjection.PropertyMetadata));
                    break;

                case TemplateLanguageExpression languageExpression:
                    node["expression"] = languageExpression.Expression;
                    node["functionName"] = languageExpression.TryGetFunctionName(out var functionName) ? functionName : null;
                    node["referenceKind"] = languageExpression.ReferenceKind?.ToString();
                    node["parameterName"] = languageExpression.IsSimpleParameterReference(out var parameterName) ? parameterName : null;
                    node["hasUnresolvedReferences"] = languageExpression.HasUnresolvedReferences();
                    node["evaluatedStringValue"] = RegoPolicyProjection.EvaluatedStringValue(languageExpression);
                    node["referenceIds"] = RegoPolicyProjection.Children(languageExpression.References, links);
                    break;

                case ExternalEvaluationEnforcementSettings settings:
                    node["missingTokenActionId"] = RegoPolicyProjection.Child(settings.MissingTokenAction, links);
                    node["resultLifespanId"] = RegoPolicyProjection.Child(settings.ResultLifespan, links);
                    node["roleDefinitionIdsId"] = RegoPolicyProjection.Child(settings.RoleDefinitionIds, links);
                    node["endpointSettingsId"] = RegoPolicyProjection.Child(settings.EndpointSettings, links);
                    break;

                case EndpointSettings endpointSettings:
                    node["kindId"] = RegoPolicyProjection.Child(endpointSettings.Kind, links);
                    node["detailsId"] = RegoPolicyProjection.Child(endpointSettings.Details, links);
                    break;
            }

            node["childIds"] = new JArray(links.ChildIds);

            return node;
        }

        private static JObject PropertyMetadata(ResourcePropertyMetadata metadata)
        {
            return new JObject
            {
                ["resourceType"] = metadata.ResourceType,
                ["apiVersions"] = new JArray(metadata.ApiVersions.AsEnumerable()),
                ["exists"] = metadata.Exists,
                ["path"] = metadata.Path,
                ["type"] = metadata.Type,
                ["isReadonly"] = metadata.IsReadonly,
                ["isRequired"] = metadata.IsRequired,
                ["isImmutable"] = metadata.IsImmutable,
                ["isConditional"] = metadata.IsConditional,
                ["aliasDefaultPath"] = metadata.Alias?.DefaultPath,
            };
        }

        private static JObject? PropertySelectionPath(Reference reference, NodeLinks links)
        {
            return reference.PropertySelectionPath == null
                ? null
                : new JObject
                {
                    ["path"] = new JArray(reference.PropertySelectionPath.Path),
                    ["isResolved"] = reference.PropertySelectionPath.IsResolved,
                    ["resolutionDependencyIds"] = RegoPolicyProjection.Children(reference.PropertySelectionPath.ResolutionDependencies, links),
                };
        }

        private static JObject? CountScope(CountExpressionScope? scope)
        {
            return scope == null
                ? null
                : new JObject
                {
                    ["type"] = scope.Type.ToString(),
                    ["identifier"] = scope.Identifier,
                };
        }

        private static string ClassifyValue(JToken? value)
        {
            if (value == null || value.Type == JTokenType.Null)
            {
                return "null";
            }

            return value.Type switch
            {
                JTokenType.Integer or JTokenType.Float => "number",
                JTokenType.Boolean => "boolean",
                JTokenType.Array => "array",
                JTokenType.Object => "object",
                JTokenType.String => value.Value<string>()!.TryParseISO8601UniversalDateTime(out _) ? "date" : "string",
                _ => "unknown",
            };
        }

        private static string? EvaluatedStringValue(TemplateLanguageExpression languageExpression)
        {
            if (languageExpression.HasUnresolvedReferences())
            {
                return null;
            }

            try
            {
                var parsed = ExpressionsEngine.ParseLanguageExpression(languageExpression.Expression);
                return parsed.EvaluateExpression(BuiltInFunctionsOnlyExpressionEvaluationContext).ToString();
            }
            catch
            {
                return null;
            }
        }

        private static string QuantifierName(Quantifier quantifier)
        {
            return quantifier.AllOf != null ? "allOf"
                : quantifier.AnyOf != null ? "anyOf"
                : "not";
        }

        private static IEnumerable<Condition> QuantifierConditions(Quantifier quantifier)
        {
            return quantifier.AllOf ?? quantifier.AnyOf ?? RegoPolicyProjection.AsEnumerable(quantifier.Not);
        }

        private static IEnumerable<T> AsEnumerable<T>(T? value)
            where T : class
        {
            return value == null ? Enumerable.Empty<T>() : new[] { value };
        }

        /// <summary>
        /// Returns the id of an expression, or null when the expression is absent or was never visited.
        /// </summary>
        /// <remarks>
        /// Not every expression the tree holds a reference to is visited - a field accessor's language
        /// expression, for example, deliberately doesn't visit its references a second time. Unvisited
        /// expressions have no node in the projection, so they have no id to link to either.
        /// </remarks>
        private static JToken Child(PolicyExpression? expression, NodeLinks links)
        {
            if (expression == null || !links.Ids.TryGetValue(expression, out var id))
            {
                return JValue.CreateNull();
            }

            links.ChildIds.Add(id);

            return id;
        }

        private static JArray Children<T>(IEnumerable<T>? expressions, NodeLinks links)
            where T : PolicyExpression
        {
            return new JArray(expressions
                .CoalesceEnumerable()
                .Select(expression => RegoPolicyProjection.Child(expression, links))
                .Where(id => id.Type != JTokenType.Null)
                .ToArray());
        }

        /// <summary>
        /// The expression numbering, and the links the node currently being projected has made.
        /// </summary>
        /// <remarks>
        /// Every link a node emits points at an expression the tree visits from it, so the links a node
        /// makes are exactly its children. Collecting them as they are emitted is what lets the projection
        /// publish <c>childIds</c>, <c>parentId</c> and <c>lastDescendantId</c> without a second, separately
        /// maintained description of the tree's shape.
        /// </remarks>
        private sealed record NodeLinks(Dictionary<PolicyExpression, int> Ids, List<int> ChildIds);
    }
}

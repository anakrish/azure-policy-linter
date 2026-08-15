// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Core
{
    using System.Collections.Generic;
    using System.Linq;
    using global::Azure.Deployments.ResourceMetadata.ApiVersion;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Expressions;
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
    /// (<c>operatorId</c>, <c>conditionIds</c>, ...) without any path string manipulation in Rego.
    /// </remarks>
    public static class RegoPolicyProjection
    {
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

            return new JObject
            {
                ["filePath"] = filePath,
                ["policy"] = JToken.Parse(rawPolicyDefinition),
                ["apiVersionOrder"] = RegoPolicyProjection.ApiVersionOrder(definition),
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
                Visit = expression => ids[expression] = ids.Count,
            });

            return ids;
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
            var node = new JObject
            {
                ["id"] = ids[expression],
                ["kind"] = expression.GetType().Name,
                ["path"] = expression.Path,
                ["pathSegments"] = new JArray(expression.PathSegments.AsEnumerable()),
                ["lineNumber"] = expression.LineNumber,
                ["linePosition"] = expression.LinePosition,
                ["parentId"] = RegoPolicyProjection.Id(expression.Parent, ids),
            };

            switch (expression)
            {
                case PolicyDefinition definition:
                    node["nameId"] = RegoPolicyProjection.Id(definition.Name, ids);
                    node["propertiesId"] = RegoPolicyProjection.Id(definition.Properties, ids);
                    break;

                case PolicyDefinitionProperties properties:
                    node["displayNameId"] = RegoPolicyProjection.Id(properties.DisplayName, ids);
                    node["descriptionId"] = RegoPolicyProjection.Id(properties.Description, ids);
                    node["policyTypeId"] = RegoPolicyProjection.Id(properties.PolicyType, ids);
                    node["modeId"] = RegoPolicyProjection.Id(properties.Mode, ids);
                    node["metadataId"] = RegoPolicyProjection.Id(properties.Metadata, ids);
                    node["versionId"] = RegoPolicyProjection.Id(properties.Version, ids);
                    node["policyRuleId"] = RegoPolicyProjection.Id(properties.PolicyRule, ids);
                    node["parameterIds"] = RegoPolicyProjection.Ids(properties.Parameters?.Values, ids);
                    break;

                case PolicyRule policyRule:
                    node["ifId"] = RegoPolicyProjection.Id(policyRule.If, ids);
                    node["thenId"] = RegoPolicyProjection.Id(policyRule.Then, ids);
                    break;

                case IfCondition ifCondition:
                    node["conditionId"] = RegoPolicyProjection.Id(ifCondition.Condition, ids);
                    break;

                case ThenExpression then:
                    node["effectId"] = RegoPolicyProjection.Id(then.Effect, ids);
                    break;

                case Quantifier quantifier:
                    node["quantifier"] = RegoPolicyProjection.QuantifierName(quantifier);
                    node["conditionIds"] = RegoPolicyProjection.Ids(RegoPolicyProjection.QuantifierConditions(quantifier), ids);
                    break;

                case LeafCondition leaf:
                    node["fieldId"] = RegoPolicyProjection.Id(leaf.Field, ids);
                    node["valueId"] = RegoPolicyProjection.Id(leaf.Value, ids);
                    node["countId"] = RegoPolicyProjection.Id(leaf.Count, ids);
                    node["operatorId"] = RegoPolicyProjection.Id(leaf.Operator, ids);
                    break;

                case Count count:
                    node["enumeratedArrayId"] = RegoPolicyProjection.Id(count.EnumeratedArray, ids);
                    node["nameId"] = RegoPolicyProjection.Id(count.Name, ids);
                    node["whereId"] = RegoPolicyProjection.Id(count.Where, ids);
                    break;

                case Property property:
                    node["name"] = property.Name;
                    node["value"] = property.Value?.DeepClone();
                    node["hasLiteralValue"] = property.HasLiteralValue;
                    node["fieldReferenceId"] = RegoPolicyProjection.Id(property.FieldAccessorReference, ids);
                    node["languageExpressionIds"] = RegoPolicyProjection.Ids(property.LanguageExpressions, ids);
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
                    node["propertySelectionPath"] = RegoPolicyProjection.PropertySelectionPath(reference);
                    node["resourcePropertyMetadata"] = new JArray(
                        reference.ResourcePropertyMetadata.Select(RegoPolicyProjection.PropertyMetadata));
                    break;

                case TemplateLanguageExpression languageExpression:
                    node["expression"] = languageExpression.Expression;
                    node["functionName"] = languageExpression.TryGetFunctionName(out var functionName) ? functionName : null;
                    node["parameterName"] = languageExpression.IsSimpleParameterReference(out var parameterName) ? parameterName : null;
                    node["referenceIds"] = RegoPolicyProjection.Ids(languageExpression.References, ids);
                    break;
            }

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

        private static JObject? PropertySelectionPath(Reference reference)
        {
            return reference.PropertySelectionPath == null
                ? null
                : new JObject
                {
                    ["path"] = new JArray(reference.PropertySelectionPath.Path),
                    ["isResolved"] = reference.PropertySelectionPath.IsResolved,
                };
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
        private static JToken Id(PolicyExpression? expression, Dictionary<PolicyExpression, int> ids)
        {
            return expression != null && ids.TryGetValue(expression, out var id) ? id : JValue.CreateNull();
        }

        private static JArray Ids<T>(IEnumerable<T>? expressions, Dictionary<PolicyExpression, int> ids)
            where T : PolicyExpression
        {
            return new JArray(expressions
                .CoalesceEnumerable()
                .Select(expression => ids.TryGetValue(expression, out var id) ? (int?)id : null)
                .Where(id => id != null));
        }
    }
}

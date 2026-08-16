// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Tests
{
    using System.Linq;
    using FluentAssertions;
    using global::Azure.Deployments.ResourceMetadata.ApiVersion;
    using global::Azure.Deployments.ResourceMetadata.Offline;
    using Microsoft.Azure.Policy.PolicyLinter.Core;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Expressions;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Metadata;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Parsing;
    using Microsoft.WindowsAzure.ResourceStack.Common.Json;
    using Newtonsoft.Json.Linq;
    using Xunit;

    /// <summary>
    /// Tests for <see cref="RegoPolicyProjection"/>, the document Rego rules evaluate.
    /// </summary>
    public class RegoPolicyProjectionTests
    {
        private static readonly ITypeMetadata TypeMetadata = new TypeMetadata(
            metadataProvider: new OfflineMetadataProvider(),
            aliasResolver: new AliasResolver());

        private const string PolicyDefinition = @"
            {
              ""properties"": {
                ""mode"": ""Indexed"",
                ""parameters"": {
                  ""effect"": {
                    ""type"": ""String"",
                    ""allowedValues"": [ ""Audit"", ""Deny"" ],
                    ""defaultValue"": ""Deny"",
                    ""metadata"": { ""displayName"": ""Effect"" }
                  }
                },
                ""externalEvaluationEnforcementSettings"": {
                  ""missingTokenAction"": ""Audit"",
                  ""resultLifespan"": ""PT10M"",
                  ""roleDefinitionIds"": [
                    ""/providers/Microsoft.Authorization/roleDefinitions/4d97b98b-1d4f-4787-a291-c67834d212e7""
                  ],
                  ""endpointSettings"": {
                    ""kind"": ""Rest"",
                    ""details"": {
                      ""url"": ""https://example.test/endpoint"",
                      ""audience"": ""https://example.test""
                    }
                  }
                },
                ""policyRule"": {
                  ""if"": {
                    ""allOf"": [
                      { ""field"": ""type"", ""equals"": ""Microsoft.Storage/storageAccounts"" },
                      { ""field"": ""Microsoft.Storage/storageAccounts/minimumTlsVersion"", ""equals"": ""TLS1_2"" },
                      { ""value"": ""[requestContext().identity.claims.oid]"", ""equals"": ""x"" },
                      {
                        ""count"": {
                          ""field"": ""Microsoft.Network/virtualNetworks/subnets[*]"",
                          ""where"": { ""field"": ""Microsoft.Network/virtualNetworks/subnets[*].name"", ""equals"": ""default"" }
                        },
                        ""greater"": 0
                      }
                    ]
                  },
                  ""then"": { ""effect"": ""[parameters('effect')]"" }
                }
              }
            }";

        /// <summary>
        /// A policy whose operands cover every value kind the projection classifies, and whose effect is a
        /// language expression the linter can fold on its own.
        /// </summary>
        private const string OperandPolicyDefinition = @"
            {
              ""properties"": {
                ""mode"": ""All"",
                ""metadata"": { ""version"": ""1.0.0"" },
                ""policyRule"": {
                  ""if"": {
                    ""allOf"": [
                      { ""field"": ""type"", ""in"": [ ""Microsoft.Storage/storageAccounts"" ] },
                      { ""field"": ""tags.created"", ""greater"": ""2024-01-01T00:00:00Z"" },
                      { ""field"": ""tags.count"", ""greater"": 5 },
                      { ""value"": true, ""equals"": ""True"" },
                      { ""value"": ""[field(parameters('aliasName'))]"", ""equals"": ""x"" }
                    ]
                  },
                  ""then"": { ""effect"": ""[concat('au', 'dit')]"" }
                }
              }
            }";

        [Fact]
        public void RegoPolicyProjection_Nodes_AreIndexedByTheirId()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            nodes.Should().NotBeEmpty();
            foreach (var (node, index) in nodes.Select((node, index) => (node, index)))
            {
                node.Value<int>("id").Should().Be(index, "Rego resolves a link by indexing into the node array");
            }
        }

        [Fact]
        public void RegoPolicyProjection_Nodes_CoverEveryVisitedExpression()
        {
            var definition = RegoPolicyProjectionTests.Parse(RegoPolicyProjectionTests.PolicyDefinition);

            var visited = 0;
            definition.Visit(new PolicyExpressionVisitor { Visit = _ => visited++ });

            var input = RegoPolicyProjection.Build(RegoPolicyProjectionTests.PolicyDefinition, definition, filePath: null);

            input["nodes"]!.Should().HaveCount(visited);
        }

        [Fact]
        public void RegoPolicyProjection_StructuralLinks_MakeEverySubtreeAContiguousIdRange()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;
            var childIds = nodes.Select(node => node["childIds"]!.Values<int>().ToArray()).ToArray();

            nodes[0].Value<int?>("parentId").Should().BeNull("the policy definition is the root");
            nodes[0].Value<int>("lastDescendantId").Should().Be(nodes.Count() - 1, "every node hangs off the root");

            foreach (var (node, id) in nodes.Select((node, id) => (node, id)))
            {
                RegoPolicyProjectionTests.Descendants(childIds, id).Should().Equal(
                    Enumerable.Range(id + 1, node.Value<int>("lastDescendantId") - id),
                    "Rego tests containment by comparing a node's id against the subtree's id range");
            }

            childIds
                .SelectMany((ids, parentId) => ids.Select(childId => (childId, parentId)))
                .Should().OnlyContain(
                    link => nodes[link.childId].Value<int?>("parentId") == link.parentId,
                    "parentId is the inverse of childIds");
        }

        [Fact]
        public void RegoPolicyProjection_NodesByKind_IndexesEveryNodeUnderItsKind()
        {
            var input = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition);
            var nodes = input["nodes"]!;

            var index = ((JObject)input["nodesByKind"]!).Properties().ToArray();

            index.Select(kind => kind.Name).Should().Contain(new[] { "PolicyDefinition", "LeafCondition", "Reference" });
            foreach (var kind in index)
            {
                var ids = kind.Value.Values<int>().ToArray();

                ids.Should().BeInAscendingOrder("a rule iterating a kind sees the nodes in policy visit order");
                ids.Should().OnlyContain(id => nodes[id].Value<string>("kind") == kind.Name);
            }

            index.SelectMany(kind => kind.Value.Values<int>())
                .Should().BeEquivalentTo(Enumerable.Range(0, nodes.Count()), "every node is indexed exactly once");
        }

        [Fact]
        public void RegoPolicyProjection_LeafCondition_LinksItsFieldAndOperator()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var leaf = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("kind") == "LeafCondition" &&
                node.Value<string>("path") == "properties.policyRule.if.allOf[0]");

            var field = nodes[leaf.Value<int>("fieldId")];
            field.Value<string>("name").Should().Be("field");
            field.Value<string>("value").Should().Be("type");
            field.Value<string>("stringValue").Should().Be("type");
            field.Value<string>("valueKind").Should().Be("string");
            field.Value<bool>("hasLiteralValue").Should().BeTrue();

            var fieldReference = nodes[field.Value<int>("fieldReferenceId")];
            fieldReference.Value<string>("kind").Should().Be("Reference");
            fieldReference.Value<string>("identifier").Should().Be("type");
            fieldReference.Value<bool>("isResolvedFieldReference").Should().BeTrue();

            var conditionOperator = nodes[leaf.Value<int>("operatorId")];
            conditionOperator.Value<string>("name").Should().Be("equals");
            conditionOperator.Value<string>("value").Should().Be("Microsoft.Storage/storageAccounts");
            conditionOperator.Value<string>("stringValue").Should().Be("Microsoft.Storage/storageAccounts");
            conditionOperator.Value<string>("valueKind").Should().Be("string");
            conditionOperator.Value<string>("path").Should().Be("properties.policyRule.if.allOf[0].equals");

            leaf.Value<int?>("valueId").Should().BeNull();
            leaf.Value<int?>("countId").Should().BeNull();
        }

        [Fact]
        public void RegoPolicyProjection_Quantifier_ListsItsConditionsInPolicyOrder()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var quantifier = RegoPolicyProjectionTests.Single(nodes, node => node.Value<string>("kind") == "Quantifier");
            quantifier.Value<string>("quantifier").Should().Be("allOf");

            var conditionPaths = quantifier["conditionIds"]!
                .Select(id => nodes[(int)id].Value<string>("path"))
                .ToArray();

            conditionPaths.Should().Equal(
                "properties.policyRule.if.allOf[0]",
                "properties.policyRule.if.allOf[1]",
                "properties.policyRule.if.allOf[2]",
                "properties.policyRule.if.allOf[3]");
        }

        [Fact]
        public void RegoPolicyProjection_CountCondition_LinksItsArrayAndWhereCondition()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var leaf = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("kind") == "LeafCondition" &&
                node.Value<string>("path") == "properties.policyRule.if.allOf[3]");

            var count = nodes[leaf.Value<int>("countId")];
            count.Value<string>("kind").Should().Be("Count");

            nodes[count.Value<int>("enumeratedArrayId")].Value<string>("value")
                .Should().Be("Microsoft.Network/virtualNetworks/subnets[*]");
            nodes[count.Value<int>("whereId")].Value<string>("path")
                .Should().Be("properties.policyRule.if.allOf[3].count.where");
            count["scope"]!.Value<string>("type").Should().Be("Field");
            count["scope"]!.Value<string>("identifier").Should().Be("Microsoft.Network/virtualNetworks/subnets[*]");
        }

        [Fact]
        public void RegoPolicyProjection_Parameter_ProjectsItsDeclaration()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var parameter = RegoPolicyProjectionTests.Single(nodes, node => node.Value<string>("kind") == "Parameter");

            parameter.Value<string>("name").Should().Be("effect");
            parameter.Value<string>("type").Should().Be("String");
            parameter.Value<string>("path").Should().Be("properties.parameters.effect");
            parameter["allowedValues"].Should().BeEquivalentTo(new JArray("Audit", "Deny"));
            parameter.Value<string>("defaultValue").Should().Be("Deny");
            parameter["metadata"]!.Value<string>("displayName").Should().Be("Effect");
        }

        [Fact]
        public void RegoPolicyProjection_Property_ProjectsItsLanguageExpressions()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var effect = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("kind") == "Property" && node.Value<string>("name") == "effect");
            effect.Value<bool>("hasLiteralValue").Should().BeFalse();

            var expression = nodes[(int)effect["languageExpressionIds"]!.Single()];
            expression.Value<string>("kind").Should().Be("TemplateLanguageExpression");
            expression.Value<string>("expression").Should().Be("[parameters('effect')]");
            expression.Value<string>("functionName").Should().Be("parameters");
            expression.Value<string>("referenceKind").Should().Be("PolicyParameterName");
            expression.Value<string>("parameterName").Should().Be("effect");
            expression.Value<bool>("hasUnresolvedReferences").Should().BeFalse();
            expression.Value<string>("evaluatedStringValue").Should().BeNull();
        }

        [Fact]
        public void RegoPolicyProjection_Property_ClassifiesItsValueAndFoldsStaticExpressions()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.OperandPolicyDefinition)["nodes"]!;

            // Rego can't tell a date from a string or reproduce .NET's date parsing, so the linter classifies
            // the value for it.
            var valueKinds = nodes
                .Where(node => node.Value<string>("kind") == "Property")
                .ToDictionary(node => node.Value<string>("path")!, node => node.Value<string>("valueKind")!);

            valueKinds["properties.mode"].Should().Be("string");
            valueKinds["properties.metadata"].Should().Be("object");
            valueKinds["properties.policyRule.if.allOf[0].in"].Should().Be("array");
            valueKinds["properties.policyRule.if.allOf[1].greater"].Should().Be("date");
            valueKinds["properties.policyRule.if.allOf[2].greater"].Should().Be("number");
            valueKinds["properties.policyRule.if.allOf[3].value"].Should().Be("boolean");

            var expressions = nodes
                .Where(node => node.Value<string>("kind") == "TemplateLanguageExpression")
                .ToDictionary(node => node.Value<string>("expression")!, node => node);

            expressions["[concat('au', 'dit')]"].Value<string>("evaluatedStringValue").Should().Be("audit");
            expressions["[field(parameters('aliasName'))]"].Value<bool>("hasUnresolvedReferences").Should().BeTrue();
            expressions["[field(parameters('aliasName'))]"].Value<string>("evaluatedStringValue").Should().BeNull(
                "an expression the linter can't resolve has no value to fold");
        }

        [Fact]
        public void RegoPolicyProjection_Reference_ProjectsAliasMetadataAndPropertySelectionPath()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var alias = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("identifier") == "Microsoft.Storage/storageAccounts/minimumTlsVersion");

            alias.Value<bool>("isFieldAlias").Should().BeTrue();
            alias.Value<bool>("isArrayAlias").Should().BeFalse();
            alias.Value<string>("aliasResourceType").Should().Be("Microsoft.Storage/storageAccounts");

            var metadata = alias["resourcePropertyMetadata"]!;
            metadata.Should().NotBeEmpty();
            metadata.Should().OnlyContain(group => group.Value<string>("resourceType") == "Microsoft.Storage/storageAccounts");
            metadata.Should().OnlyContain(group => group.Value<string>("aliasDefaultPath") == "properties.minimumTlsVersion");
            metadata.Should().Contain(group => group.Value<bool>("exists") && group.Value<string>("type") == "String");

            var requestContext = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("kind") == "Reference" &&
                node.Value<string>("referenceKind") == "RequestContextProperty");

            requestContext.Value<bool>("isFieldAlias").Should().BeFalse();
            requestContext.Value<bool>("isArrayAlias").Should().BeFalse();
            requestContext.Value<string>("aliasResourceType").Should().BeNull();
            requestContext["resolutionDependencyIds"]!.Should().BeEquivalentTo(new JArray());
            requestContext["referencedCountExpressionScope"]!.Type.Should().Be(JTokenType.Null);
            requestContext["propertySelectionPath"]!.Value<bool>("isResolved").Should().BeTrue();
            requestContext["propertySelectionPath"]!["path"].Should().BeEquivalentTo(new JArray("identity", "claims", "oid"));
            requestContext["propertySelectionPath"]!["resolutionDependencyIds"]!.Should().BeEquivalentTo(new JArray());

            var countedAliasReference = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("identifier") == "Microsoft.Network/virtualNetworks/subnets[*].name");
            countedAliasReference["referencedCountExpressionScope"]!["type"]!.Value<string>().Should().Be("Field");
            countedAliasReference["referencedCountExpressionScope"]!["identifier"]!.Value<string>()
                .Should().Be("Microsoft.Network/virtualNetworks/subnets[*]");
        }

        [Fact]
        public void RegoPolicyProjection_ExternalEvaluationSettings_LinkToAllModeledChildren()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var properties = RegoPolicyProjectionTests.Single(nodes, node => node.Value<string>("kind") == "PolicyDefinitionProperties");
            var settings = nodes[properties.Value<int>("externalEvaluationEnforcementSettingsId")];

            settings.Value<string>("kind").Should().Be("ExternalEvaluationEnforcementSettings");
            nodes[settings.Value<int>("missingTokenActionId")].Value<string>("name").Should().Be("missingTokenAction");
            nodes[settings.Value<int>("resultLifespanId")].Value<string>("name").Should().Be("resultLifespan");
            nodes[settings.Value<int>("roleDefinitionIdsId")].Value<string>("name").Should().Be("roleDefinitionIds");

            var endpoint = nodes[settings.Value<int>("endpointSettingsId")];
            endpoint.Value<string>("kind").Should().Be("EndpointSettings");
            nodes[endpoint.Value<int>("kindId")].Value<string>("name").Should().Be("kind");
            nodes[endpoint.Value<int>("detailsId")].Value<string>("name").Should().Be("details");
        }

        [Fact]
        public void RegoPolicyProjection_ApiVersionOrder_IsDistinctAndOrderedOldestToNewest()
        {
            var input = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition);

            var apiVersions = input["apiVersionOrder"]!.Values<string>().ToArray();

            var mentioned = input["nodes"]!
                .SelectMany(node => node["resourcePropertyMetadata"] ?? new JArray())
                .SelectMany(group => group["apiVersions"]!.Values<string>())
                .Distinct();

            apiVersions.Should().NotBeEmpty().And.OnlyHaveUniqueItems();
            apiVersions.Should().BeEquivalentTo(mentioned);

            // Rego rules order API versions by their position here, so the order has to be the resource
            // metadata catalog's - which is not the order the version strings sort in.
            apiVersions.Should().BeInAscendingOrder(SuffixAwareApiVersionComparer.Instance);
        }

        [Fact]
        public void RegoPolicyProjection_CarriesTheRawPolicyAndFilePath()
        {
            var definition = RegoPolicyProjectionTests.Parse(RegoPolicyProjectionTests.PolicyDefinition);

            var input = RegoPolicyProjection.Build(
                RegoPolicyProjectionTests.PolicyDefinition,
                definition,
                filePath: "/policies/policy.json");

            input.Value<string>("filePath").Should().Be("/policies/policy.json");
            input["policy"]!["properties"]!.Value<string>("mode").Should().Be("Indexed");
        }

        private static JObject Project(string policyDefinition)
        {
            return RegoPolicyProjection.Build(
                policyDefinition,
                RegoPolicyProjectionTests.Parse(policyDefinition),
                filePath: null);
        }

        private static PolicyDefinition Parse(string policyDefinition)
        {
            var definitionObject = policyDefinition.FromJson<PolicyDefinitionObject>(settings: PolicySerializerSettings.Settings);

            return new PolicyDefinition(definitionObject, RegoPolicyProjectionTests.TypeMetadata);
        }

        private static JToken Single(JToken nodes, System.Func<JToken, bool> predicate)
        {
            return nodes.Where(predicate).Should().ContainSingle().Subject;
        }

        /// <summary>
        /// Every id below a node, reached by following <c>childIds</c> and sorted.
        /// </summary>
        private static int[] Descendants(int[][] childIds, int id)
        {
            return childIds[id]
                .SelectMany(childId => RegoPolicyProjectionTests.Descendants(childIds, childId).Prepend(childId))
                .OrderBy(descendant => descendant)
                .ToArray();
        }
    }
}

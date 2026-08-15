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
        public void RegoPolicyProjection_LeafCondition_LinksItsFieldAndOperator()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var leaf = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("kind") == "LeafCondition" &&
                node.Value<string>("path") == "properties.policyRule.if.allOf[0]");

            var field = nodes[leaf.Value<int>("fieldId")];
            field.Value<string>("name").Should().Be("field");
            field.Value<string>("value").Should().Be("type");
            field.Value<bool>("hasLiteralValue").Should().BeTrue();

            var fieldReference = nodes[field.Value<int>("fieldReferenceId")];
            fieldReference.Value<string>("kind").Should().Be("Reference");
            fieldReference.Value<string>("identifier").Should().Be("type");
            fieldReference.Value<bool>("isResolvedFieldReference").Should().BeTrue();

            var conditionOperator = nodes[leaf.Value<int>("operatorId")];
            conditionOperator.Value<string>("name").Should().Be("equals");
            conditionOperator.Value<string>("value").Should().Be("Microsoft.Storage/storageAccounts");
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
            expression.Value<string>("parameterName").Should().Be("effect");
        }

        [Fact]
        public void RegoPolicyProjection_Reference_ProjectsAliasMetadataAndPropertySelectionPath()
        {
            var nodes = RegoPolicyProjectionTests.Project(RegoPolicyProjectionTests.PolicyDefinition)["nodes"]!;

            var alias = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("identifier") == "Microsoft.Storage/storageAccounts/minimumTlsVersion");

            var metadata = alias["resourcePropertyMetadata"]!;
            metadata.Should().NotBeEmpty();
            metadata.Should().OnlyContain(group => group.Value<string>("resourceType") == "Microsoft.Storage/storageAccounts");
            metadata.Should().OnlyContain(group => group.Value<string>("aliasDefaultPath") == "properties.minimumTlsVersion");
            metadata.Should().Contain(group => group.Value<bool>("exists") && group.Value<string>("type") == "String");

            var requestContext = RegoPolicyProjectionTests.Single(nodes, node =>
                node.Value<string>("referenceKind") == "RequestContextProperty");

            requestContext["propertySelectionPath"]!.Value<bool>("isResolved").Should().BeTrue();
            requestContext["propertySelectionPath"]!["path"].Should().BeEquivalentTo(new JArray("identity", "claims", "oid"));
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
    }
}

// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Tests
{
    using System;
    using System.Linq;
    using FluentAssertions;
    using global::Azure.Deployments.ResourceMetadata.Offline;
    using Microsoft.Azure.Policy.PolicyLinter.Core;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Metadata;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Rules.Contracts;
    using Xunit;

    /// <summary>
    /// Verifies that the Rego rule bundle in <c>rego-rules/</c> reports what the C# rules report.
    /// </summary>
    /// <remarks>
    /// The bundle is an executable second expression of the same rule set, so the assertion is a
    /// comparison against the C# rules rather than a restatement of each rule's expected output: the
    /// rule tests in <c>RuleTests/</c> already pin those down. The tests are skipped when the regorus
    /// executable isn't installed, which is also how the CLI treats a missing regorus.
    /// </remarks>
    public class RegoRuleBundleTests
    {
        private static readonly ITypeMetadata TypeMetadata = new TypeMetadata(
            metadataProvider: new OfflineMetadataProvider(),
            aliasResolver: new AliasResolver());

        /// <summary>
        /// Policies that between them trigger every rule the linter ships. Each one is dense on
        /// purpose: a rule that fires next to its neighbors is where a port drifts.
        /// </summary>
        private static readonly (string Scenario, string PolicyDefinition)[] TestPolicies = new[]
        {
            (
                "quantifiers and operators",
                @"{
                    ""properties"": {
                      ""mode"": ""All"",
                      ""policyRule"": {
                        ""if"": {
                          ""allOf"": [
                            { ""allOf"": [ { ""field"": ""name"", ""like"": ""prod"" }, { ""field"": ""kind"", ""matchInsensitively"": ""web"" } ] },
                            { ""anyOf"": [ { ""field"": ""location"", ""equals"": ""eastus"" } ] },
                            { ""anyOf"": [ { ""field"": ""location"", ""equals"": ""westus"" }, { ""field"": ""Location"", ""equals"": ""westus2"" } ] },
                            { ""allOf"": [ { ""field"": ""tags.env"", ""notEquals"": ""dev"" }, { ""field"": ""tags.env"", ""notEquals"": ""test"" } ] },
                            { ""field"": ""type"", ""contains"": ""Microsoft.Storage"" }
                          ]
                        },
                        ""then"": { ""effect"": ""deny"" }
                      }
                    }
                  }"
            ),
            (
                "parameters",
                @"{
                    ""properties"": {
                      ""mode"": ""All"",
                      ""parameters"": {
                        ""effect"": { ""type"": ""String"" },
                        ""unused"": { ""type"": ""String"", ""metadata"": { ""description"": ""  "" } }
                      },
                      ""policyRule"": {
                        ""if"": { ""value"": ""[parameters('missingParameter')]"", ""equals"": ""x"" },
                        ""then"": { ""effect"": ""[parameters('effect')]"" }
                      }
                    }
                  }"
            ),
            (
                "request context and tryGet",
                @"{
                    ""properties"": {
                      ""mode"": ""All"",
                      ""policyRule"": {
                        ""if"": {
                          ""allOf"": [
                            { ""value"": ""[tryGet(requestContext().identity, 'claims', 'oid')]"", ""equals"": ""x"" },
                            { ""value"": ""[requestContext().identity.claims.groups]"", ""notEquals"": ""y"" },
                            { ""field"": ""name"", ""equals"": ""[tryGet(requestContext().identity, 'claims')]"" }
                          ]
                        },
                        ""then"": { ""effect"": ""audit"" }
                      }
                    }
                  }"
            ),
            (
                "field aliases",
                @"{
                    ""properties"": {
                      ""mode"": ""Indexed"",
                      ""policyRule"": {
                        ""if"": {
                          ""allOf"": [
                            { ""field"": ""Microsoft.Storage/storageAccounts/privateEndpointConnections"", ""equals"": ""Something"" },
                            { ""field"": ""Microsoft.DataFactory/factories/triggers/BlobTrigger.typeProperties.folderPath"", ""equals"": ""Something"" },
                            { ""field"": ""Microsoft.DocumentDB/databaseAccounts/ipRangeFilter"", ""equals"": ""Allow"" },
                            { ""field"": ""Microsoft.KeyVault/vaults/softDeleteRetentionInDays"", ""equals"": ""5"" },
                            { ""field"": ""Microsoft.Web/sites/httpsOnly"", ""greater"": 5 },
                            { ""field"": ""Microsoft.Network/virtualNetworks/subnets[*].networkSecurityGroup.networkInterfaces[*].ipConfigurations[*].virtualNetworkTaps[*].destinationLoadBalancerFrontEndIPConfiguration.privateIPAddressVersion"", ""exists"": ""true"" }
                          ]
                        },
                        ""then"": { ""effect"": ""modify"" }
                      }
                    }
                  }"
            ),
            (
                "parameterized effect",
                @"{
                    ""properties"": {
                      ""mode"": ""All"",
                      ""parameters"": {
                        ""effect"": {
                          ""type"": ""String"",
                          ""allowedValues"": [ ""Modify"", ""DeployIfNotExists"", ""Disabled"" ],
                          ""defaultValue"": ""Modify"",
                          ""metadata"": { ""displayName"": ""Effect"", ""description"": ""The effect."" }
                        }
                      },
                      ""policyRule"": {
                        ""if"": { ""field"": ""type"", ""equals"": ""Microsoft.Storage/storageAccounts"" },
                        ""then"": { ""effect"": ""[parameters('effect')]"" }
                      }
                    }
                  }"
            ),
            (
                "stringified and date operands",
                @"{
                    ""properties"": {
                      ""mode"": ""All"",
                      ""policyRule"": {
                        ""if"": {
                          ""allOf"": [
                            { ""field"": ""type"", ""like"": 5 },
                            { ""field"": ""Microsoft.KeyVault/vaults/softDeleteRetentionInDays"", ""greater"": ""2024-01-01T00:00:00Z"" },
                            { ""field"": ""Microsoft.KeyVault/vaults/softDeleteRetentionInDays"", ""less"": ""2024-02-30T00:00:00Z"" }
                          ]
                        },
                        ""then"": { ""effect"": ""audit"" }
                      }
                    }
                  }"
            ),
            (
                "double negated role assignment type",
                @"{
                    ""properties"": {
                      ""mode"": ""All"",
                      ""policyRule"": {
                        ""if"": { ""not"": { ""not"": { ""field"": ""type"", ""like"": ""Microsoft.Authorization/roleAssignment*"" } } },
                        ""then"": { ""effect"": ""deny"" }
                      }
                    }
                  }"
            ),
        };

        public static TheoryData<string, string> Policies()
        {
            var policies = new TheoryData<string, string>();
            foreach (var policy in RegoRuleBundleTests.TestPolicies)
            {
                policies.Add(policy.Scenario, policy.PolicyDefinition);
            }

            return policies;
        }

        [Theory]
        [MemberData(nameof(RegoRuleBundleTests.Policies))]
        public void RegoRuleBundle_ReportsTheSameFindingsAsTheCSharpRules(string scenario, string policyDefinition)
        {
            scenario.Should().NotBeEmpty();
            RegoRuleBundle.EnsureEvaluable();

            var regoResults = RegoRuleBundle.Lint(RegoRuleBundleTests.TypeMetadata, policyDefinition);
            var expected = RegoRuleBundleTests.LintWithCSharpRules(policyDefinition);

            expected.Should().NotBeEmpty("a policy that triggers no rule proves nothing about the port");
            regoResults.Should().BeEquivalentTo(expected);
        }

        [Fact]
        public void RegoRuleBundle_CoversEveryRuleTheLinterShips()
        {
            RegoRuleBundle.EnsureEvaluable();

            var reported = RegoRuleBundleTests.TestPolicies
                .SelectMany(policy => RegoRuleBundle.Lint(RegoRuleBundleTests.TypeMetadata, policy.PolicyDefinition))
                .Select(result => result.RuleIdentifier)
                .ToHashSet(StringComparer.Ordinal);

            var shipped = RegoRuleBundleTests.CSharpRules()
                .Select(rule => rule.Identifier)
                .ToHashSet(StringComparer.Ordinal);

            reported.Should().Contain(shipped);
            reported.Should().Contain(RegoRuleBundle.RuleIdentifiers, "every rule file in the bundle is a rule the tests exercise");
        }

        private static LinterOutput[] LintWithCSharpRules(string policyDefinition)
        {
            var linter = new PolicyLinter(rules: RegoRuleBundleTests.CSharpRules(), metadata: RegoRuleBundleTests.TypeMetadata);

            return linter.Lint(policyDefinition);
        }

        private static ILinterRule[] CSharpRules()
        {
            return typeof(ILinterRule).Assembly
                .GetTypes()
                .Where(type => !type.IsAbstract && !type.IsInterface && typeof(ILinterRule).IsAssignableFrom(type))
                .Select(type => (ILinterRule)Activator.CreateInstance(type)!)
                .ToArray();
        }
    }
}

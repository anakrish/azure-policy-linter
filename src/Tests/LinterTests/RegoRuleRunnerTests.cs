// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Tests
{
    using System;
    using System.IO;
    using FluentAssertions;
    using global::Azure.Deployments.ResourceMetadata.Offline;
    using Microsoft.Azure.Policy.PolicyLinter.Core;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Metadata;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Rules.Contracts;
    using Xunit;

    /// <summary>
    /// Tests for <see cref="RegoRuleRunner"/>, which evaluates a Rego bundle in an external regorus process.
    /// </summary>
    public class RegoRuleRunnerTests
    {
        private const string PolicyDefinition = @"
            {
              ""properties"": {
                ""policyRule"": {
                  ""if"": { ""field"": ""type"", ""equals"": ""Microsoft.Storage/storageAccounts"" },
                  ""then"": { ""effect"": ""deny"" }
                }
              }
            }";

        [Fact]
        public void RegoRuleRunner_MissingRulesDirectory_Throws()
        {
            var missingDirectory = Path.Combine(Path.GetTempPath(), $"policy-linter-rego-{Guid.NewGuid():N}");

            Action construct = () => new RegoRuleRunner(rulesDirectory: missingDirectory);

            construct.Should().Throw<DirectoryNotFoundException>().WithMessage($"*{missingDirectory}*");
        }

        [Fact]
        public void RegoRuleRunner_RulesDirectoryWithoutRegoFiles_Throws()
        {
            using var directory = new TemporaryDirectory();
            File.WriteAllText(Path.Combine(directory.Path, "notes.txt"), "not a rule");

            Action construct = () => new RegoRuleRunner(rulesDirectory: directory.Path);

            construct.Should().Throw<InvalidOperationException>().WithMessage("*contains no .rego files*");
        }

        [Fact]
        public void RegoRuleRunner_BundleThatFailsToEvaluate_ReportsTheRegorusError()
        {
            using var directory = new TemporaryDirectory();
            File.WriteAllText(Path.Combine(directory.Path, "broken.rego"), "package policy_linter\n\nfindings := this is not rego\n");

            var linter = new PolicyLinter(
                rules: Array.Empty<ILinterRule>(),
                metadata: new TypeMetadata(metadataProvider: new OfflineMetadataProvider(), aliasResolver: new AliasResolver()),
                regoRules: RegoRuleRunnerTests.Runner(directory.Path));

            Action lint = () => linter.Lint(RegoRuleRunnerTests.PolicyDefinition);

            lint.Should().Throw<InvalidOperationException>().WithMessage("*regorus failed*");
        }

        private static RegoRuleRunner Runner(string rulesDirectory)
        {
            try
            {
                return new RegoRuleRunner(rulesDirectory: rulesDirectory);
            }
            catch (InvalidOperationException exception)
            {
                Assert.Skip($"The regorus executable isn't available: {exception.Message}");
                throw;
            }
        }

        private sealed class TemporaryDirectory : IDisposable
        {
            public TemporaryDirectory()
            {
                this.Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"policy-linter-rego-{Guid.NewGuid():N}");
                Directory.CreateDirectory(this.Path);
            }

            public string Path { get; }

            public void Dispose()
            {
                Directory.Delete(this.Path, recursive: true);
            }
        }
    }
}

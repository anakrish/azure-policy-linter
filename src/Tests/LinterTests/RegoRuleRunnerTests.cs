// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Tests
{
    using System;
    using System.IO;
    using System.Linq;
    using FluentAssertions;
    using global::Azure.Deployments.ResourceMetadata.Offline;
    using Microsoft.Azure.Policy.PolicyLinter.Core;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Metadata;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Rules.CommonRules;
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
        public void RegoRuleRunner_BundleThatFailsToEvaluate_ReportsTheErrorWithoutLosingTheOtherFindings()
        {
            using var directory = new TemporaryDirectory();
            File.WriteAllText(Path.Combine(directory.Path, "broken.rego"), "package policy_linter\n\nfindings := this is not rego\n");

            var linter = new PolicyLinter(
                rules: new ILinterRule[] { new HardCodedPolicyEnforcementEffect() },
                metadata: new TypeMetadata(metadataProvider: new OfflineMetadataProvider(), aliasResolver: new AliasResolver()),
                regoRules: RegoRuleRunnerTests.Runner(directory.Path));

            var results = linter.Lint(RegoRuleRunnerTests.PolicyDefinition);

            // The bundle adds rules, it doesn't replace them, so a bundle that won't evaluate costs the
            // caller one extra finding rather than every finding for the file.
            results.Select(result => result.RuleIdentifier).Should().Equal("hard-coded-policy-enforcement-effect", "system-rule");
            results[1].Should().BeEquivalentTo(
                new LinterOutput(
                    RuleIdentifier: "system-rule",
                    Title: "Rego Rule Evaluation Failure",
                    Severity: Severity.Critical,
                    Category: Category.Linter,
                    Description: string.Empty),
                options => options.Excluding(output => output.Description));
            results[1].Description.Should().StartWith("Failed to evaluate the Rego rule bundle: regorus exited with code");
            results[1].Description.Should().EndWith("The findings from the linter's own rules are unaffected.");
        }

        [Fact]
        public void RegoRuleRunner_BundleThatDoesNotReturnFindings_ReportsTheContractViolation()
        {
            var results = RegoRuleRunnerTests.LintWithBundle("package policy_linter\n\nfindings := \"not an array\"\n");

            results.Should().ContainSingle().Which.Description.Should().Be(
                "Failed to evaluate the Rego rule bundle: data.policy_linter.findings must be an array of finding objects. " +
                "The findings from the linter's own rules are unaffected.");
        }

        [Fact]
        public void RegoRuleRunner_FindingWithASeverityOverride_ReportsThatSeverity()
        {
            // A rule that grades its findings reports at a severity its metadata doesn't name, and the
            // runner has to hand the caller what the rule emitted.
            var results = RegoRuleRunnerTests.LintWithBundle(
                @"package policy_linter

import data.policy_linter.lib.report

rule := {
	""id"": ""graded-rule"",
	""title"": ""Graded Rule"",
	""category"": ""ResourceFields"",
	""severity"": ""Informational"",
}

findings := [report.finding_with_severity(rule, then_expression, ""The rule graded this finding."", ""Critical"")]

then_expression := input.nodes[input.nodesByKind.ThenExpression[0]]
");

            results.Should().ContainSingle().Which.Should().BeEquivalentTo(
                new LinterOutput(
                    RuleIdentifier: "graded-rule",
                    Title: "Graded Rule",
                    Severity: Severity.Critical,
                    Category: Category.ResourceFields,
                    LineNumber: 6,
                    LinePosition: 27,
                    Description: "The rule graded this finding.",
                    Path: "properties.policyRule.then",
                    DocumentationUrl: "https://github.com/Azure/azure-policy-linter/blob/main/docs/Rules/graded-rule.md"));
        }

        [Fact]
        public void RegoRuleRunner_FindingWithAnUnknownSeverity_ReportsTheContractViolation()
        {
            // Grading the finding down to a warning would turn a typo in an override into a finding nobody
            // notices.
            var results = RegoRuleRunnerTests.LintWithBundle(
                "package policy_linter\n\nfindings := [{\"ruleId\": \"graded-rule\", \"severity\": \"Blocking\"}]\n");

            results.Should().ContainSingle().Which.Description.Should().Be(
                "Failed to evaluate the Rego rule bundle: a finding reports the severity 'Blocking', " +
                "which is not one of the linter's severity values. " +
                "The findings from the linter's own rules are unaffected.");
        }

        [Fact]
        public void RegoRuleRunner_FindingWithoutASeverity_IsReportedAsAWarning()
        {
            var results = RegoRuleRunnerTests.LintWithBundle(
                "package policy_linter\n\nfindings := [{\"ruleId\": \"graded-rule\"}]\n");

            results.Should().ContainSingle().Which.Severity.Should().Be(Severity.Warning);
        }

        [Fact]
        public void RegoRuleRunner_FindingWithoutRuleId_ReportsTheContractViolation()
        {
            var results = RegoRuleRunnerTests.LintWithBundle(
                "package policy_linter\n\nfindings := [{\"title\": \"Missing Id\", \"category\": \"Misc\"}]\n");

            results.Should().ContainSingle().Which.Description.Should().Be(
                "Failed to evaluate the Rego rule bundle: a finding must include a non-empty 'ruleId' value. " +
                "The findings from the linter's own rules are unaffected.");
        }

        [Fact]
        public void RegoRuleRunner_FindingWithAnUnknownCategory_ReportsTheContractViolation()
        {
            var results = RegoRuleRunnerTests.LintWithBundle(
                "package policy_linter\n\nfindings := [{\"ruleId\": \"x\", \"title\": \"X\", \"category\": \"Unknown\"}]\n");

            results.Should().ContainSingle().Which.Description.Should().Be(
                "Failed to evaluate the Rego rule bundle: a finding reports the category 'Unknown', " +
                "which is not one of the linter's category values. " +
                "The findings from the linter's own rules are unaffected.");
        }

        /// <summary>
        /// Lints the test policy with a one-file bundle. The shipped bundle's <c>lib/report.rego</c> is
        /// copied in alongside it, so a bundle under test composes its findings the way a shipped rule does.
        /// </summary>
        /// <param name="bundle">The Rego source of the bundle under test.</param>
        private static LinterOutput[] LintWithBundle(string bundle)
        {
            using var directory = new TemporaryDirectory();
            File.WriteAllText(Path.Combine(directory.Path, "bundle.rego"), bundle);
            Directory.CreateDirectory(Path.Combine(directory.Path, "lib"));
            File.Copy(
                Path.Combine(RegoRuleBundle.Directory, "lib", "report.rego"),
                Path.Combine(directory.Path, "lib", "report.rego"));

            var linter = new PolicyLinter(
                rules: Array.Empty<ILinterRule>(),
                metadata: new TypeMetadata(metadataProvider: new OfflineMetadataProvider(), aliasResolver: new AliasResolver()),
                regoRules: RegoRuleRunnerTests.Runner(directory.Path));

            return linter.Lint(RegoRuleRunnerTests.PolicyDefinition);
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

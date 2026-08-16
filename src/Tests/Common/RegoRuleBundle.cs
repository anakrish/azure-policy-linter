// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Tests
{
    using System;
    using System.IO;
    using System.Linq;
    using Microsoft.Azure.Policy.PolicyLinter.Core;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Metadata;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Rules.Contracts;

    /// <summary>
    /// The Rego expression of the linter's rule set, in <c>rego-rules/</c>.
    /// </summary>
    public static class RegoRuleBundle
    {
        /// <summary>
        /// The runner for the bundle, or null when the regorus executable isn't installed. Probing for
        /// regorus starts a process, so it is done once for the whole test run.
        /// </summary>
        private static readonly Lazy<RegoRuleRunner> Runner = new Lazy<RegoRuleRunner>(() =>
        {
            try
            {
                return new RegoRuleRunner(rulesDirectory: RegoRuleBundle.Directory);
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        });

        /// <summary>
        /// The bundle directory, found by walking up from the test binaries to the repository root.
        /// </summary>
        public static string Directory
        {
            get
            {
                for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
                {
                    var bundle = Path.Combine(directory.FullName, "rego-rules");
                    if (File.Exists(Path.Combine(bundle, "main.rego")))
                    {
                        return bundle;
                    }
                }

                throw new DirectoryNotFoundException("The 'rego-rules' bundle was not found above the test binaries.");
            }
        }

        /// <summary>
        /// Whether the bundle can be evaluated on this machine.
        /// </summary>
        public static bool IsEvaluable => RegoRuleBundle.Runner.Value != null;

        /// <summary>
        /// Throws when the regorus executable isn't available for Rego parity tests.
        /// </summary>
        public static void EnsureEvaluable()
        {
            _ = RegoRuleBundle.Runner.Value
                ?? throw new InvalidOperationException("The regorus executable isn't installed.");
        }

        /// <summary>
        /// The identifiers of the rules the bundle ships, one per rule file.
        /// </summary>
        public static string[] RuleIdentifiers => System.IO.Directory
            .GetFiles(Path.Combine(RegoRuleBundle.Directory, "rules"), "*.rego")
            .Select(file => Path.GetFileNameWithoutExtension(file))
            .ToArray();

        /// <summary>
        /// Lints a policy with the Rego bundle alone.
        /// </summary>
        /// <param name="metadata">The resource type metadata the policy is parsed against.</param>
        /// <param name="rawPolicyDefinition">The raw policy definition.</param>
        /// <param name="filePath">The file path of the policy definition being linted.</param>
        public static LinterOutput[] Lint(ITypeMetadata metadata, string rawPolicyDefinition, string filePath = null)
        {
            var runner = RegoRuleBundle.Runner.Value
                ?? throw new InvalidOperationException("The regorus executable isn't installed.");

            return new PolicyLinter(rules: Array.Empty<ILinterRule>(), metadata: metadata, regoRules: runner)
                .Lint(rawPolicyDefinition, filePath);
        }
    }
}

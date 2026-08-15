// ------------------------------------------------------------
// Copyright (c) Microsoft Corporation.  All rights reserved.
// Licensed under the MIT License.
// ------------------------------------------------------------

namespace Microsoft.Azure.Policy.PolicyLinter.Core
{
    using System;
    using System.ComponentModel;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Expressions;
    using Microsoft.Azure.Policy.PolicyLinter.Core.Rules.Contracts;
    using Newtonsoft.Json;
    using Newtonsoft.Json.Linq;

    /// <summary>
    /// Evaluates Rego rules in an external regorus process.
    /// </summary>
    public sealed class RegoRuleRunner
    {
        private readonly string executablePath;
        private readonly string rulesDirectory;
        private readonly string[] ruleFiles;

        /// <summary>
        /// Initializes a new instance of the <see cref="RegoRuleRunner"/> class.
        /// </summary>
        /// <param name="rulesDirectory">The directory containing Rego bundles.</param>
        /// <param name="executablePath">An optional path to the regorus executable.</param>
        public RegoRuleRunner(string rulesDirectory, string? executablePath = null)
        {
            if (!Directory.Exists(rulesDirectory))
            {
                throw new DirectoryNotFoundException($"The Rego rules directory does not exist: {rulesDirectory}");
            }

            this.rulesDirectory = Path.GetFullPath(rulesDirectory);

            // regorus' --bundles option only picks up the files directly inside a directory, so the bundle
            // is passed as an explicit, stably ordered file list instead.
            this.ruleFiles = Directory
                .GetFiles(this.rulesDirectory, "*.rego", SearchOption.AllDirectories)
                .OrderBy(file => file, StringComparer.Ordinal)
                .ToArray();
            if (this.ruleFiles.Length == 0)
            {
                throw new InvalidOperationException($"The Rego rules directory contains no .rego files: {rulesDirectory}");
            }

            this.executablePath = RegoRuleRunner.FindExecutable(executablePath)
                ?? throw new InvalidOperationException(
                    "Rego rules were specified, but the 'regorus' executable could not be found. " +
                    "Install regorus or set REGORUS_PATH.");
        }

        /// <summary>
        /// Evaluates all Rego rules and converts their findings to linter outputs.
        /// </summary>
        public LinterOutput[] Evaluate(string rawPolicyDefinition, PolicyDefinition policyDefinition, string? filePath)
        {
            var inputPath = Path.Combine(Path.GetTempPath(), $"policy-linter-rego-{Guid.NewGuid():N}.json");
            try
            {
                var input = RegoPolicyProjection.Build(rawPolicyDefinition, policyDefinition, filePath);
                File.WriteAllText(inputPath, input.ToString(Formatting.None));

                var startInfo = new ProcessStartInfo
                {
                    FileName = this.executablePath,
                    WorkingDirectory = this.rulesDirectory,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                startInfo.ArgumentList.Add("eval");
                foreach (var ruleFile in this.ruleFiles)
                {
                    startInfo.ArgumentList.Add("--data");
                    startInfo.ArgumentList.Add(ruleFile);
                }

                startInfo.ArgumentList.Add("--input");
                startInfo.ArgumentList.Add(inputPath);
                startInfo.ArgumentList.Add("data.policy_linter.findings");

                using var process = Process.Start(startInfo)
                    ?? throw new InvalidOperationException("Failed to start the regorus process.");
                var output = process.StandardOutput.ReadToEnd();
                var error = process.StandardError.ReadToEnd();
                process.WaitForExit();

                if (process.ExitCode != 0)
                {
                    throw new InvalidOperationException($"regorus failed with exit code {process.ExitCode}: {error.Trim()}");
                }

                return RegoRuleRunner.ParseFindings(output);
            }
            finally
            {
                if (File.Exists(inputPath))
                {
                    File.Delete(inputPath);
                }
            }
        }

        private static string? FindExecutable(string? explicitPath)
        {
            var candidates = new List<string>();
            if (!string.IsNullOrWhiteSpace(explicitPath))
            {
                candidates.Add(explicitPath);
            }

            var configuredPath = Environment.GetEnvironmentVariable("REGORUS_PATH");
            if (!string.IsNullOrWhiteSpace(configuredPath))
            {
                candidates.Add(configuredPath);
            }

            candidates.Add("regorus");
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(home))
            {
                candidates.Add(Path.Combine(home, ".cargo", "bin", "regorus"));
            }

            foreach (var candidate in candidates)
            {
                try
                {
                    if (Path.IsPathRooted(candidate) && File.Exists(candidate))
                    {
                        return candidate;
                    }

                    var probe = new ProcessStartInfo
                    {
                        FileName = candidate,
                        ArgumentList = { "--version" },
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    };
                    using var process = Process.Start(probe);
                    if (process != null)
                    {
                        process.WaitForExit(2000);
                        if (process.HasExited)
                        {
                            return candidate;
                        }
                    }
                }
                catch (Exception ex) when (
                    ex is Win32Exception ||
                    ex is InvalidOperationException ||
                    ex is FileNotFoundException)
                {
                    // Continue probing the documented locations.
                }
            }

            return null;
        }

        private static LinterOutput[] ParseFindings(string output)
        {
            var token = JToken.Parse(output);
            if (token["result"] is JArray results &&
                results.FirstOrDefault()?["expressions"] is JArray expressions &&
                expressions.FirstOrDefault()?["value"] is JToken value)
            {
                token = value;
            }

            var findings = token.Type == JTokenType.Object && token["findings"] != null
                ? token["findings"]!
                : token;

            if (findings.Type != JTokenType.Array)
            {
                throw new InvalidOperationException("Rego must return an array of finding objects from data.policy_linter.findings.");
            }

            return findings
                .Children<JObject>()
                .Select(finding => new LinterOutput(
                    RuleIdentifier: finding.Value<string>("ruleId") ?? finding.Value<string>("ruleIdentifier") ?? "rego-rule",
                    Title: finding.Value<string>("title") ?? "Rego Rule Finding",
                    Category: RegoRuleRunner.ParseEnum<Category>(finding.Value<string>("category"), Category.Misc),
                    Severity: RegoRuleRunner.ParseEnum<Severity>(finding.Value<string>("severity"), Severity.Warning),
                    LineNumber: finding.Value<int?>("lineNumber"),
                    LinePosition: finding.Value<int?>("linePosition"),
                    Description: finding.Value<string>("description") ?? finding.Value<string>("message") ?? string.Empty,
                    Path: finding.Value<string>("path") ?? string.Empty,
                    DocumentationUrl: finding.Value<string>("documentationUrl") ?? string.Empty,
                    Details: finding["details"]?.DeepClone()))
                .ToArray();
        }

        private static T ParseEnum<T>(string? value, T fallback)
            where T : struct
        {
            return Enum.TryParse(value, ignoreCase: true, out T parsed) ? parsed : fallback;
        }
    }
}

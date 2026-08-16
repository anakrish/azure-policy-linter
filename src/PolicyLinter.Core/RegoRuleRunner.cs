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
        private static readonly TimeSpan EvaluationTimeout = TimeSpan.FromSeconds(30);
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
                if (!process.WaitForExit((int)RegoRuleRunner.EvaluationTimeout.TotalMilliseconds))
                {
                    try
                    {
                        process.Kill(entireProcessTree: true);
                    }
                    catch (InvalidOperationException)
                    {
                        // The process exited after the timeout check and before Kill.
                    }

                    throw new LinterException(BuiltinLinterOutputs.RegoRuleEvaluationFailure(
                        $"regorus did not complete within {RegoRuleRunner.EvaluationTimeout.TotalSeconds:0} seconds"));
                }

                if (process.ExitCode != 0)
                {
                    throw new LinterException(BuiltinLinterOutputs.RegoRuleEvaluationFailure(
                        $"regorus exited with code {process.ExitCode}: {error.Trim()}"));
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
                throw new LinterException(BuiltinLinterOutputs.RegoRuleEvaluationFailure(
                    "data.policy_linter.findings must be an array of finding objects"));
            }

            return findings
                .Children<JObject>()
                .Select(finding => new LinterOutput(
                    RuleIdentifier: RegoRuleRunner.ReadRequiredString(finding, "ruleId"),
                    Title: RegoRuleRunner.ReadRequiredString(finding, "title"),
                    Category: RegoRuleRunner.ParseEnumStrict<Category>(finding, "category"),
                    Severity: RegoRuleRunner.ParseSeverity(finding.Value<string>("severity")),
                    LineNumber: finding.Value<int?>("lineNumber"),
                    LinePosition: finding.Value<int?>("linePosition"),
                    Description: finding.Value<string>("description") ?? finding.Value<string>("message") ?? string.Empty,
                    Path: finding.Value<string>("path") ?? string.Empty,
                    DocumentationUrl: finding.Value<string>("documentationUrl") ?? string.Empty,
                    Details: finding["details"]?.DeepClone()))
                .ToArray();
        }

        private static string ReadRequiredString(JObject finding, string fieldName)
        {
            var value = finding.Value<string>(fieldName);
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value;
            }

            throw new LinterException(BuiltinLinterOutputs.RegoRuleEvaluationFailure(
                $"a finding must include a non-empty '{fieldName}' value"));
        }

        private static T ParseEnumStrict<T>(JObject finding, string fieldName)
            where T : struct
        {
            var value = RegoRuleRunner.ReadRequiredString(finding, fieldName);
            return Enum.TryParse(value, ignoreCase: true, out T parsed) && Enum.IsDefined(parsed)
                ? parsed
                : throw new LinterException(BuiltinLinterOutputs.RegoRuleEvaluationFailure(
                    $"a finding reports the {fieldName} '{value}', which is not one of the linter's {fieldName} values"));
        }

        /// <summary>
        /// Reads the severity a finding reports at.
        /// </summary>
        /// <remarks>
        /// A rule's severity is usually its own metadata, but a finding may carry a severity the rule chose
        /// for that finding. The reported severity is therefore taken as written, and a name that isn't a
        /// <see cref="Severity"/> value is a contract violation: falling back would silently report an
        /// override as a warning. A finding that names no severity at all is reported as a warning.
        /// </remarks>
        /// <param name="severity">The severity name the finding carries, if any.</param>
        private static Severity ParseSeverity(string? severity)
        {
            if (severity == null)
            {
                return Severity.Warning;
            }

            return Enum.TryParse(severity, ignoreCase: true, out Severity parsed) && Enum.IsDefined(parsed)
                ? parsed
                : throw new LinterException(BuiltinLinterOutputs.RegoRuleEvaluationFailure(
                    $"a finding reports the severity '{severity}', which is not one of the linter's severity values"));
        }
    }
}

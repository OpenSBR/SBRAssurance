using System;
using Xunit;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// A test that describes the CORRECT behaviour for a known bug (see tests/KNOWN-BUGS.md).
/// Skipped by default, so the baseline stays green. Set OPENSBR_RUN_KNOWN_BUGS=1 to run these tests: while the bug
/// exists they must fail. When a bug is fixed, replace the attribute with [Fact] and the test becomes its regression test.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class KnownBugFactAttribute : FactAttribute
{
    public const string RunVariable = "OPENSBR_RUN_KNOWN_BUGS";

    public KnownBugFactAttribute(string bug)
    {
        Bug = bug;
        if (Environment.GetEnvironmentVariable(RunVariable) != "1")
            Skip = $"Known bug {bug} (tests/KNOWN-BUGS.md). Set {RunVariable}=1 to run.";
    }

    public string Bug { get; }
}

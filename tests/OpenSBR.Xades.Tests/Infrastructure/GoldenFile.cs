using System;
using System.IO;
using System.Linq;
using System.Text;
using Xunit;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// Byte-exact comparison with committed golden files.
///
/// - Golden file missing: the actual output is written as the golden file and the test fails, so it gets reviewed before it's committed.
/// - Output differs: the actual output is written next to the golden file as *.received.* (git-ignored) and the test fails.
/// - Environment variable OPENSBR_UPDATE_GOLDEN=1: golden files are overwritten. Use only for intended changes, and review the diff.
/// </summary>
internal static class GoldenFile
{
    private const string UpdateVariable = "OPENSBR_UPDATE_GOLDEN";

    public static void AssertMatches(string fileName, string actual)
    {
        AssertMatches(fileName, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(actual));
    }

    public static void AssertMatches(string fileName, byte[] actual)
    {
        string goldenPath = Path.Combine(TestPaths.GoldenDirectory, fileName);
        string receivedPath = Path.Combine(TestPaths.GoldenDirectory,
            Path.GetFileNameWithoutExtension(fileName) + ".received" + Path.GetExtension(fileName));
        bool update = Environment.GetEnvironmentVariable(UpdateVariable) == "1";

        if (update)
        {
            Directory.CreateDirectory(TestPaths.GoldenDirectory);
            File.WriteAllBytes(goldenPath, actual);
            DeleteIfExists(receivedPath);
            return;
        }

        if (!File.Exists(goldenPath))
        {
            Directory.CreateDirectory(TestPaths.GoldenDirectory);
            File.WriteAllBytes(goldenPath, actual);
            Assert.Fail($"Golden file did not exist and has been created: {goldenPath}. Review it, commit it and run the test again.");
        }

        byte[] expected = File.ReadAllBytes(goldenPath);
        if (!expected.SequenceEqual(actual))
        {
            File.WriteAllBytes(receivedPath, actual);
            Assert.Fail($"Output differs from golden file {goldenPath}. Actual output written to {receivedPath}; compare the two files.");
        }

        DeleteIfExists(receivedPath);
    }

    private static void DeleteIfExists(string path)
    {
        if (File.Exists(path))
            File.Delete(path);
    }
}

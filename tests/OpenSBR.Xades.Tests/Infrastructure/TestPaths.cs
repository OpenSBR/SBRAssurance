using System;
using System.IO;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// Locates test data in the source tree, so tests read the committed files and golden files are written next to the sources.
/// </summary>
internal static class TestPaths
{
    private static readonly Lazy<string> _repositoryRoot = new Lazy<string>(FindRepositoryRoot);

    public static string RepositoryRoot => _repositoryRoot.Value;

    public static string TestsDirectory => Path.Combine(RepositoryRoot, "tests");

    public static string CertificatesDirectory => Path.Combine(TestsDirectory, "TestCertificates");

    public static string DocumentsDirectory => Path.Combine(TestsDirectory, "TestData", "Documents");

    /// <summary>The policies shipped with the app (single copy; their digests are pinned in Settings.xml)</summary>
    public static string PoliciesDirectory => Path.Combine(RepositoryRoot, "SBRAssurance", "Policies");

    public static string GoldenDirectory => Path.Combine(TestsDirectory, "OpenSBR.Xades.Tests", "Golden");

    public static string SignaturePolicyV2 => Path.Combine(PoliciesDirectory, "SBR-signature-policy-v2.0.xml");

    public static string Document(string fileName) => Path.Combine(DocumentsDirectory, fileName);

    private static string FindRepositoryRoot()
    {
        DirectoryInfo? directory = new DirectoryInfo(AppDomain.CurrentDomain.BaseDirectory);
        while (directory != null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "SBRAssurance.sln")))
                return directory.FullName;
            directory = directory.Parent;
        }
        throw new InvalidOperationException($"Repository root (containing SBRAssurance.sln) not found above {AppDomain.CurrentDomain.BaseDirectory}.");
    }
}

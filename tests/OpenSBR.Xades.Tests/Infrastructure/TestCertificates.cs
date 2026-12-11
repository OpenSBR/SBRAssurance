using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// Loads the fixed TEST-ONLY certificates from tests/TestCertificates (see the README there).
/// Callers own the returned certificate and must dispose it, so that temporary key containers are removed.
/// </summary>
internal static class TestCertificates
{
    public const string Password = "OpenSBR-test-only";

    public const string SignerA = "test-signer-a";
    public const string SignerB = "test-signer-b";
    /// <summary>Public certificate only: same key as Signer A, other subject and serial number (certificate substitution tests)</summary>
    public const string SignerAReissued = "test-signer-a-reissued";
    public const string SignerNoNonRepudiation = "test-signer-no-nonrepudiation";
    public const string SignerExpired = "test-signer-expired";
    public const string SignerEcdsa = "test-signer-ecdsa";
    public const string IssuingCa = "issuing-ca-g1";
    public const string RootCa = "root-ca-g1";

    public static X509Certificate2 LoadWithPrivateKey(string name)
    {
        return new X509Certificate2(Path.Combine(TestPaths.CertificatesDirectory, name + ".pfx"), Password);
    }

    public static X509Certificate2 LoadPublic(string name)
    {
        return new X509Certificate2(Path.Combine(TestPaths.CertificatesDirectory, name + ".cer"));
    }
}

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// B05: signature policies are loaded from the local copy shipped with the app and checked against the digest pinned in
/// Settings.xml. Nothing is downloaded, at startup, when signing or when checking.
/// </summary>
public sealed class PolicyPinningTests : IDisposable
{
    private const string EmbeddedPolicyDigest = "sVHhN1eqNH/PZ1B6h//ehyC1OwRQOrz/tJ3ZYaRrBgA=";
    private const string PolicyUrl = "http://nltaxonomie.nl/sbr/signature_policy_schema/v2.0/SBR-signature-policy-v2.0.xml";

    private readonly string _tempDirectory = Path.Combine(Path.GetTempPath(), "OpenSBR.Xades.Tests", Guid.NewGuid().ToString("N"));

    public PolicyPinningTests()
    {
        Directory.CreateDirectory(_tempDirectory);
    }

    public void Dispose()
    {
        Directory.Delete(_tempDirectory, recursive: true);
    }

    [Fact]
    public void Settings_ShippedPolicy_HasLocalFileAndPinnedDigest()
    {
        SignPolicyReference reference = Assert.Single(Baseline.LoadSettings().SignaturePolicies);

        Assert.Equal(PolicyUrl, reference.Url);
        Assert.True(File.Exists(reference.FilePath), $"Policy file {reference.FilePath} is not in the output directory");
        Assert.Equal(EmbeddedPolicyDigest, Convert.ToBase64String(reference.Digest));
    }

    /// <summary>The pinned digest is the digest the SBR programme embedded in the policy: the shipped copy is the original.</summary>
    [Fact]
    public void Load_ShippedPolicy_DigestIsTheEmbeddedDigest()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();

        Assert.Equal(EmbeddedPolicyDigest, Convert.ToBase64String(policy.Digest));
        Assert.Equal(PolicyUrl, policy.URL);
    }

    [Fact]
    public void Settings_RelativePolicyPath_IsRelativeToSettingsFile()
    {
        string settingsFile = WriteSettings("<SignaturePolicy file=\"sub/policy.xml\" digest=\"AAAA\">urn:x</SignaturePolicy>");

        SignPolicyReference reference = Assert.Single(Settings.Load(settingsFile).SignaturePolicies);

        Assert.Equal(Path.Combine(_tempDirectory, "sub", "policy.xml"), reference.FilePath);
        Assert.Equal(new byte[] { 0, 0, 0 }, reference.Digest);
    }

    [Theory]
    [InlineData("<SignaturePolicy>http://example.org/policy.xml</SignaturePolicy>", "No local file")]
    [InlineData("<SignaturePolicy file=\"policy.xml\">http://example.org/policy.xml</SignaturePolicy>", "No valid pinned digest")]
    [InlineData("<SignaturePolicy file=\"policy.xml\" digest=\"not base64!\">http://example.org/policy.xml</SignaturePolicy>", "No valid pinned digest")]
    public void Load_IncompleteConfiguration_IsRejectedWithoutDownloading(string policyElement, string expectedMessage)
    {
        SignPolicyReference reference = Assert.Single(Settings.Load(WriteSettings(policyElement)).SignaturePolicies);

        SignPolicyException exception = Assert.Throws<SignPolicyException>(() => SignPolicy.Load(reference, "en"));
        Assert.StartsWith(expectedMessage, exception.Message);
    }

    [Fact]
    public void Load_WrongPinnedDigest_IsRejected()
    {
        SignPolicyReference reference = new SignPolicyReference(PolicyUrl, TestPaths.SignaturePolicyV2, new byte[32]);

        SignPolicyException exception = Assert.Throws<SignPolicyException>(() => SignPolicy.Load(reference, "en"));
        Assert.Contains("not the pinned digest", exception.Message);
    }

    [Fact]
    public void Load_ChangedPolicyFile_IsRejected()
    {
        string changed = File.ReadAllText(TestPaths.SignaturePolicyV2, Encoding.UTF8)
            .Replace("urn:sbr:signature-policy:proof-of-intent-of-practitioner-to-express-an-opinion", "urn:attacker:anything-goes");
        string path = Path.Combine(_tempDirectory, "policy.xml");
        File.WriteAllText(path, changed, new UTF8Encoding(false));

        SignPolicyReference reference = new SignPolicyReference(PolicyUrl, path, Convert.FromBase64String(EmbeddedPolicyDigest));

        Assert.Throws<SignPolicyException>(() => SignPolicy.Load(reference, "en"));
    }

    /// <summary>Only the policy's SignPolicyDigest element is excluded by its own transforms; changing it is allowed.</summary>
    [Fact]
    public void Load_ChangedEmbeddedDigestElement_IsAccepted()
    {
        string changed = File.ReadAllText(TestPaths.SignaturePolicyV2, Encoding.UTF8).Replace(EmbeddedPolicyDigest, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        string path = Path.Combine(_tempDirectory, "policy.xml");
        File.WriteAllText(path, changed, new UTF8Encoding(false));

        SignPolicy policy = SignPolicy.Load(new SignPolicyReference(PolicyUrl, path, Convert.FromBase64String(EmbeddedPolicyDigest)), "en");

        Assert.Equal(EmbeddedPolicyDigest, Convert.ToBase64String(policy.Digest));
    }

    [Fact]
    public void Load_MissingFile_IsRejected()
    {
        SignPolicyReference reference = new SignPolicyReference(PolicyUrl, Path.Combine(_tempDirectory, "missing.xml"), Convert.FromBase64String(EmbeddedPolicyDigest));

        SignPolicyException exception = Assert.Throws<SignPolicyException>(() => SignPolicy.Load(reference, "en"));
        Assert.IsType<FileNotFoundException>(exception.InnerException);
    }

    [Fact]
    public void Load_PolicyWithDtd_IsRejected()
    {
        string xml = File.ReadAllText(TestPaths.SignaturePolicyV2, Encoding.UTF8);
        int endOfDeclaration = xml.IndexOf("?>", StringComparison.Ordinal) + 2;
        string path = Path.Combine(_tempDirectory, "policy.xml");
        File.WriteAllText(path, xml.Insert(endOfDeclaration, "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///c:/windows/win.ini\">]>"), new UTF8Encoding(false));

        SignPolicyException exception = Assert.Throws<SignPolicyException>(() => SignPolicy.Load(new SignPolicyReference(PolicyUrl, path, new byte[32]), "en"));
        Assert.IsType<System.Xml.XmlException>(exception.InnerException);
    }

    [Fact]
    public void Matches_PinnedDigestWithPolicyAlgorithm_IsTrue()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();

        Assert.True(policy.Matches(SignedXml.XmlDsigSHA256Url, Convert.FromBase64String(EmbeddedPolicyDigest)));
    }

    [Fact]
    public void Matches_OtherDigest_IsFalse()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();

        Assert.False(policy.Matches(SignedXml.XmlDsigSHA256Url, new byte[32]));
        Assert.False(policy.Matches(SignedXml.XmlDsigSHA256Url, null!));
        Assert.False(policy.Matches(null!, Convert.FromBase64String(EmbeddedPolicyDigest)));
        Assert.False(policy.Matches("urn:unknown-digest", Convert.FromBase64String(EmbeddedPolicyDigest)));
    }

    /// <summary>A signature may use another digest algorithm; the digest is then computed with the policy's own transforms.</summary>
    [Fact]
    public void Matches_Sha512DigestComputedWithPolicyTransforms_IsTrue()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();
        byte[] sha512 = policy.ComputeDigest(SignedXml.XmlDsigSHA512Url);

        Assert.Equal(64, sha512.Length);
        Assert.True(policy.Matches(SignedXml.XmlDsigSHA512Url, sha512));
    }

    /// <summary>
    /// The transforms in the signature are not used for the check. Here they are replaced by a filter that selects nothing,
    /// so the stated digest is the digest of an empty document: that must not count as the policy.
    /// </summary>
    [Fact]
    public void Matches_DigestOfEmptySelection_IsFalse()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();
        byte[] digestOfNothing = TestHash.Sha256(Array.Empty<byte>());

        Assert.False(policy.Matches(SignedXml.XmlDsigSHA256Url, digestOfNothing));
    }

    /// <summary>Checking a parsed signature's policy as the app does: SigPolicyHash against the pinned policy.</summary>
    [Fact]
    public void Matches_ParsedSignature_IsTrue()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        XadesFile file = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };
        byte[] signature;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            signature = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { file }, documents.Resolve);

        XadesSignature parsed = SignatureXml.Parse(signature);

        Assert.True(Baseline.LoadPolicyV2().Matches(parsed.SignatureProperties.PolicyDigestMethod, parsed.SignatureProperties.PolicyDigest));
    }

    /// <summary>The library no longer downloads the policy identifier when no digest is set.</summary>
    [Fact]
    public void CreateSignature_WithoutPolicyDigest_ThrowsInsteadOfDownloading()
    {
        XadesSignature signature = new XadesSignature();
        signature.SignatureProperties.PolicyId = "http://127.0.0.1:9/policy.xml";
        signature.SignatureProperties.PolicyDigestMethod = SignedXml.XmlDsigSHA256Url;
        signature.Files.Add(new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject });

        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            Assert.Throws<InvalidOperationException>(() => signature.CreateSignature(certificate, InMemoryDocuments.FromTestData("plain.xml").Resolve));
    }

    [Theory]
    [InlineData("http://example.org/instance.xbrl")]
    [InlineData("https://example.org/instance.xbrl")]
    [InlineData("ftp://example.org/instance.xbrl")]
    public void OpenRead_NonFileUri_IsNotSupported(string uri)
    {
        Assert.Throws<NotSupportedException>(() => new Uri(uri).OpenRead());
    }

    private string WriteSettings(string policyElements)
    {
        string path = Path.Combine(_tempDirectory, "Settings.xml");
        File.WriteAllText(path, $"<SBRAssuranceSettings><SignaturePolicies>{policyElements}</SignaturePolicies></SBRAssuranceSettings>", new UTF8Encoding(false));
        return path;
    }
}

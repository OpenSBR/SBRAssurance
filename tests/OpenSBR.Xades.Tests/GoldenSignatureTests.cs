using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Golden-file tests: signatures created with a fixed key, fixed documents and a fixed signing time must stay
/// byte-identical. RSA PKCS#1 v1.5 signatures are deterministic, so any change in canonicalization, transforms,
/// digests or XML serialization shows up here. This is the safety net for changes to the library and for framework updates.
///
/// Each golden signature has a *.summary.txt next to it, which lists every reference with its transforms and digest.
/// </summary>
public class GoldenSignatureTests
{
    private static readonly string[] _allDocuments = { "instance.xbrl", "linkbase.xml", "schema.xsd", "plain.xml" };

    public static IEnumerable<object[]> TransformSets()
    {
        yield return new object[] { Baseline.TransformSetNone, "none" };
        yield return new object[] { Baseline.TransformSetGenericXml, "generic-xml" };
        yield return new object[] { Baseline.TransformSetFilterSubtract, "filter-subtract" };
        yield return new object[] { Baseline.TransformSetFilterIntersect, "filter-intersect" };
    }

    [Theory]
    [MemberData(nameof(TransformSets))]
    public void Sign_AllDocumentsWithOneTransformSet_MatchesGolden(string transformSetName, string goldenName)
    {
        TransformSet transformSet = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), transformSetName);
        List<DocumentToSign> documents = new List<DocumentToSign>();
        foreach (string fileName in _allDocuments)
            documents.Add(new DocumentToSign(fileName, transformSet, Baseline.CommitmentIntegrityOfObject));

        byte[] signature;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            signature = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), documents);

        AssertGolden($"signer-a.{goldenName}", signature);
    }

    /// <summary>
    /// A realistic set: the instance with the filter set and the "express an opinion" commitment, the other files with
    /// Generic XML. Also covers one transform chain object shared by several references, as the app does.
    /// </summary>
    [Fact]
    public void Sign_MixedTransformSetsAndCommitmentTypes_MatchesGolden()
    {
        TransformSet filter = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), Baseline.TransformSetFilterSubtract);
        TransformSet genericXml = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), Baseline.TransformSetGenericXml);
        List<DocumentToSign> documents = new List<DocumentToSign>
        {
            new DocumentToSign("instance.xbrl", filter, Baseline.CommitmentExpressOpinion),
            new DocumentToSign("linkbase.xml", genericXml, Baseline.CommitmentIntegrityOfObject),
            new DocumentToSign("schema.xsd", genericXml, Baseline.CommitmentIntegrityOfObject),
            new DocumentToSign("plain.xml", genericXml, Baseline.CommitmentAddCopyOfOpinion),
        };

        byte[] signature;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            signature = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), documents);

        AssertGolden("signer-a.mixed", signature);
    }

    /// <summary>Signer B's serial number has a leading zero byte and the high bit set (X509SerialNumber conversion).</summary>
    [Fact]
    public void Sign_SignerWithHighBitSerialNumber_MatchesGolden()
    {
        TransformSet genericXml = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), Baseline.TransformSetGenericXml);
        List<DocumentToSign> documents = new List<DocumentToSign>
        {
            new DocumentToSign("instance.xbrl", genericXml, Baseline.CommitmentExpressOpinion),
        };

        byte[] signature;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerB))
            signature = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), documents);

        AssertGolden("signer-b.generic-xml", signature);
    }

    /// <summary>The premise of the golden tests: same input, same output.</summary>
    [Fact]
    public void Sign_TwiceWithSameInput_IsByteIdentical()
    {
        TransformSet filter = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), Baseline.TransformSetFilterIntersect);
        List<DocumentToSign> documents = new List<DocumentToSign>
        {
            new DocumentToSign("instance.xbrl", filter, Baseline.CommitmentExpressOpinion),
        };

        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
        {
            byte[] first = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), documents);
            byte[] second = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), documents);
            Assert.Equal(first, second);
        }
    }

    /// <summary>Every golden signature must also verify with the library itself.</summary>
    [Theory]
    [MemberData(nameof(TransformSets))]
    public void GoldenSignature_VerifiesWithLibrary(string transformSetName, string goldenName)
    {
        Assert.NotNull(transformSetName);
        string goldenPath = Path.Combine(TestPaths.GoldenDirectory, $"signer-a.{goldenName}.signature.xml");
        Assert.True(File.Exists(goldenPath), $"Golden file missing: {goldenPath}");

        XadesSignature signature;
        using (FileStream stream = File.OpenRead(goldenPath))
            signature = new XadesSignature(stream);

        bool valid = signature.CheckSignature(out X509Certificate2 certificate, BaselineSigner.ResolveDocument);

        Assert.True(signature.ValidSignedInfo, "SignedInfo");
        Assert.True(signature.ValidSignedProperties, "SignedProperties");
        Assert.All(signature.Files, x => Assert.True(x.IsValid, $"Reference {x.URI}"));
        Assert.True(valid);
        Assert.Equal("CN=Test Signer A, O=OpenSBR TEST ONLY - NOT FOR PRODUCTION, C=NL", certificate.Subject);
    }

    private static void AssertGolden(string name, byte[] signature)
    {
        // Compare both before failing, so both *.received.* files are written; the summary shows which reference changed
        System.Exception? summaryFailure = Record.Exception(() => GoldenFile.AssertMatches(name + ".summary.txt", SignatureSummary.Create(signature)));
        GoldenFile.AssertMatches(name + ".signature.xml", signature);
        if (summaryFailure != null)
            throw summaryFailure;
    }
}

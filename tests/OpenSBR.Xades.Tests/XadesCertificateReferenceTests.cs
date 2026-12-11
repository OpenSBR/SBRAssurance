using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// B02: parsing of the XAdES SigningCertificate property and matching a certificate against it.
/// </summary>
public class XadesCertificateReferenceTests
{
    private const string SignerASerialDecimal = "34784419729695855966531441567273056257";

    [Fact]
    public void Parse_SignedByA_HasOneEntryWithSha256DigestAndDecimalSerial()
    {
        XadesSignature parsed = SignatureXml.Parse(SignPlainXml(TestCertificates.SignerA));

        XadesCertificateReference reference = Assert.Single(parsed.SignatureProperties.SigningCertificates);
        using (X509Certificate2 signerA = TestCertificates.LoadPublic(TestCertificates.SignerA))
        {
            Assert.Equal(SignedXml.XmlDsigSHA256Url, reference.DigestMethod);
            Assert.Equal(TestHash.Sha256(signerA.RawData), reference.DigestValue);
            Assert.Equal(SignerASerialDecimal, reference.SerialNumber);
            Assert.Equal(signerA.Issuer, reference.IssuerName);
        }
    }

    [Theory]
    [InlineData(TestCertificates.SignerA, true)]
    [InlineData(TestCertificates.SignerAReissued, false)]
    [InlineData(TestCertificates.SignerB, false)]
    [InlineData(TestCertificates.IssuingCa, false)]
    public void Matches_OnlyTheSigningCertificate(string certificateName, bool expected)
    {
        XadesSignature parsed = SignatureXml.Parse(SignPlainXml(TestCertificates.SignerA));
        XadesCertificateReference reference = Assert.Single(parsed.SignatureProperties.SigningCertificates);

        using (X509Certificate2 certificate = TestCertificates.LoadPublic(certificateName))
            Assert.Equal(expected, reference.Matches(certificate));
    }

    [Fact]
    public void Matches_RightDigestWrongSerial_IsFalse()
    {
        using (X509Certificate2 signerA = TestCertificates.LoadPublic(TestCertificates.SignerA))
        {
            XadesCertificateReference reference = new XadesCertificateReference(SignedXml.XmlDsigSHA256Url, TestHash.Sha256(signerA.RawData), signerA.Issuer, "1");

            Assert.False(reference.Matches(signerA));
        }
    }

    [Theory]
    [InlineData(SignerASerialDecimal, true)]
    [InlineData(" " + SignerASerialDecimal + " ", true)]
    [InlineData("0" + SignerASerialDecimal, true)]
    [InlineData("-" + SignerASerialDecimal, false)]
    [InlineData("1a2b", false)]
    [InlineData("", false)]
    public void Matches_SerialNumberIsComparedAsNumber(string serialNumber, bool expected)
    {
        using (X509Certificate2 signerA = TestCertificates.LoadPublic(TestCertificates.SignerA))
        {
            XadesCertificateReference reference = new XadesCertificateReference(SignedXml.XmlDsigSHA256Url, TestHash.Sha256(signerA.RawData), signerA.Issuer, serialNumber);

            Assert.Equal(expected, reference.Matches(signerA));
        }
    }

    [Theory]
    [InlineData("urn:unknown-digest")]
    [InlineData("")]
    [InlineData(null)]
    public void Matches_UnknownDigestMethod_IsFalse(string? digestMethod)
    {
        using (X509Certificate2 signerA = TestCertificates.LoadPublic(TestCertificates.SignerA))
        {
            XadesCertificateReference reference = new XadesCertificateReference(digestMethod, TestHash.Sha256(signerA.RawData), signerA.Issuer, SignerASerialDecimal);

            Assert.False(reference.Matches(signerA));
        }
    }

    /// <summary>Other digest algorithms than the one the library writes are accepted (signatures from other tools).</summary>
    [Fact]
    public void Matches_Sha512Digest_IsTrue()
    {
        using (X509Certificate2 signerA = TestCertificates.LoadPublic(TestCertificates.SignerA))
        {
            XadesCertificateReference reference = new XadesCertificateReference(SignedXml.XmlDsigSHA512Url, TestHash.Sha512(signerA.RawData), signerA.Issuer, SignerASerialDecimal);

            Assert.True(reference.Matches(signerA));
        }
    }

    [Fact]
    public void Matches_NullCertificate_IsFalse()
    {
        XadesCertificateReference reference = new XadesCertificateReference(SignedXml.XmlDsigSHA256Url, new byte[32], "CN=x", SignerASerialDecimal);

        Assert.False(reference.Matches(null));
    }

    /// <summary>Signatures without the SigningCertificate property (XAdES requires it when KeyInfo isn't signed) are invalid.</summary>
    [Fact]
    public void CheckSignature_SigningCertificatePropertyWithoutUsableEntry_IsInvalid()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        byte[] signature = SignPlainXml(TestCertificates.SignerA, documents);
        byte[] tampered = SignatureXml.Modify(signature, (document, nsm) =>
            SignatureXml.SelectElement(document, nsm, "//xades:SigningCertificate/xades:Cert/xades:CertDigest/ds:DigestValue").InnerText = "not base64!");

        XadesSignature parsed = SignatureXml.Parse(tampered);
        bool valid = parsed.CheckSignature(out X509Certificate2 certificate, documents.Resolve);

        Assert.Empty(parsed.SignatureProperties.SigningCertificates);
        Assert.False(valid);
        Assert.False(parsed.ValidSigningCertificate);
        Assert.Null(certificate);
    }

    private static byte[] SignPlainXml(string certificateName, InMemoryDocuments? documents = null)
    {
        documents ??= InMemoryDocuments.FromTestData("plain.xml");
        XadesFile file = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(certificateName))
            return BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { file }, documents.Resolve);
    }
}

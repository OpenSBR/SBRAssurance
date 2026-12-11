using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Verification must fail for every change to signed content, and must not fail for changes to content that
/// a filter transform excludes. Tests marked [KnownBugFact] describe correct behaviour that the library doesn't have yet.
/// </summary>
public class NegativeTests
{
    [Fact]
    public void CheckSignature_Unmodified_IsValid()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);

        XadesSignature parsed = SignatureXml.Parse(set.Signature);
        bool valid = parsed.CheckSignature(out X509Certificate2 certificate, set.Documents.Resolve);

        Assert.True(valid);
        Assert.True(parsed.ValidSignedInfo);
        Assert.True(parsed.ValidSignedProperties);
        Assert.True(parsed.ValidSigningCertificate);
        Assert.Equal("CN=Test Signer A, O=OpenSBR TEST ONLY - NOT FOR PRODUCTION, C=NL", certificate.Subject);
    }

    /// <summary>
    /// KeyInfo may carry more certificates than the signer's. A same-key certificate that doesn't match SigningCertificate,
    /// placed first, must be skipped, and the matching one found.
    /// </summary>
    [Fact]
    public void CheckSignature_KeyInfoWithNonMatchingSameKeyCertificateFirst_FindsSigningCertificate()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        byte[] tampered;
        using (X509Certificate2 reissued = TestCertificates.LoadPublic(TestCertificates.SignerAReissued))
        {
            string base64 = Convert.ToBase64String(reissued.RawData);
            tampered = SignatureXml.Modify(set.Signature, (document, nsm) =>
            {
                XmlElement x509Data = SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:KeyInfo/ds:X509Data");
                XmlElement extra = document.CreateElement("X509Certificate", SignatureXml.DsNamespace);
                extra.InnerText = base64;
                x509Data.PrependChild(extra);
            });
        }

        XadesSignature parsed = SignatureXml.Parse(tampered);
        bool valid = parsed.CheckSignature(out X509Certificate2 certificate, set.Documents.Resolve);

        Assert.True(valid);
        Assert.Equal("CN=Test Signer A, O=OpenSBR TEST ONLY - NOT FOR PRODUCTION, C=NL", certificate.Subject);
    }

    [Fact]
    public void CheckSignature_SignedDocumentChanged_IsInvalid_OnlyForThatDocument()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        set.Documents.Replace("instance.xbrl", ">1250000<", ">1250001<");

        XadesSignature parsed = SignatureXml.Parse(set.Signature);

        Assert.False(parsed.CheckSignature(set.Documents.Resolve));
        Assert.True(parsed.ValidSignedInfo);
        Assert.True(parsed.ValidSignedProperties);
        Assert.False(parsed.Files[0].IsValid);
        Assert.True(parsed.Files[1].IsValid);
    }

    /// <summary>The purpose of the filter sets: adoption status, e-mail addresses and indentation may change after signing.</summary>
    [Theory]
    [InlineData(">info@example.org<", ">someone.else@example.org<")]
    [InlineData(">Nee</td:DocumentAdoptionStatus>", ">Ja</td:DocumentAdoptionStatus>")]
    [InlineData(">2026-05-31<", ">2026-06-15<")]
    [InlineData("\n  <td:Revenue", "\n\n        <td:Revenue")]
    public void CheckSignature_ContentExcludedBySubtractFilterChanged_IsStillValid(string oldText, string newText)
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetFilterSubtract);
        set.Documents.Replace("instance.xbrl", oldText, newText);

        Assert.True(SignatureXml.Parse(set.Signature).CheckSignature(set.Documents.Resolve));
    }

    /// <summary>The same change is detected when the document is signed without the filter.</summary>
    [Fact]
    public void CheckSignature_ContentExcludedByFilterChanged_IsInvalidWithoutFilter()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        set.Documents.Replace("instance.xbrl", ">info@example.org<", ">someone.else@example.org<");

        Assert.False(SignatureXml.Parse(set.Signature).CheckSignature(set.Documents.Resolve));
    }

    [Fact]
    public void CheckSignature_SignedPropertiesChanged_IsInvalid()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        byte[] tampered = SignatureXml.Modify(set.Signature, (document, nsm) =>
            SignatureXml.SelectElement(document, nsm, "//xades:SigningTime").InnerText = "2020-01-01T12:00:00");

        XadesSignature parsed = SignatureXml.Parse(tampered);

        Assert.False(parsed.CheckSignature(set.Documents.Resolve));
        Assert.True(parsed.ValidSignedInfo);
        Assert.False(parsed.ValidSignedProperties);
    }

    [Fact]
    public void CheckSignature_SignedInfoChanged_IsInvalid()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        byte[] tampered = SignatureXml.Modify(set.Signature, (document, nsm) =>
            SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignedInfo/ds:Reference[@URI='plain.xml']/ds:DigestValue").InnerText =
                Convert.ToBase64String(new byte[32]));

        XadesSignature parsed = SignatureXml.Parse(tampered);
        bool valid = parsed.CheckSignature(out X509Certificate2 certificate, set.Documents.Resolve);

        Assert.False(valid);
        Assert.False(parsed.ValidSignedInfo);
        Assert.Null(certificate);
    }

    [Fact]
    public void CheckSignature_SignatureValueChanged_IsInvalid()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        byte[] tampered = SignatureXml.Modify(set.Signature, (document, nsm) =>
        {
            XmlElement signatureValue = SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignatureValue");
            byte[] value = Convert.FromBase64String(signatureValue.InnerText);
            value[value.Length / 2] ^= 0x01;
            signatureValue.InnerText = Convert.ToBase64String(value);
        });

        XadesSignature parsed = SignatureXml.Parse(tampered);

        Assert.False(parsed.CheckSignature(set.Documents.Resolve));
        Assert.False(parsed.ValidSignedInfo);
    }

    [Fact]
    public void CheckSignature_DocumentMissing_IsInvalid_OnlyForThatDocument()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        set.Documents.Remove("plain.xml");

        XadesSignature parsed = SignatureXml.Parse(set.Signature);

        Assert.False(parsed.CheckSignature(set.Documents.Resolve));
        Assert.True(parsed.Files[0].IsValid);
        Assert.False(parsed.Files[1].IsValid);
    }

    /// <summary>A certificate with a different key in KeyInfo: SignedInfo no longer verifies.</summary>
    [Fact]
    public void CheckSignature_KeyInfoReplacedByCertificateWithOtherKey_IsInvalid()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        byte[] tampered = ReplaceKeyInfoCertificate(set.Signature, TestCertificates.SignerB);

        XadesSignature parsed = SignatureXml.Parse(tampered);
        bool valid = parsed.CheckSignature(out X509Certificate2 certificate, set.Documents.Resolve);

        Assert.False(valid);
        Assert.False(parsed.ValidSignedInfo);
        Assert.Null(certificate);
    }

    /// <summary>
    /// KeyInfo isn't covered by the signature. A second certificate for the same key (other subject) verifies SignedInfo,
    /// so only the XAdES SigningCertificate digest in the signed properties can detect the substitution.
    /// </summary>
    [Fact]
    public void CheckSignature_KeyInfoReplacedByOtherCertificateWithSameKey_IsInvalid()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        byte[] tampered = ReplaceKeyInfoCertificate(set.Signature, TestCertificates.SignerAReissued);

        XadesSignature parsed = SignatureXml.Parse(tampered);
        bool valid = parsed.CheckSignature(out X509Certificate2 certificate, set.Documents.Resolve);

        Assert.False(valid, $"Signature accepted with substituted certificate {certificate?.Subject}");
        Assert.True(parsed.ValidSignedInfo);
        Assert.False(parsed.ValidSigningCertificate);
        Assert.Null(certificate);
    }

    /// <summary>A signature carrying only a bare public key (no certificate) must not be reported as valid.</summary>
    [Fact]
    public void CheckSignature_BareRsaKeyValueInsteadOfCertificate_IsInvalid()
    {
        // The "attacker" signs with any key it owns, then removes the certificate and leaves only the public key
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml, TestCertificates.SignerB);
        byte[] tampered;
        using (X509Certificate2 attacker = TestCertificates.LoadPublic(TestCertificates.SignerB))
        {
            RSAParameters key = attacker.GetRSAPublicKey().ExportParameters(includePrivateParameters: false);
            tampered = SignatureXml.Modify(set.Signature, (document, nsm) =>
            {
                XmlElement keyInfo = SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:KeyInfo");
                keyInfo.RemoveAll();
                XmlElement keyValue = (XmlElement)keyInfo.AppendChild(document.CreateElement("KeyValue", SignatureXml.DsNamespace));
                XmlElement rsaKeyValue = (XmlElement)keyValue.AppendChild(document.CreateElement("RSAKeyValue", SignatureXml.DsNamespace));
                rsaKeyValue.AppendChild(document.CreateElement("Modulus", SignatureXml.DsNamespace)).InnerText = Convert.ToBase64String(key.Modulus);
                rsaKeyValue.AppendChild(document.CreateElement("Exponent", SignatureXml.DsNamespace)).InnerText = Convert.ToBase64String(key.Exponent);
            });
        }

        XadesSignature parsed = SignatureXml.Parse(tampered);
        bool valid = parsed.CheckSignature(out X509Certificate2 certificate, set.Documents.Resolve);

        Assert.False(valid, $"Signature accepted without a certificate (certificate: {certificate?.Subject ?? "null"})");
        Assert.False(parsed.ValidSignedInfo);
        Assert.Null(certificate);
    }

    /// <summary>Without a resolver, the library must not open the URIs named in the signature (local files, shares, HTTP).</summary>
    [Fact]
    public void CheckSignature_WithoutResolver_DoesNotOpenReferencedUris()
    {
        string absolutePath = TestPaths.Document("plain.xml");
        InMemoryDocuments documents = new InMemoryDocuments().Set(absolutePath, File.ReadAllBytes(absolutePath));
        XadesFile file = new XadesFile(absolutePath, null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };
        byte[] signature;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            signature = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { file }, documents.Resolve);

        XadesSignature parsed = SignatureXml.Parse(signature);
        parsed.CheckSignature();

        Assert.False(parsed.Files[0].IsValid, $"The library opened {absolutePath} itself, without a resolver.");
    }

    [Fact]
    public void Parse_SignedPropertiesReferenceWithEmptyUri_DoesNotThrow()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        byte[] tampered = SignatureXml.Modify(set.Signature, (document, nsm) =>
            SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignedInfo/ds:Reference[@URI='#signed-properties']").SetAttribute("URI", string.Empty));

        XadesSignature? parsed = null;
        Exception? exception = Record.Exception(() => parsed = SignatureXml.Parse(tampered));

        Assert.Null(exception);
        Assert.False(parsed!.CheckSignature(set.Documents.Resolve));
    }

    [Fact]
    public void Parse_SignatureWithDtd_IsRejected()
    {
        SignedSet set = SignedSet.Create(Baseline.TransformSetGenericXml);
        string xml = Encoding.UTF8.GetString(set.Signature);
        int endOfDeclaration = xml.IndexOf("?>", StringComparison.Ordinal) + 2;
        string withDtd = xml.Insert(endOfDeclaration, "<!DOCTYPE Signature [<!ENTITY test \"entity\">]>");

        Assert.Throws<XmlException>(() => SignatureXml.Parse(Encoding.UTF8.GetBytes(withDtd)));
    }

    [Fact]
    public void PolicyCheckDigest_ChangedPolicyContent_IsFalse()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();
        XadesSignature signature = BaselineSigner.CreateConfiguredSignature(policy);
        string content = File.ReadAllText(TestPaths.SignaturePolicyV2, Encoding.UTF8);
        string changed = content.Replace("urn:sbr:signature-policy:xml:2.0", "urn:sbr:signature-policy:xml:2.1");

        using (MemoryStream stream = new MemoryStream(new UTF8Encoding(false).GetBytes(changed)))
            Assert.False(signature.SignatureProperties.CheckDigest(stream));
    }

    /// <summary>The policy's own SignPolicyDigest element is excluded by its filter transform, so changing it doesn't matter.</summary>
    [Fact]
    public void PolicyCheckDigest_ChangedEmbeddedDigestElement_IsStillTrue()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();
        XadesSignature signature = BaselineSigner.CreateConfiguredSignature(policy);
        string content = File.ReadAllText(TestPaths.SignaturePolicyV2, Encoding.UTF8);
        string changed = content.Replace("sVHhN1eqNH/PZ1B6h//ehyC1OwRQOrz/tJ3ZYaRrBgA=", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        Assert.NotEqual(content, changed);

        using (MemoryStream stream = new MemoryStream(new UTF8Encoding(false).GetBytes(changed)))
            Assert.True(signature.SignatureProperties.CheckDigest(stream));
    }

    private static byte[] ReplaceKeyInfoCertificate(byte[] signature, string certificateName)
    {
        using (X509Certificate2 replacement = TestCertificates.LoadPublic(certificateName))
        {
            string base64 = Convert.ToBase64String(replacement.RawData);
            return SignatureXml.Modify(signature, (document, nsm) =>
                SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate").InnerText = base64);
        }
    }

    /// <summary>instance.xbrl and plain.xml, signed with one transform set, plus the in-memory documents to verify against.</summary>
    private sealed class SignedSet
    {
        private SignedSet(byte[] signature, InMemoryDocuments documents)
        {
            Signature = signature;
            Documents = documents;
        }

        public byte[] Signature { get; }

        public InMemoryDocuments Documents { get; }

        public static SignedSet Create(string transformSetName, string certificateName = TestCertificates.SignerA)
        {
            Settings settings = Baseline.LoadSettings();
            TransformSet transformSet = BaselineSigner.TransformSetByName(settings, transformSetName);
            InMemoryDocuments documents = InMemoryDocuments.FromTestData("instance.xbrl", "plain.xml");
            XadesFile[] files =
            {
                new XadesFile("instance.xbrl", transformSet.TransformChain, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentExpressOpinion },
                new XadesFile("plain.xml", transformSet.TransformChain, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject },
            };

            using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(certificateName))
                return new SignedSet(BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), files, documents.Resolve), documents);
        }
    }
}

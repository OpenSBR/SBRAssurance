using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text.RegularExpressions;
using System.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Sign, then parse and verify: everything written into a signature must be read back the same way.
/// </summary>
public class RoundTripTests
{
    private const string EmbeddedPolicyDigest = "sVHhN1eqNH/PZ1B6h//ehyC1OwRQOrz/tJ3ZYaRrBgA=";

    [Fact]
    public void Parse_SignedDocuments_ExposesMethodsPolicyAndFiles()
    {
        Settings settings = Baseline.LoadSettings();
        TransformSet filter = BaselineSigner.TransformSetByName(settings, Baseline.TransformSetFilterSubtract);
        TransformSet genericXml = BaselineSigner.TransformSetByName(settings, Baseline.TransformSetGenericXml);
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("instance.xbrl", "plain.xml");
        XadesFile instance = new XadesFile("instance.xbrl", filter.TransformChain, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentExpressOpinion };
        XadesFile plain = new XadesFile("plain.xml", genericXml.TransformChain, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentAddCopyOfOpinion };

        XadesSignature parsed = SignAndParse(new[] { instance, plain }, documents);

        Assert.Equal(SignedXml.XmlDsigC14NWithCommentsTransformUrl, parsed.CanonicalizationMethod);
        Assert.Equal(SignedXml.XmlDsigRSASHA256Url, parsed.SignatureMethod);

        Assert.Equal(Baseline.PolicyIdV2, parsed.SignatureProperties.PolicyId);
        Assert.Equal("http://www.w3.org/2001/04/xmlenc#sha256", parsed.SignatureProperties.PolicyDigestMethod);
        Assert.Equal(EmbeddedPolicyDigest, Convert.ToBase64String(parsed.SignatureProperties.PolicyDigest));
        Assert.Equal(2, parsed.SignatureProperties.PolicyTransformChain.Count);
        Assert.Equal(BaselineSigner.SigningTime, parsed.SignatureProperties.SigningTime);

        Assert.Equal(new[] { "instance.xbrl", "plain.xml" }, parsed.Files.Select(x => x.URI));
        Assert.Equal(new[] { "xmldsig-ref0", "xmldsig-ref1" }, parsed.Files.Select(x => x.Id));
        Assert.Equal(new[] { Baseline.CommitmentExpressOpinion, Baseline.CommitmentAddCopyOfOpinion }, parsed.Files.Select(x => x.CommitmentTypeId));

        // Without Description, Identifier or MimeType, the URI is written as the description
        Assert.Equal(new[] { "instance.xbrl", "plain.xml" }, parsed.Files.Select(x => x.Description));
        Assert.All(parsed.Files, x => Assert.Null(x.MimeType));
        Assert.All(parsed.Files, x => Assert.Null(x.Identifier));
        Assert.All(parsed.Files, x => Assert.Null(x.Encoding));

        // IsValid is only set by CheckSignature
        Assert.All(parsed.Files, x => Assert.False(x.IsValid));
        Assert.True(parsed.CheckSignature(documents.Resolve));
        Assert.All(parsed.Files, x => Assert.True(x.IsValid));
    }

    [Fact]
    public void Parse_DataObjectFormatFields_RoundTrip()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("instance.xbrl", "plain.xml", "schema.xsd");
        XadesFile full = new XadesFile("instance.xbrl", null, SignedXml.XmlDsigSHA256Url)
        {
            CommitmentTypeId = Baseline.CommitmentExpressOpinion,
            Description = "Jaarrekening 2025 – Voorbeeld B.V.",
            Identifier = "urn:example:opensbr:document:1",
            MimeType = "application/xml",
            Encoding = "UTF-8",
        };
        XadesFile identifierOnly = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url)
        {
            CommitmentTypeId = Baseline.CommitmentIntegrityOfObject,
            Identifier = "urn:example:opensbr:document:2",
        };
        XadesFile mimeTypeOnly = new XadesFile("schema.xsd", null, SignedXml.XmlDsigSHA256Url)
        {
            CommitmentTypeId = Baseline.CommitmentIntegrityOfObject,
            MimeType = "application/xml",
        };

        XadesSignature parsed = SignAndParse(new[] { full, identifierOnly, mimeTypeOnly }, documents);

        XadesFile parsedFull = parsed.Files[0];
        Assert.Equal("Jaarrekening 2025 – Voorbeeld B.V.", parsedFull.Description);
        Assert.Equal("urn:example:opensbr:document:1", parsedFull.Identifier);
        Assert.Equal("application/xml", parsedFull.MimeType);
        Assert.Equal("UTF-8", parsedFull.Encoding);

        // With an Identifier or MimeType but no Description, no Description element is written
        Assert.Null(parsed.Files[1].Description);
        Assert.Equal("urn:example:opensbr:document:2", parsed.Files[1].Identifier);
        Assert.Null(parsed.Files[2].Description);
        Assert.Equal("application/xml", parsed.Files[2].MimeType);

        Assert.True(parsed.CheckSignature(documents.Resolve));
    }

    [Theory]
    [InlineData("jaar rekening 100%.xml", "jaar%20rekening%20100%25.xml")]
    [InlineData("überprüfung.xml", "%C3%BCberpr%C3%BCfung.xml")]
    [InlineData("map/sub doc.xml", "map%2Fsub%20doc.xml")]
    [InlineData("a#b?c.xml", "a%23b%3Fc.xml")]
    public void FileNamesWithSpecialCharacters_AreEscapedInSignature_AndRoundTrip(string fileName, string expectedReferenceUri)
    {
        InMemoryDocuments documents = new InMemoryDocuments().Set(fileName, System.IO.File.ReadAllBytes(TestPaths.Document("plain.xml")));
        XadesFile file = new XadesFile(fileName, null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };

        byte[] signature = Sign(new[] { file }, documents);

        XmlDocument xml = SignatureXml.Load(signature);
        XmlNamespaceManager nsm = SignatureXml.Namespaces(xml);
        Assert.NotNull(xml.SelectSingleNode($"/ds:Signature/ds:SignedInfo/ds:Reference[@URI='{expectedReferenceUri}']", nsm));

        XadesSignature parsed = SignatureXml.Parse(signature);
        Assert.Equal(fileName, Assert.Single(parsed.Files).URI);
        Assert.True(parsed.CheckSignature(documents.Resolve));
    }

    /// <summary>XadesSignature.CreateFileIds keeps unique ids and replaces missing and duplicate ones.</summary>
    [Fact]
    public void CreateSignature_MissingAndDuplicateIds_AreReplacedWithUniqueIds()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("instance.xbrl", "plain.xml", "schema.xsd", "linkbase.xml");
        XadesFile[] files =
        {
            new XadesFile("instance.xbrl", null, SignedXml.XmlDsigSHA256Url) { Id = "report", CommitmentTypeId = Baseline.CommitmentExpressOpinion },
            new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { Id = "report", CommitmentTypeId = Baseline.CommitmentIntegrityOfObject },
            new XadesFile("schema.xsd", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject },
            new XadesFile("linkbase.xml", null, SignedXml.XmlDsigSHA256Url) { Id = "xmldsig-ref0", CommitmentTypeId = Baseline.CommitmentIntegrityOfObject },
        };

        XadesSignature parsed = SignAndParse(files, documents);

        Assert.Equal(new[] { "report", "xmldsig-ref0", "xmldsig-ref1", "xmldsig-ref2" }, parsed.Files.Select(x => x.Id));
        // The caller's objects are updated as well
        Assert.Equal(new[] { "report", "xmldsig-ref0", "xmldsig-ref1", "xmldsig-ref2" }, files.Select(x => x.Id));
        Assert.True(parsed.CheckSignature(documents.Resolve));
    }

    /// <summary>
    /// Current behaviour: the library doesn't check key usage or validity of the signing certificate.
    /// The app only offers nonRepudiation certificates (Utils.GetCertificates); validity isn't checked at signing at all.
    /// </summary>
    [Theory]
    [InlineData(TestCertificates.SignerExpired)]
    [InlineData(TestCertificates.SignerNoNonRepudiation)]
    public void CreateSignature_LibraryDoesNotCheckKeyUsageOrValidity(string certificateName)
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        XadesFile file = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };

        byte[] signature;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(certificateName))
            signature = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { file }, documents.Resolve);

        Assert.True(SignatureXml.Parse(signature).CheckSignature(documents.Resolve));
    }

    /// <summary>Current behaviour: only RSA keys can sign (GetRSAPrivateKey); an ECDSA key gives a CryptographicException.</summary>
    [Fact]
    public void CreateSignature_EcdsaCertificate_ThrowsCryptographicException()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        XadesFile file = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };

        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerEcdsa))
            Assert.Throws<CryptographicException>(() => BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { file }, documents.Resolve));
    }

    /// <summary>
    /// The signing time keeps the format of filed signatures: local time, no timezone.
    /// </summary>
    [Fact]
    public void CreateSignature_SigningTime_IsLocalTimeWithoutTimezone()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        XadesSignature signature = BaselineSigner.CreateConfiguredSignature(Baseline.LoadPolicyV2());
        signature.SignatureProperties.SigningTime = new DateTime(2026, 12, 10, 11, 0, 0, DateTimeKind.Utc);
        signature.Files.Add(new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject });

        byte[] bytes;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
        using (System.IO.MemoryStream buffer = new System.IO.MemoryStream())
        {
            signature.CreateSignature(certificate, documents.Resolve).CopyTo(buffer);
            bytes = buffer.ToArray();
        }

        XmlDocument xml = SignatureXml.Load(bytes);
        string signingTime = SignatureXml.SelectElement(xml, SignatureXml.Namespaces(xml), "//xades:SigningTime").InnerText;
        string expected = new DateTime(2026, 12, 10, 11, 0, 0, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd'T'HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        Assert.Matches(new Regex(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$"), signingTime);
        Assert.Equal(expected, signingTime);
    }

    [Fact]
    public void XadesFile_DigestMethodArgument_IsUsed()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        XadesFile file = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA512Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };

        byte[] signature = Sign(new[] { file }, documents);

        XmlDocument xml = SignatureXml.Load(signature);
        XmlElement digestMethod = SignatureXml.SelectElement(xml, SignatureXml.Namespaces(xml), "/ds:Signature/ds:SignedInfo/ds:Reference[@URI='plain.xml']/ds:DigestMethod");
        Assert.Equal(SignedXml.XmlDsigSHA512Url, digestMethod.GetAttribute("Algorithm"));
    }

    private static byte[] Sign(IEnumerable<XadesFile> files, InMemoryDocuments documents)
    {
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            return BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), files, documents.Resolve);
    }

    private static XadesSignature SignAndParse(IEnumerable<XadesFile> files, InMemoryDocuments documents)
    {
        return SignatureXml.Parse(Sign(files, documents));
    }
}

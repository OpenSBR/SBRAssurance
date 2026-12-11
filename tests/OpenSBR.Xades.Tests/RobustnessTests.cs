using System;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Threading.Tasks;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Regression tests for B06–B10 beyond the original known-bug tests: signing time, transform copies, file handling.
/// </summary>
public sealed class RobustnessTests : IDisposable
{
    private readonly string _tempDirectory = Path.Combine(Path.GetTempPath(), "OpenSBR.Xades.Tests", Guid.NewGuid().ToString("N"));

    public RobustnessTests()
    {
        Directory.CreateDirectory(_tempDirectory);
    }

    public void Dispose()
    {
        Directory.Delete(_tempDirectory, recursive: true);
    }

    // ---- B06: signing time ----

    [Theory]
    [InlineData("2026-12-10T12:00:00Z", DateTimeKind.Utc)]
    [InlineData("2026-12-10T13:00:00+01:00", DateTimeKind.Utc)]
    [InlineData("2026-12-10T07:00:00-05:00", DateTimeKind.Utc)]
    [InlineData(" 2026-12-10T12:00:00Z ", DateTimeKind.Utc)]
    [InlineData("2026-12-10T12:00:00", DateTimeKind.Unspecified)]
    public void ParseSigningTime_IsTheSameMoment(string text, DateTimeKind expectedKind)
    {
        DateTime parsed = XadesSignatureProperties.ParseSigningTime(text);

        Assert.Equal(new DateTime(2026, 12, 10, 12, 0, 0), new DateTime(parsed.Ticks));
        Assert.Equal(expectedKind, parsed.Kind);
    }

    [Theory]
    [InlineData("10-12-2026 12:00")]
    [InlineData("12/10/2026")]
    [InlineData("")]
    [InlineData("not a date")]
    public void ParseSigningTime_NotXsdDateTime_IsDefault(string text)
    {
        Assert.Equal(default, XadesSignatureProperties.ParseSigningTime(text));
    }

    /// <summary>DateTime.TryParse used the current culture: "10-12-2026" would be October or December depending on the PC.</summary>
    [Theory]
    [InlineData("nl-NL")]
    [InlineData("en-US")]
    [InlineData("ar-SA")]
    [InlineData("th-TH")]
    public void ParseAndFormatSigningTime_DoNotDependOnCulture(string culture)
    {
        CultureInfo original = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo(culture);

            Assert.Equal(new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc), XadesSignatureProperties.ParseSigningTime("2026-12-10T12:00:00Z"));
            Assert.Equal("2026-12-10T12:00:00", XadesSignatureProperties.FormatSigningTime(new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Unspecified)));
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }
    }

    /// <summary>The signing time is written as local time without a timezone, as filed signatures carry it.</summary>
    [Fact]
    public void FormatSigningTime_UtcTime_IsWrittenAsLocalTimeWithoutTimezone()
    {
        DateTime utc = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);
        string expected = utc.ToLocalTime().ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);

        Assert.Equal(expected, XadesSignatureProperties.FormatSigningTime(utc));
        Assert.Equal(expected, XadesSignatureProperties.FormatSigningTime(utc.ToLocalTime()));
    }

    [Fact]
    public void RoundTrip_SigningTime_IsUnchanged()
    {
        XadesSignature parsed = SignatureXml.Parse(SignPlainXml());

        Assert.Equal(DateTimeKind.Unspecified, parsed.SignatureProperties.SigningTime.Kind);
        Assert.Equal(BaselineSigner.SigningTime, parsed.SignatureProperties.SigningTime);
    }

    // ---- B08: parsing ----

    /// <summary>An id with a quote was put into an XPath expression and broke parsing; now it's simply not found.</summary>
    [Fact]
    public void Parse_SignedPropertiesReferenceWithQuoteInUri_DoesNotThrow()
    {
        byte[] tampered = SignatureXml.Modify(SignPlainXml(), (document, nsm) =>
            SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignedInfo/ds:Reference[@URI='#signed-properties']").SetAttribute("URI", "#x' or '1'='1"));

        XadesSignature parsed = SignatureXml.Parse(tampered);

        Assert.False(parsed.CheckSignature(InMemoryDocuments.FromTestData("plain.xml").Resolve));
    }

    [Fact]
    public void CreateSignature_WithoutResolver_ThrowsInsteadOfOpeningTheUri()
    {
        XadesSignature signature = BaselineSigner.CreateConfiguredSignature(Baseline.LoadPolicyV2());
        signature.Files.Add(new XadesFile(TestPaths.Document("plain.xml"), null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject });

        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            Assert.Throws<InvalidOperationException>(() => signature.CreateSignature(certificate));
    }

    [Fact]
    public void CreateSignature_DisposesDocumentStreams()
    {
        TrackingStream document = new TrackingStream(File.ReadAllBytes(TestPaths.Document("plain.xml")));
        XadesSignature signature = BaselineSigner.CreateConfiguredSignature(Baseline.LoadPolicyV2());
        signature.Files.Add(new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject });

        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            signature.CreateSignature(certificate, _ => document).Dispose();

        Assert.True(document.IsDisposed);
    }

    // ---- B09: transform copies ----

    [Theory]
    [InlineData(Baseline.TransformSetGenericXml)]
    [InlineData(Baseline.TransformSetFilterSubtract)]
    [InlineData(Baseline.TransformSetFilterIntersect)]
    public void Clone_GivesNewInstancesWithTheSameOutput(string transformSetName)
    {
        TransformChain original = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), transformSetName).TransformChain;

        TransformChain clone = XmlDsigTransforms.Clone(original);

        Assert.Equal(original.Count, clone.Count);
        for (int i = 0; i < original.Count; i++)
        {
            Assert.NotSame(original[i], clone[i]);
            Assert.Equal(original[i].GetType(), clone[i].GetType());
            Assert.Equal(original[i].GetXml().OuterXml, clone[i].GetXml().OuterXml);
        }
        byte[] content = File.ReadAllBytes(TestPaths.Document("instance.xbrl"));
        Assert.Equal(
            XadesUtils.ComputeDigest(new MemoryStream(content), original, SignedXml.XmlDsigSHA256Url),
            XadesUtils.ComputeDigest(new MemoryStream(content), clone, SignedXml.XmlDsigSHA256Url));
    }

    [Fact]
    public void Clone_Null_IsNull()
    {
        Assert.Null(XmlDsigTransforms.Clone(null!));
    }

    /// <summary>One shared policy, digests computed in parallel: every result equals the pinned digest.</summary>
    [Fact]
    public void ComputeDigest_SharedChainInParallel_IsCorrect()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();
        byte[] content = File.ReadAllBytes(TestPaths.SignaturePolicyV2);
        byte[] expected = policy.Digest;

        byte[][] results = new byte[32][];
        Parallel.For(0, results.Length, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
            results[i] = XadesUtils.ComputeDigest(new MemoryStream(content), policy.TransformChain, policy.PolicyDigest));

        Assert.All(results, x => Assert.Equal(expected, x));
    }

    // ---- B07: output set ----

    [Theory]
    [InlineData("instance.xbrl", "instance.xbrl")]
    [InlineData("sub/instance.xbrl", "sub/instance.xbrl")]
    [InlineData("sub\\instance.xbrl", "sub/instance.xbrl")]
    public void ValidateName_SafeRelativeName_IsAccepted(string name, string expected)
    {
        Assert.Equal(expected, SignedFileSet.ValidateName(name));
    }

    [Theory]
    [InlineData("../evil.xbrl")]
    [InlineData("sub/../../evil.xbrl")]
    [InlineData("..\\evil.xbrl")]
    [InlineData("/evil.xbrl")]
    [InlineData("\\evil.xbrl")]
    [InlineData("C:\\Windows\\evil.xbrl")]
    [InlineData("C:evil.xbrl")]
    [InlineData("\\\\server\\share\\evil.xbrl")]
    [InlineData("sub//evil.xbrl")]
    [InlineData("./evil.xbrl")]
    [InlineData("")]
    [InlineData(" ")]
    public void ValidateName_UnsafeName_IsRejected(string name)
    {
        Assert.Throws<InvalidOperationException>(() => SignedFileSet.ValidateName(name));
    }

    [Fact]
    public void SignedSetPath_UnsafeName_WritesNothingOutsideTheFolder()
    {
        string output = Directory.CreateDirectory(Path.Combine(_tempDirectory, "out")).FullName;
        SignedSetPath set = new SignedSetPath(output);

        Assert.Throws<InvalidOperationException>(() => set.AddFile("../evil.xbrl", new MemoryStream(new byte[] { 1 })));
        Assert.False(File.Exists(Path.Combine(_tempDirectory, "evil.xbrl")));
    }

    /// <summary>File.OpenWrite didn't truncate: a shorter new file kept the tail of the old one.</summary>
    [Fact]
    public void SignedSetPath_ExistingLongerFile_IsReplacedCompletely()
    {
        string output = Directory.CreateDirectory(Path.Combine(_tempDirectory, "out")).FullName;
        File.WriteAllText(Path.Combine(output, "signature.xml"), new string('x', 1000));

        SignedSetPath set = new SignedSetPath(output);
        set.AddFile("signature.xml", new MemoryStream(Encoding.UTF8.GetBytes("<new/>")));
        set.Close();

        Assert.Equal("<new/>", File.ReadAllText(Path.Combine(output, "signature.xml")));
    }

    [Fact]
    public void SignedSetPath_NameWithSubfolder_IsWrittenInside()
    {
        string output = Directory.CreateDirectory(Path.Combine(_tempDirectory, "out")).FullName;

        SignedSetPath set = new SignedSetPath(output);
        set.AddFile("sub/a.xml", new MemoryStream(Encoding.UTF8.GetBytes("<a/>")));

        Assert.Equal("<a/>", File.ReadAllText(Path.Combine(output, "sub", "a.xml")));
    }

    [Fact]
    public void SignedSetZip_UnsafeName_IsRejected_AndAbortRemovesTheZip()
    {
        string zipFile = Path.Combine(_tempDirectory, "out.zip");
        SignedSetZip set = new SignedSetZip(zipFile);

        Assert.Throws<InvalidOperationException>(() => set.AddFile("../evil.xbrl", new MemoryStream(new byte[] { 1 })));
        set.Abort();

        Assert.False(File.Exists(zipFile));
    }

    [Fact]
    public void SignedSetZip_EntriesHaveForwardSlashNames()
    {
        string zipFile = Path.Combine(_tempDirectory, "out.zip");
        SignedSetZip set = new SignedSetZip(zipFile);
        set.AddFile("sub\\a.xml", new MemoryStream(Encoding.UTF8.GetBytes("<a/>")));
        set.Close();

        using (ZipArchive zip = ZipFile.OpenRead(zipFile))
            Assert.Equal(new[] { "sub/a.xml" }, zip.Entries.Select(x => x.FullName));
    }

    // ---- B08e: handles are released ----

    [Fact]
    public void OpenRead_ZipEntry_ReturnsContentAndReleasesTheZip()
    {
        string zipFile = Path.Combine(_tempDirectory, "in.zip");
        using (ZipArchive zip = ZipFile.Open(zipFile, ZipArchiveMode.Create))
        using (Stream entry = zip.CreateEntry("plain.xml").Open())
            {
                byte[] bytes = Encoding.UTF8.GetBytes("<a/>");
                entry.Write(bytes, 0, bytes.Length);
            }

        string content;
        using (Stream stream = new UriBuilder(new Uri(zipFile)) { Fragment = "plain.xml" }.Uri.OpenRead())
        using (StreamReader reader = new StreamReader(stream))
            content = reader.ReadToEnd();

        Assert.Equal("<a/>", content);
        File.Delete(zipFile);     // throws if the archive were still open
    }

    [Fact]
    public void OpenRead_MissingZipEntry_IsNull()
    {
        string zipFile = Path.Combine(_tempDirectory, "in.zip");
        using (ZipArchive zip = ZipFile.Open(zipFile, ZipArchiveMode.Create))
            zip.CreateEntry("plain.xml");

        Assert.Null(new UriBuilder(new Uri(zipFile)) { Fragment = "other.xml" }.Uri.OpenRead());
    }

    [Theory]
    [InlineData("<xbrl xmlns=\"http://www.xbrl.org/2003/instance\"/>", FileType.XBRLInstance)]
    [InlineData("<!DOCTYPE x [<!ENTITY e \"v\">]><xbrl xmlns=\"http://www.xbrl.org/2003/instance\"/>", FileType.XBRLInstance)]
    [InlineData("<root/>", FileType.XML)]
    [InlineData("not xml at all", FileType.Unknown)]
    public void FileEntry_DetectsType_AndReleasesTheFile(string content, FileType expected)
    {
        string path = Path.Combine(_tempDirectory, "file.xml");
        File.WriteAllText(path, content);

        FileEntry entry = new FileEntry(new Uri(path));

        Assert.Equal(expected, entry.Type);
        File.Delete(path);     // throws if the file were still open
    }

    private static byte[] SignPlainXml()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        XadesFile file = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            return BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { file }, documents.Resolve);
    }

    private sealed class TrackingStream : MemoryStream
    {
        public TrackingStream(byte[] content)
            : base(content)
        { }

        public bool IsDisposed { get; private set; }

        protected override void Dispose(bool disposing)
        {
            IsDisposed = true;
            base.Dispose(disposing);
        }
    }
}

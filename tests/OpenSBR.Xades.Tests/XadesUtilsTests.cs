using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// XadesUtils (internal). ToDecimal and HexToBytes produce X509SerialNumber; BigInteger is the independent reference.
/// </summary>
public class XadesUtilsTests
{
    [Theory]
    [InlineData("", new byte[0])]
    [InlineData("00", new byte[] { 0x00 })]
    [InlineData("0A1B", new byte[] { 0x0A, 0x1B })]
    [InlineData("ff", new byte[] { 0xFF })]
    [InlineData("ABC", new byte[] { 0x0A, 0xBC })]
    public void HexToBytes_ConvertsAndPadsOddLength(string hex, byte[] expected)
    {
        Assert.Equal(expected, XadesUtils.HexToBytes(hex));
    }

    public static IEnumerable<object[]> DecimalCases()
    {
        yield return new object[] { new byte[0] };
        yield return new object[] { new byte[] { 0x00 } };
        yield return new object[] { new byte[] { 0x00, 0x00 } };
        yield return new object[] { new byte[] { 0x01 } };
        yield return new object[] { new byte[] { 0x0A } };
        yield return new object[] { new byte[] { 0xFF } };
        yield return new object[] { new byte[] { 0x01, 0x00 } };
        yield return new object[] { new byte[] { 0x00, 0xF1, 0xE2, 0xD3 } };
        yield return new object[] { Enumerable.Repeat((byte)0xFF, 20).ToArray() };

        Random random = new Random(20261210);
        for (int i = 0; i < 25; i++)
        {
            byte[] value = new byte[random.Next(1, 40)];
            random.NextBytes(value);
            yield return new object[] { value };
        }
    }

    [Theory]
    [MemberData(nameof(DecimalCases))]
    public void ToDecimal_MatchesBigInteger(byte[] bigEndian)
    {
        Assert.Equal(ToUnsignedBigInteger(bigEndian).ToString(CultureInfo.InvariantCulture), XadesUtils.ToDecimal(bigEndian));
    }

    [Fact]
    public void ToDecimal_DoesNotModifyInput()
    {
        byte[] value = { 0x12, 0x34, 0x56 };

        XadesUtils.ToDecimal(value);

        Assert.Equal(new byte[] { 0x12, 0x34, 0x56 }, value);
    }

    [Theory]
    [InlineData(TestCertificates.SignerA)]
    [InlineData(TestCertificates.SignerB)]
    [InlineData(TestCertificates.IssuingCa)]
    [InlineData(TestCertificates.RootCa)]
    public void SerialNumberOfTestCertificate_ConvertsToSameDecimalAsBigInteger(string certificateName)
    {
        using (X509Certificate2 certificate = TestCertificates.LoadPublic(certificateName))
        {
            byte[] serial = XadesUtils.HexToBytes(certificate.SerialNumber);
            Assert.Equal(ToUnsignedBigInteger(serial).ToString(CultureInfo.InvariantCulture), XadesUtils.ToDecimal(serial));
        }
    }

    [Fact]
    public void DigestEqual_ComparesContentAndLength()
    {
        Assert.True(XadesUtils.DigestEqual(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 }));
        Assert.True(XadesUtils.DigestEqual(new byte[0], new byte[0]));
        Assert.False(XadesUtils.DigestEqual(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 4 }));
        Assert.False(XadesUtils.DigestEqual(new byte[] { 1, 2, 3 }, new byte[] { 1, 2 }));
    }

    [Fact]
    public void CalculateHash_StreamWithoutTransforms_IsPlainDigestOfBytes()
    {
        byte[] content = File.ReadAllBytes(TestPaths.Document("instance.xbrl"));
        byte[] expected;
        using (SHA256 sha256 = SHA256.Create())
            expected = sha256.ComputeHash(content);

        Assert.Equal(expected, XadesUtils.CalculateHash(new MemoryStream(content), new TransformChain(), SignedXml.XmlDsigSHA256Url));
        Assert.Equal(expected, XadesUtils.CalculateHash(new MemoryStream(content), null, SignedXml.XmlDsigSHA256Url));
    }

    [Fact]
    public void CalculateHash_UnsupportedInputType_ThrowsCryptographicException()
    {
        Assert.Throws<CryptographicException>(() => XadesUtils.CalculateHash("not a stream", null, SignedXml.XmlDsigSHA256Url));
    }

    [Fact]
    public void CalculateHash_UnknownDigestMethod_ThrowsCryptographicException()
    {
        Assert.Throws<CryptographicException>(() => XadesUtils.CalculateHash(new MemoryStream(new byte[] { 1 }), null, "urn:unknown:digest"));
    }

    /// <summary>Current behaviour: an XmlDocument can only be hashed through a transform chain (it is not serialized).</summary>
    [Fact]
    public void CalculateHash_XmlDocumentWithoutTransforms_ThrowsCryptographicException()
    {
        XmlDocument document = new XmlDocument();
        document.LoadXml("<a/>");

        Assert.Throws<CryptographicException>(() => XadesUtils.CalculateHash(document, null, SignedXml.XmlDsigSHA256Url));
    }

    private static BigInteger ToUnsignedBigInteger(byte[] bigEndian)
    {
        // BigInteger takes little-endian two's complement: reverse and add a zero sign byte
        return new BigInteger(bigEndian.Reverse().Concat(new byte[] { 0x00 }).ToArray());
    }
}

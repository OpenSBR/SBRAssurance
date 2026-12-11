using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance.Model;
using SBRAssurance.Verification;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// B03: signing certificate validation (chain, validity period, revocation) and the verification flow the app shows.
/// The test root is passed as a custom trust anchor; it is never installed in a certificate store.
/// The test certificates have no CRL distribution point or OCSP URL, so online revocation checking can't succeed:
/// that is the "revocation unknown" case, and it needs no network.
/// </summary>
public class CertificateValidationTests
{
    [Fact]
    public void Validate_ChainToTrustedTestRoot_NoRevocationCheck_IsValid()
    {
        using (X509Certificate2 signer = TestCertificates.LoadPublic(TestCertificates.SignerA))
        {
            CertificateValidationResult result = CertificateValidator.Validate(signer, Options(X509RevocationMode.NoCheck));

            Assert.Equal(CertificateStatus.Valid, result.Status);
            Assert.True(result.IsValid);
            Assert.Null(result.Error);
            Assert.Equal("CN=OpenSBR TEST Root CA - G1, O=OpenSBR TEST ONLY - NOT FOR PRODUCTION, C=NL", result.CaCertificate.Subject);
        }
    }

    /// <summary>The default: online revocation checking. Without CRL/OCSP information the status is unknown, not valid.</summary>
    [Fact]
    public void Validate_OnlineRevocation_WithoutRevocationInformation_IsRevocationUnknown()
    {
        using (X509Certificate2 signer = TestCertificates.LoadPublic(TestCertificates.SignerA))
        {
            CertificateValidationOptions options = Options(X509RevocationMode.Online);
            Assert.Equal(X509RevocationMode.Online, new CertificateValidationOptions().RevocationMode);

            CertificateValidationResult result = CertificateValidator.Validate(signer, options);

            Assert.Equal(CertificateStatus.RevocationUnknown, result.Status);
            Assert.Null(result.IsValid);
            Assert.StartsWith("Revocation status could not be checked", result.Error);
        }
    }

    [Fact]
    public void Validate_Expired_IsInvalid()
    {
        using (X509Certificate2 signer = TestCertificates.LoadPublic(TestCertificates.SignerExpired))
        {
            CertificateValidationResult result = CertificateValidator.Validate(signer, Options(X509RevocationMode.NoCheck));

            Assert.Equal(CertificateStatus.Invalid, result.Status);
            Assert.False(result.IsValid);
            Assert.True(result.Flags.HasFlag(X509ChainStatusFlags.NotTimeValid));
        }
    }

    /// <summary>The verification time is an option (for use with a trusted timestamp later); the app validates at the current time.</summary>
    [Fact]
    public void Validate_ExpiredAtVerificationTimeInsideValidity_IsValid()
    {
        using (X509Certificate2 signer = TestCertificates.LoadPublic(TestCertificates.SignerExpired))
        {
            CertificateValidationOptions options = Options(X509RevocationMode.NoCheck);
            options.VerificationTime = new DateTime(2020, 6, 1, 0, 0, 0, DateTimeKind.Utc);

            Assert.Equal(CertificateStatus.Valid, CertificateValidator.Validate(signer, options).Status);
            Assert.Null(new CertificateValidationOptions().VerificationTime);
        }
    }

    /// <summary>Without the custom root the system trust store is used, which doesn't (and must not) contain the test root.</summary>
    [Fact]
    public void Validate_SystemTrust_TestRootIsNotTrusted()
    {
        using (X509Certificate2 signer = TestCertificates.LoadPublic(TestCertificates.SignerA))
        using (X509Certificate2 issuingCa = TestCertificates.LoadPublic(TestCertificates.IssuingCa))
        using (X509Certificate2 root = TestCertificates.LoadPublic(TestCertificates.RootCa))
        {
            CertificateValidationOptions options = new CertificateValidationOptions
            {
                RevocationMode = X509RevocationMode.NoCheck,
                ExtraCertificates = new X509Certificate2Collection { issuingCa, root },
            };

            CertificateValidationResult result = CertificateValidator.Validate(signer, options);

            Assert.Equal(CertificateStatus.Invalid, result.Status);
            Assert.True(result.Flags.HasFlag(X509ChainStatusFlags.UntrustedRoot), result.Flags.ToString());
        }
    }

    [Fact]
    public void Validate_IntermediateMissing_IsInvalid()
    {
        using (X509Certificate2 signer = TestCertificates.LoadPublic(TestCertificates.SignerA))
        using (X509Certificate2 root = TestCertificates.LoadPublic(TestCertificates.RootCa))
        {
            CertificateValidationOptions options = new CertificateValidationOptions
            {
                RevocationMode = X509RevocationMode.NoCheck,
                TrustedRoots = new X509Certificate2Collection { root },
            };

            CertificateValidationResult result = CertificateValidator.Validate(signer, options);

            Assert.Equal(CertificateStatus.Invalid, result.Status);
            Assert.True(result.Flags.HasFlag(X509ChainStatusFlags.PartialChain), result.Flags.ToString());
        }
    }

    [Theory]
    [InlineData(X509ChainStatusFlags.NoError, CertificateStatus.Valid)]
    [InlineData(X509ChainStatusFlags.Revoked, CertificateStatus.Revoked)]
    [InlineData(X509ChainStatusFlags.Revoked | X509ChainStatusFlags.OfflineRevocation, CertificateStatus.Revoked)]
    [InlineData(X509ChainStatusFlags.Revoked | X509ChainStatusFlags.NotTimeValid, CertificateStatus.Revoked)]
    [InlineData(X509ChainStatusFlags.RevocationStatusUnknown, CertificateStatus.RevocationUnknown)]
    [InlineData(X509ChainStatusFlags.OfflineRevocation, CertificateStatus.RevocationUnknown)]
    [InlineData(X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation, CertificateStatus.RevocationUnknown)]
    [InlineData(X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.UntrustedRoot, CertificateStatus.Invalid)]
    [InlineData(X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.NotTimeValid, CertificateStatus.Invalid)]
    [InlineData(X509ChainStatusFlags.UntrustedRoot, CertificateStatus.Invalid)]
    [InlineData(X509ChainStatusFlags.PartialChain, CertificateStatus.Invalid)]
    [InlineData(X509ChainStatusFlags.NotValidForUsage, CertificateStatus.Invalid)]
    [InlineData(X509ChainStatusFlags.NotSignatureValid, CertificateStatus.Invalid)]
    public void Classify_MapsChainStatusFlags(X509ChainStatusFlags flags, CertificateStatus expected)
    {
        Assert.Equal(expected, CertificateValidator.Classify(flags));
    }

    [Fact]
    public void Verify_ValidSignature_ReportsSignaturePolicyFilesAndCertificate()
    {
        SignedDocuments signed = SignedDocuments.Create(TestCertificates.SignerA);

        SignatureVerificationResult result = Verify(signed, X509RevocationMode.NoCheck);

        Assert.True(result.SignatureIsValid);
        Assert.True(result.SignatureFileIsValid);
        Assert.Equal(Baseline.PolicyIdV2, result.PolicyId);
        Assert.True(result.PolicyIsValid);
        Assert.Equal(new[] { "instance.xbrl", "plain.xml" }, result.Files.Select(x => x.Name));
        Assert.All(result.Files, x => Assert.True(x.IsValid));
        Assert.Equal(Baseline.CommitmentExpressOpinion, result.Files[0].CommitmentTypeId);
        Assert.Equal("CN=Test Signer A, O=OpenSBR TEST ONLY - NOT FOR PRODUCTION, C=NL", result.Certificate.Subject);
        Assert.Equal(CertificateStatus.Valid, result.CertificateValidation.Status);
    }

    [Fact]
    public void Verify_ExpiredSigner_SignatureValidButCertificateInvalid()
    {
        SignedDocuments signed = SignedDocuments.Create(TestCertificates.SignerExpired);

        SignatureVerificationResult result = Verify(signed, X509RevocationMode.NoCheck);

        Assert.True(result.SignatureIsValid);
        Assert.Equal(CertificateStatus.Invalid, result.CertificateValidation.Status);
    }

    [Fact]
    public void Verify_DefaultRevocationMode_TestCertificateIsRevocationUnknown()
    {
        SignedDocuments signed = SignedDocuments.Create(TestCertificates.SignerA);

        SignatureVerificationResult result = Verify(signed, X509RevocationMode.Online);

        Assert.True(result.SignatureIsValid);
        Assert.Equal(CertificateStatus.RevocationUnknown, result.CertificateValidation.Status);
    }

    /// <summary>An intermediate included in KeyInfo is used for chain building (but never trusted by itself).</summary>
    [Fact]
    public void Verify_IntermediateInKeyInfo_IsUsedForChainBuilding()
    {
        SignedDocuments signed = SignedDocuments.Create(TestCertificates.SignerA);
        byte[] withIntermediate;
        using (X509Certificate2 issuingCa = TestCertificates.LoadPublic(TestCertificates.IssuingCa))
        {
            string base64 = Convert.ToBase64String(issuingCa.RawData);
            withIntermediate = SignatureXml.Modify(signed.Signature, (document, nsm) =>
            {
                System.Xml.XmlElement x509Data = SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:KeyInfo/ds:X509Data");
                x509Data.AppendChild(document.CreateElement("X509Certificate", SignatureXml.DsNamespace)).InnerText = base64;
            });
        }

        using (X509Certificate2 root = TestCertificates.LoadPublic(TestCertificates.RootCa))
        using (MemoryStream stream = new MemoryStream(withIntermediate))
        {
            CertificateValidationOptions options = new CertificateValidationOptions
            {
                RevocationMode = X509RevocationMode.NoCheck,
                TrustedRoots = new X509Certificate2Collection { root },
            };

            SignatureVerificationResult result = SignatureVerifier.Verify(stream, new[] { Baseline.LoadPolicyV2() }, signed.Documents.Resolve, options);

            Assert.True(result.SignatureIsValid);
            Assert.Equal(CertificateStatus.Valid, result.CertificateValidation.Status);
        }
    }

    [Fact]
    public void Verify_UnknownPolicy_PolicyInvalid()
    {
        SignedDocuments signed = SignedDocuments.Create(TestCertificates.SignerA);

        using (MemoryStream stream = new MemoryStream(signed.Signature))
        {
            SignatureVerificationResult result = SignatureVerifier.Verify(stream, Array.Empty<SignPolicy>(), signed.Documents.Resolve, Options(X509RevocationMode.NoCheck));

            Assert.True(result.SignatureIsValid);
            Assert.Equal(Baseline.PolicyIdV2, result.PolicyId);
            Assert.False(result.PolicyIsValid);
        }
    }

    [Fact]
    public void Verify_SubstitutedCertificate_NoCertificateValidation()
    {
        SignedDocuments signed = SignedDocuments.Create(TestCertificates.SignerA);
        byte[] tampered;
        using (X509Certificate2 reissued = TestCertificates.LoadPublic(TestCertificates.SignerAReissued))
        {
            string base64 = Convert.ToBase64String(reissued.RawData);
            tampered = SignatureXml.Modify(signed.Signature, (document, nsm) =>
                SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate").InnerText = base64);
        }

        using (MemoryStream stream = new MemoryStream(tampered))
        {
            SignatureVerificationResult result = SignatureVerifier.Verify(stream, new[] { Baseline.LoadPolicyV2() }, signed.Documents.Resolve, Options(X509RevocationMode.NoCheck));

            Assert.False(result.SignatureIsValid);
            Assert.False(result.SignatureFileIsValid);
            Assert.Null(result.Certificate);
            Assert.Null(result.CertificateValidation);
        }
    }

    [Fact]
    public void Verify_NotXml_Throws()
    {
        using (MemoryStream stream = new MemoryStream(new byte[] { 0x50, 0x4B, 0x03, 0x04 }))
            Assert.Throws<System.Xml.XmlException>(() => SignatureVerifier.Verify(stream, Array.Empty<SignPolicy>(), null!, null!));
    }

    private static SignatureVerificationResult Verify(SignedDocuments signed, X509RevocationMode revocationMode)
    {
        using (MemoryStream stream = new MemoryStream(signed.Signature))
            return SignatureVerifier.Verify(stream, new[] { Baseline.LoadPolicyV2() }, signed.Documents.Resolve, Options(revocationMode));
    }

    /// <summary>Test root as the only trust anchor, issuing CA as chain candidate.</summary>
    private static CertificateValidationOptions Options(X509RevocationMode revocationMode)
    {
        return new CertificateValidationOptions
        {
            RevocationMode = revocationMode,
            TrustedRoots = new X509Certificate2Collection { TestCertificates.LoadPublic(TestCertificates.RootCa) },
            ExtraCertificates = new X509Certificate2Collection { TestCertificates.LoadPublic(TestCertificates.IssuingCa) },
            UrlRetrievalTimeout = TimeSpan.FromSeconds(5),
        };
    }

    private sealed class SignedDocuments
    {
        private SignedDocuments(byte[] signature, InMemoryDocuments documents)
        {
            Signature = signature;
            Documents = documents;
        }

        public byte[] Signature { get; }

        public InMemoryDocuments Documents { get; }

        public static SignedDocuments Create(string certificateName)
        {
            InMemoryDocuments documents = InMemoryDocuments.FromTestData("instance.xbrl", "plain.xml");
            XadesFile[] files =
            {
                new XadesFile("instance.xbrl", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentExpressOpinion },
                new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject },
            };
            using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(certificateName))
                return new SignedDocuments(BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), files, documents.Resolve), documents);
        }
    }
}

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Parsing of the official SBR signature policy v2.0, and its digest.
///
/// The policy file contains its own digest (sbrsp:SignPolicyDigest), computed by the SBR programme with
/// C14N followed by a filter2 subtract of that element. Recomputing it is an independent check of the library's
/// C14N and XmlDsigFilterTransform: the expected value doesn't come from this library.
/// </summary>
public class SignaturePolicyTests
{
    private const string EmbeddedPolicyDigest = "sVHhN1eqNH/PZ1B6h//ehyC1OwRQOrz/tJ3ZYaRrBgA=";

    [Fact]
    public void SignPolicy_ParsesIdentifierAndDigestSettings()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();

        Assert.Equal(Baseline.PolicyIdV2, policy.Id);
        Assert.Equal("http://www.w3.org/2001/04/xmlenc#sha256", policy.PolicyDigest);
        Assert.Equal(2, policy.TransformChain.Count);
        Assert.IsType<XmlDsigC14NTransform>(policy.TransformChain[0]);
        Assert.IsType<XmlDsigFilterTransform>(policy.TransformChain[1]);
        Assert.StartsWith("SBR signature policy identifies", policy.Description);
    }

    [Fact]
    public void SignPolicy_ParsesCommitmentTypesAndAlgorithms()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();

        Assert.Equal(
            new[] { Baseline.CommitmentExpressOpinion, Baseline.CommitmentAddCopyOfOpinion, Baseline.CommitmentIntegrityOfObject }.OrderBy(x => x),
            policy.CommitmentTypes.Select(x => x.Id).OrderBy(x => x));
        Assert.All(policy.CommitmentTypes, x => Assert.False(string.IsNullOrWhiteSpace(x.Description)));
        Assert.Equal(
            new[] { "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" },
            policy.DigestMethods.Distinct().OrderBy(x => x).ToArray());
    }

    [Fact]
    public void UpdateHash_OfficialPolicy_MatchesDigestEmbeddedByTheSbrProgramme()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();
        XadesSignature signature = new XadesSignature();
        signature.SignatureProperties.PolicyTransformChain = policy.TransformChain;
        signature.SignatureProperties.PolicyDigestMethod = policy.PolicyDigest;

        using (FileStream stream = File.OpenRead(TestPaths.SignaturePolicyV2))
            signature.SignatureProperties.UpdateHash(stream);

        Assert.Equal(EmbeddedPolicyDigest, Convert.ToBase64String(signature.SignatureProperties.PolicyDigest));
    }

    [Fact]
    public void CheckDigest_OfficialPolicy_IsTrueForComputedHash()
    {
        SignPolicy policy = Baseline.LoadPolicyV2();
        XadesSignature signature = new XadesSignature();
        signature.SignatureProperties.PolicyTransformChain = policy.TransformChain;
        signature.SignatureProperties.PolicyDigestMethod = policy.PolicyDigest;
        signature.SignatureProperties.PolicyDigest = Convert.FromBase64String(EmbeddedPolicyDigest);

        using (FileStream stream = File.OpenRead(TestPaths.SignaturePolicyV2))
            Assert.True(signature.SignatureProperties.CheckDigest(stream));
    }
}

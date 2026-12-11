using System.Linq;
using System.Security.Cryptography.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Settings.xml parsing by the app's Settings and TransformSet classes.
/// Where CryptoConfig doesn't resolve the C14N URL, TransformSet would silently drop that transform:
/// the transform counts below catch that.
/// </summary>
public class SettingsTests
{
    [Fact]
    public void Load_ReadsAllTransformSets_WithEmptyNoneSetFirst()
    {
        Settings settings = Baseline.LoadSettings();

        Assert.Equal(
            new[] { Baseline.TransformSetNone, Baseline.TransformSetGenericXml, Baseline.TransformSetFilterSubtract, Baseline.TransformSetFilterIntersect },
            settings.TransformSets.Select(x => x.Name).ToArray());
        Assert.Null(settings.TransformSets[0].TransformChain);
        Assert.Null(settings.TransformSets[0].DefaultFor);
    }

    [Fact]
    public void Load_GenericXml_IsC14NWithComments_AndDefaultForAllXmlTypes()
    {
        TransformSet genericXml = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), Baseline.TransformSetGenericXml);

        Assert.Equal(new[] { "XBRLInstance", "XBRLLinkbase", "XMLSchema", "XML" }, genericXml.DefaultFor);
        Assert.Equal(1, genericXml.TransformChain.Count);
        Assert.IsType<XmlDsigC14NWithCommentsTransform>(genericXml.TransformChain[0]);
    }

    [Theory]
    [InlineData(Baseline.TransformSetFilterSubtract)]
    [InlineData(Baseline.TransformSetFilterIntersect)]
    public void Load_FilterSets_AreFilter2ThenC14NWithComments(string name)
    {
        TransformSet transformSet = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), name);

        Assert.Equal(2, transformSet.TransformChain.Count);
        Assert.IsType<XmlDsigFilterTransform>(transformSet.TransformChain[0]);
        Assert.IsType<XmlDsigC14NWithCommentsTransform>(transformSet.TransformChain[1]);
    }

    [Fact]
    public void Load_ReadsPolicyLanguageAndCertificateFilter()
    {
        Settings settings = Baseline.LoadSettings();

        Assert.Equal("en", settings.PreferredLanguage);
        Assert.Equal(new[] { "http://nltaxonomie.nl/sbr/signature_policy_schema/v2.0/SBR-signature-policy-v2.0.xml" }, settings.PolicyURLs);
        Assert.False(settings.AllowAllCertificates);
    }
}

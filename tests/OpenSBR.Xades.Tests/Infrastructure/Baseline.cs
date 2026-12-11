using System.Linq;
using SBRAssurance;
using SBRAssurance.Model;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// App state, created in the same order as the MainWindow constructor:
/// XadesSignature.Init() first (registers the filter2 and XPath-fix transforms), then Settings.Load().
///
/// Every call returns NEW instances on purpose. Transform and TransformChain objects are stateful (LoadInput keeps the
/// input document), so sharing one parsed policy or transform set between tests that run in parallel produces wrong
/// digests. The app shares them too, which is only safe because it's single-threaded (bug #9 in the analysis).
/// </summary>
internal static class Baseline
{
    public const string TransformSetNone = "None";
    public const string TransformSetGenericXml = "Generic XML";
    public const string TransformSetFilterSubtract = "Remove DocumentAdoption and e-mail (subtract, remove whitespace)";
    public const string TransformSetFilterIntersect = "Remove DocumentAdoption and e-mail (intersect)";

    public const string PolicyIdV2 = "urn:sbr:signature-policy:xml:2.0";
    public const string CommitmentExpressOpinion = "urn:sbr:signature-policy:proof-of-intent-of-practitioner-to-express-an-opinion";
    public const string CommitmentAddCopyOfOpinion = "urn:sbr:signature-policy:proof-of-intent-of-practitioner-to-add-a-copy-of-the-opinion";
    public const string CommitmentIntegrityOfObject = "urn:sbr:signature-policy:proof-of-integrity-of-the-object-for-which-the-practitioner-expresses-an-opinion";

    public static Settings LoadSettings()
    {
        XadesSignature.Init();
        return Settings.Load();
    }

    /// <summary>The v2.0 policy as the app loads it: the shipped copy from Settings.xml, checked against the pinned digest.</summary>
    public static SignPolicy LoadPolicyV2()
    {
        Settings settings = LoadSettings();
        return SignPolicy.Load(settings.SignaturePolicies.Single(x => x.Url.EndsWith("SBR-signature-policy-v2.0.xml", System.StringComparison.Ordinal)), "en");
    }
}

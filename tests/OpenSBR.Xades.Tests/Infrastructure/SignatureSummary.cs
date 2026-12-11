using System.Text;
using System.Xml;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// Human-readable summary of a signature's references (URI, type, transforms, digest), stored as a golden file
/// next to each golden signature. When a golden signature differs, this shows at a glance which reference changed.
/// </summary>
internal static class SignatureSummary
{
    public static string Create(byte[] signatureXml)
    {
        XmlDocument document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using (System.IO.MemoryStream stream = new System.IO.MemoryStream(signatureXml))
            document.Load(stream);

        XmlNamespaceManager nsm = new XmlNamespaceManager(document.NameTable);
        nsm.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        nsm.AddNamespace("xades", "http://uri.etsi.org/01903/v1.3.2#");
        nsm.AddNamespace("f2", "http://www.w3.org/2002/06/xmldsig-filter2");

        StringBuilder summary = new StringBuilder();
        summary.Append("CanonicalizationMethod: ").Append(Attribute(document, "/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod/@Algorithm", nsm)).Append('\n');
        summary.Append("SignatureMethod: ").Append(Attribute(document, "/ds:Signature/ds:SignedInfo/ds:SignatureMethod/@Algorithm", nsm)).Append('\n');
        summary.Append("SigningTime: ").Append(Text(document, "//xades:SigningTime", nsm)).Append('\n');
        summary.Append("X509IssuerName: ").Append(Text(document, "//xades:IssuerSerial/ds:X509IssuerName", nsm)).Append('\n');
        summary.Append("X509SerialNumber: ").Append(Text(document, "//xades:IssuerSerial/ds:X509SerialNumber", nsm)).Append('\n');
        summary.Append("SigPolicyId: ").Append(Text(document, "//xades:SigPolicyId/xades:Identifier", nsm)).Append('\n');
        summary.Append("SigPolicyHash: ").Append(Text(document, "//xades:SigPolicyHash/ds:DigestValue", nsm)).Append('\n');

        foreach (XmlElement reference in document.SelectNodes("/ds:Signature/ds:SignedInfo/ds:Reference", nsm)!)
        {
            summary.Append('\n');
            summary.Append("Reference URI=").Append(reference.GetAttribute("URI"));
            if (reference.HasAttribute("Type"))
                summary.Append(" Type=").Append(reference.GetAttribute("Type"));
            summary.Append('\n');

            foreach (XmlElement transform in reference.SelectNodes("ds:Transforms/ds:Transform", nsm)!)
            {
                summary.Append("  Transform ").Append(transform.GetAttribute("Algorithm")).Append('\n');
                foreach (XmlElement xpath in transform.SelectNodes("f2:XPath", nsm)!)
                    summary.Append("    ").Append(xpath.GetAttribute("Filter")).Append(": ").Append(xpath.InnerText.Trim()).Append('\n');
            }

            summary.Append("  DigestMethod ").Append(Attribute(reference, "ds:DigestMethod/@Algorithm", nsm)).Append('\n');
            summary.Append("  DigestValue ").Append(Text(reference, "ds:DigestValue", nsm)).Append('\n');
        }

        return summary.ToString();
    }

    private static string Text(XmlNode context, string xpath, XmlNamespaceManager nsm)
    {
        return context.SelectSingleNode(xpath, nsm)?.InnerText ?? "(missing)";
    }

    private static string Attribute(XmlNode context, string xpath, XmlNamespaceManager nsm)
    {
        return context.SelectSingleNode(xpath, nsm)?.Value ?? "(missing)";
    }
}

using System;
using System.IO;
using System.Text;
using System.Xml;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// Parsing and manipulating signature XML for tests (tampering, replacing KeyInfo, and so on).
/// </summary>
internal static class SignatureXml
{
    public const string DsNamespace = "http://www.w3.org/2000/09/xmldsig#";
    public const string XadesNamespace = "http://uri.etsi.org/01903/v1.3.2#";

    public static XadesSignature Parse(byte[] signature)
    {
        return new XadesSignature(new MemoryStream(signature, writable: false));
    }

    public static XmlDocument Load(byte[] signature)
    {
        XmlDocument document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using (MemoryStream stream = new MemoryStream(signature, writable: false))
            document.Load(stream);
        return document;
    }

    public static byte[] ToBytes(XmlDocument document)
    {
        return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(document.OuterXml);
    }

    public static XmlNamespaceManager Namespaces(XmlDocument document)
    {
        XmlNamespaceManager nsm = new XmlNamespaceManager(document.NameTable);
        nsm.AddNamespace("ds", DsNamespace);
        nsm.AddNamespace("xades", XadesNamespace);
        return nsm;
    }

    /// <summary>Loads the signature, applies a change and returns the changed bytes.</summary>
    public static byte[] Modify(byte[] signature, Action<XmlDocument, XmlNamespaceManager> change)
    {
        XmlDocument document = Load(signature);
        change(document, Namespaces(document));
        return ToBytes(document);
    }

    public static XmlElement SelectElement(XmlDocument document, XmlNamespaceManager nsm, string xpath)
    {
        return document.SelectSingleNode(xpath, nsm) as XmlElement
            ?? throw new InvalidOperationException($"No element for {xpath}.");
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Issue #2: signatures written with indentation (as other tools do) must verify. Whitespace is part of the signed content,
/// so a signature is read with whitespace preserved.
///
/// The test signatures are made with this library, then indented and correctly signed again with the test key: the
/// SignedProperties digest and the SignatureValue are recomputed over the indented XML, canonicalized the way .NET's
/// SignedXml does it (a copy of the element with the namespaces it inherits).
/// </summary>
public class WhitespaceTests
{
    private const string C14NWithComments = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

    [Fact]
    public void CheckSignature_IndentedSignedInfo_IsValid()
    {
        byte[] indented = IndentAndResign(SignPlainXml(), signedInfo: true, signedProperties: false);

        XadesSignature parsed = SignatureXml.Parse(indented);

        Assert.True(parsed.CheckSignature(InMemoryDocuments.FromTestData("plain.xml").Resolve));
        Assert.True(parsed.ValidSignedInfo);
    }

    [Fact]
    public void CheckSignature_IndentedSignedProperties_IsValid()
    {
        byte[] indented = IndentAndResign(SignPlainXml(), signedInfo: false, signedProperties: true);

        XadesSignature parsed = SignatureXml.Parse(indented);

        Assert.True(parsed.CheckSignature(InMemoryDocuments.FromTestData("plain.xml").Resolve));
        Assert.True(parsed.ValidSignedProperties);
    }

    [Fact]
    public void CheckSignature_IndentedEverywhere_IsValid()
    {
        byte[] indented = IndentAndResign(SignPlainXml(), signedInfo: true, signedProperties: true);

        Assert.True(SignatureXml.Parse(indented).CheckSignature(InMemoryDocuments.FromTestData("plain.xml").Resolve));
    }

    /// <summary>The SBR filter transforms (XPath Filter 2.0) in the document references, indented as well.</summary>
    [Fact]
    public void CheckSignature_IndentedFilterTransforms_IsValid()
    {
        TransformSet filter = BaselineSigner.TransformSetByName(Baseline.LoadSettings(), Baseline.TransformSetFilterSubtract);
        byte[] signature;
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            signature = BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { new DocumentToSign("instance.xbrl", filter, Baseline.CommitmentExpressOpinion) });
        byte[] indented = IndentAndResign(signature, signedInfo: true, signedProperties: true);
        Assert.Contains("\n          <XPath", System.Text.Encoding.UTF8.GetString(indented));

        XadesSignature parsed = SignatureXml.Parse(indented);

        Assert.True(parsed.CheckSignature(InMemoryDocuments.FromTestData("instance.xbrl").Resolve));
    }

    /// <summary>Whitespace is signed: changing it after signing breaks the signature, as any other change does.</summary>
    [Fact]
    public void CheckSignature_WhitespaceChangedAfterSigning_IsInvalid()
    {
        byte[] indented = IndentAndResign(SignPlainXml(), signedInfo: true, signedProperties: false);
        byte[] changed = SignatureXml.Modify(indented, (document, nsm) =>
            SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignedInfo").AppendChild(document.CreateWhitespace("  ")));

        XadesSignature parsed = SignatureXml.Parse(changed);

        Assert.False(parsed.CheckSignature(InMemoryDocuments.FromTestData("plain.xml").Resolve));
        Assert.False(parsed.ValidSignedInfo);
    }

    private static byte[] IndentAndResign(byte[] signature, bool signedInfo, bool signedProperties)
    {
        XmlDocument document = SignatureXml.Load(signature);
        XmlNamespaceManager nsm = SignatureXml.Namespaces(document);
        XmlElement signedInfoElement = SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignedInfo");

        if (signedProperties)
        {
            XmlElement signedPropertiesElement = SignatureXml.SelectElement(document, nsm, "//xades:SignedProperties");
            Indent(signedPropertiesElement, Depth(signedPropertiesElement));
            byte[] digest;
            using (SHA256 sha = SHA256.Create())
                digest = sha.ComputeHash(Canonicalize(signedPropertiesElement));
            SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignedInfo/ds:Reference[@URI='#signed-properties']/ds:DigestValue").InnerText = Convert.ToBase64String(digest);
        }

        if (signedInfo)
            Indent(signedInfoElement, Depth(signedInfoElement));

        Assert.Equal(C14NWithComments, SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod").GetAttribute("Algorithm"));
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
        using (RSA key = certificate.GetRSAPrivateKey())
        {
            byte[] value = key.SignData(Canonicalize(signedInfoElement), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            SignatureXml.SelectElement(document, nsm, "/ds:Signature/ds:SignatureValue").InnerText = Convert.ToBase64String(value);
        }
        return SignatureXml.ToBytes(document);
    }

    /// <summary>Line break and two spaces per level before every child element, and before the closing tag.</summary>
    private static void Indent(XmlElement element, int depth)
    {
        List<XmlElement> children = element.ChildNodes.OfType<XmlElement>().ToList();
        if (children.Count == 0)
            return;
        foreach (XmlElement child in children)
        {
            element.InsertBefore(element.OwnerDocument!.CreateWhitespace("\n" + new string(' ', 2 * (depth + 1))), child);
            Indent(child, depth + 1);
        }
        element.AppendChild(element.OwnerDocument!.CreateWhitespace("\n" + new string(' ', 2 * depth)));
    }

    private static int Depth(XmlNode node)
    {
        int depth = 0;
        for (XmlNode? parent = node.ParentNode; parent is XmlElement; parent = parent.ParentNode)
            depth++;
        return depth;
    }

    /// <summary>
    /// Inclusive C14N with comments of an element in its document context: a copy of the element with every namespace it
    /// inherits declared on it, as SignedXml canonicalizes SignedInfo.
    /// </summary>
    private static byte[] Canonicalize(XmlElement element)
    {
        XmlDocument copy = new XmlDocument { PreserveWhitespace = true };
        XmlElement root = (XmlElement)copy.ImportNode(element, deep: true);
        copy.AppendChild(root);
        IDictionary<string, string> inScope = element.CreateNavigator()!.GetNamespacesInScope(XmlNamespaceScope.ExcludeXml);
        foreach (KeyValuePair<string, string> ns in inScope)
        {
            string attribute = ns.Key.Length == 0 ? "xmlns" : "xmlns:" + ns.Key;
            if (!root.HasAttribute(attribute) && ns.Value.Length > 0)
                root.SetAttribute(attribute, ns.Value);
        }

        XmlDsigC14NWithCommentsTransform c14n = new XmlDsigC14NWithCommentsTransform();
        c14n.LoadInput(copy);
        using (Stream output = (Stream)c14n.GetOutput(typeof(Stream)))
        using (MemoryStream buffer = new MemoryStream())
        {
            output.CopyTo(buffer);
            return buffer.ToArray();
        }
    }

    private static byte[] SignPlainXml()
    {
        InMemoryDocuments documents = InMemoryDocuments.FromTestData("plain.xml");
        XadesFile file = new XadesFile("plain.xml", null, SignedXml.XmlDsigSHA256Url) { CommitmentTypeId = Baseline.CommitmentIntegrityOfObject };
        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
            return BaselineSigner.Sign(certificate, Baseline.LoadPolicyV2(), new[] { file }, documents.Resolve);
    }
}

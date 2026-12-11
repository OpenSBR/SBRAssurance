using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// XmlDsigFilterTransform (XML-Signature XPath Filter 2.0) and the xml:* attribute workaround.
/// Expected outputs are derived by hand from the filter 2.0 and C14N rules, not taken from the library's output.
/// </summary>
public class XmlDsigFilterTransformTests
{
    /// <summary>The example from the XPath Filter 2.0 recommendation, with this exact indentation.</summary>
    private const string FilterExampleDocument =
        "<Document>\n" +
        "  <ToBeSigned>\n" +
        "    <!-- comment -->\n" +
        "    <Data/>\n" +
        "    <NotToBeSigned>\n" +
        "      <ReallyToBeSigned>\n" +
        "        <!-- comment -->\n" +
        "        <Data/>\n" +
        "      </ReallyToBeSigned>\n" +
        "    </NotToBeSigned>\n" +
        "  </ToBeSigned>\n" +
        "  <ToBeSigned>\n" +
        "    <Data/>\n" +
        "    <NotToBeSigned>\n" +
        "      <Data/>\n" +
        "    </NotToBeSigned>\n" +
        "  </ToBeSigned>\n" +
        "</Document>";

    /// <summary>
    /// intersect //ToBeSigned, subtract //NotToBeSigned, union //ReallyToBeSigned. Document element and the text between
    /// the ToBeSigned elements are outside the intersection; the NotToBeSigned subtrees are removed, except
    /// ReallyToBeSigned which is added back. The text nodes directly inside NotToBeSigned are removed with it.
    /// </summary>
    [Fact]
    public void Filter_IntersectSubtractUnion_SpecExample()
    {
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform(
            new[] { "//ToBeSigned", "//NotToBeSigned", "//ReallyToBeSigned" },
            new[] { XmlDSigFilterType.intersect, XmlDSigFilterType.subtract, XmlDSigFilterType.union });

        string expected =
            "<ToBeSigned>\n" +
            "    <!-- comment -->\n" +
            "    <Data></Data>\n" +
            "    <ReallyToBeSigned>\n" +
            "        <!-- comment -->\n" +
            "        <Data></Data>\n" +
            "      </ReallyToBeSigned>\n" +
            "  </ToBeSigned>" +
            "<ToBeSigned>\n" +
            "    <Data></Data>\n" +
            "    \n" +
            "  </ToBeSigned>";

        Assert.Equal(expected, ApplyAndCanonicalize(transform, FilterExampleDocument));
    }

    [Theory]
    [InlineData("//c", XmlDSigFilterType.subtract, "<a><b>1</b></a>")]
    [InlineData("//b", XmlDSigFilterType.intersect, "<b>1</b>")]
    [InlineData("//b | //c", XmlDSigFilterType.intersect, "<b>1</b><c>2</c>")]
    [InlineData("/a", XmlDSigFilterType.union, "<a><b>1</b><c>2</c></a>")]
    public void Filter_SingleOperation(string xpath, XmlDSigFilterType filter, string expected)
    {
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform(xpath, filter);

        Assert.Equal(expected, ApplyAndCanonicalize(transform, "<a><b>1</b><c>2</c></a>"));
    }

    [Fact]
    public void Filter_SubtractEverythingThenUnion_AddsSubtreeBack()
    {
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform(
            new[] { "/a", "//c" },
            new[] { XmlDSigFilterType.subtract, XmlDSigFilterType.union });

        Assert.Equal("<c>2</c>", ApplyAndCanonicalize(transform, "<a><b>1</b><c>2</c></a>"));
    }

    [Fact]
    public void Filter_WithNamespacePrefix_SelectsNamespacedElements()
    {
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform(
            "/x:a/x:c", XmlDSigFilterType.subtract, new Dictionary<string, string> { ["x"] = "urn:x" });

        Assert.Equal("<a xmlns=\"urn:x\"><b>1</b></a>", ApplyAndCanonicalize(transform, "<a xmlns=\"urn:x\"><b>1</b><c>2</c></a>"));
    }

    /// <summary>GetXml and LoadInnerXml round trip with one XPath element (as in Settings.xml and the SBR policy).</summary>
    [Fact]
    public void GetXml_ThenLoadInnerXml_SingleXPath_GivesSameOutput()
    {
        XmlDsigFilterTransform original = new XmlDsigFilterTransform(
            "/x:a/x:c", XmlDSigFilterType.subtract, new Dictionary<string, string> { ["x"] = "urn:x" });
        const string document = "<a xmlns=\"urn:x\"><b>1</b><c>2</c></a>";

        XmlElement xml = original.GetXml();
        Assert.Equal("http://www.w3.org/2002/06/xmldsig-filter2", xml.GetAttribute("Algorithm"));

        XmlDsigFilterTransform reloaded = new XmlDsigFilterTransform();
        reloaded.LoadInnerXml(xml.ChildNodes);

        Assert.Equal("<a xmlns=\"urn:x\"><b>1</b></a>", ApplyAndCanonicalize(reloaded, document));
    }

    /// <summary>
    /// GetInnerXml appends every XPath element to a new XmlDocument, which can have only one root element, so a filter with
    /// more than one XPath can't be serialized, and no signature can be created with it.
    /// </summary>
    [Fact]
    public void GetXml_ThenLoadInnerXml_MultipleXPaths_GivesSameOutput()
    {
        XmlDsigFilterTransform original = new XmlDsigFilterTransform(
            new[] { "//ToBeSigned", "//NotToBeSigned", "//ReallyToBeSigned" },
            new[] { XmlDSigFilterType.intersect, XmlDSigFilterType.subtract, XmlDSigFilterType.union });

        XmlElement xml = original.GetXml();
        Assert.Equal("http://www.w3.org/2002/06/xmldsig-filter2", xml.GetAttribute("Algorithm"));

        XmlDsigFilterTransform reloaded = new XmlDsigFilterTransform();
        reloaded.LoadInnerXml(xml.ChildNodes);

        Assert.Equal(ApplyAndCanonicalize(original, FilterExampleDocument), ApplyAndCanonicalize(reloaded, FilterExampleDocument));
    }

    /// <summary>
    /// Issue #2: a transform written with indentation and read with whitespace preserved has whitespace (and maybe comments)
    /// between its XPath elements. They are layout, not part of the filter.
    /// </summary>
    [Fact]
    public void LoadInnerXml_WhitespaceAndCommentsBetweenXPaths_AreIgnored()
    {
        XmlDocument transformXml = new XmlDocument { PreserveWhitespace = true };
        transformXml.LoadXml(
            "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n" +
            "  <!-- remove c -->\n" +
            "  <XPath xmlns=\"http://www.w3.org/2002/06/xmldsig-filter2\" xmlns:x=\"urn:x\" Filter=\"subtract\">/x:a/x:c</XPath>\n" +
            "</Transform>");
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform();

        transform.LoadInnerXml(transformXml.DocumentElement!.ChildNodes);

        Assert.Equal("<a xmlns=\"urn:x\"><b>1</b></a>", ApplyAndCanonicalize(transform, "<a xmlns=\"urn:x\"><b>1</b><c>2</c></a>"));
    }

    [Fact]
    public void LoadInnerXml_TextBetweenXPaths_IsRejected()
    {
        XmlDocument transformXml = new XmlDocument { PreserveWhitespace = true };
        transformXml.LoadXml(
            "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\">text" +
            "<XPath xmlns=\"http://www.w3.org/2002/06/xmldsig-filter2\" Filter=\"subtract\">/a/c</XPath></Transform>");

        Assert.Throws<CryptographicException>(() => new XmlDsigFilterTransform().LoadInnerXml(transformXml.DocumentElement!.ChildNodes));
    }

    [Fact]
    public void LoadInnerXml_XPathWithLessThan_IsEvaluated()
    {
        XmlDocument transformXml = new XmlDocument();
        transformXml.LoadXml("<XPath xmlns=\"http://www.w3.org/2002/06/xmldsig-filter2\" Filter=\"intersect\">//b[string-length(text()) &lt; 2]</XPath>");
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform();
        transform.LoadInnerXml(transformXml.ChildNodes);

        Assert.Equal("<b>1</b>", ApplyAndCanonicalize(transform, "<a><b>1</b><c>22</c></a>"));
    }

    /// <summary>
    /// C14N rule: xml:* attributes of omitted ancestors are inherited by the nearest INCLUDED element only, not by its
    /// descendants. .NET propagates them to all descendants; XmlDsigWorkaround corrects that.
    /// </summary>
    [Fact]
    public void Filter_OmittedAncestorWithXmlLang_IsInheritedByApexOnly()
    {
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform("//a", XmlDSigFilterType.intersect);

        Assert.Equal(
            "<a xml:lang=\"nl\"><b>text</b><c xml:lang=\"en\">x</c></a>",
            ApplyAndCanonicalize(transform, "<root xml:lang=\"nl\"><a><b>text</b><c xml:lang=\"en\">x</c></a></root>"));
    }

    [Fact]
    public void XPathTransformFix_OmittedAncestorWithXmlLang_IsInheritedByApexOnly()
    {
        XmlDsigXPathTransformFix transform = new XmlDsigXPathTransformFix("ancestor-or-self::a");

        Assert.Equal(
            "<a xml:lang=\"nl\"><b>text</b><c xml:lang=\"en\">x</c></a>",
            ApplyAndCanonicalize(transform, "<root xml:lang=\"nl\"><a><b>text</b><c xml:lang=\"en\">x</c></a></root>"));
    }

    /// <summary>
    /// The framework's own XPath transform, without the workaround, puts xml:lang on every descendant. This documents why
    /// XmlDsigWorkaround exists. If this test fails after a framework update, the framework bug is fixed there and the
    /// workaround may be removable (the golden tests must then still pass).
    /// </summary>
    [Fact]
    public void FrameworkXPathTransform_WithoutWorkaround_PropagatesXmlLangToDescendants()
    {
        XmlDocument transformXml = new XmlDocument();
        transformXml.LoadXml("<XPath xmlns=\"http://www.w3.org/2000/09/xmldsig#\">ancestor-or-self::a</XPath>");
        XmlDsigXPathTransform transform = new XmlDsigXPathTransform();
        transform.LoadInnerXml(transformXml.ChildNodes);

        string output = ApplyAndCanonicalize(transform, "<root xml:lang=\"nl\"><a><b>text</b><c xml:lang=\"en\">x</c></a></root>");

        Assert.Contains("<b xml:lang=\"nl\">", output);
    }

    /// <summary>
    /// XPath Filter 2.0: the namespace context of the expression is the set of namespaces in scope for the XPath element,
    /// including declarations on its ancestors. Only declarations on the XPath element itself are used.
    /// </summary>
    [KnownBugFact("B11")]
    public void LoadInnerXml_PrefixDeclaredOnAncestor_IsInScope()
    {
        XmlDocument transformXml = new XmlDocument();
        transformXml.LoadXml("<Transform xmlns:t=\"urn:t\"><XPath xmlns=\"http://www.w3.org/2002/06/xmldsig-filter2\" Filter=\"intersect\">//t:b</XPath></Transform>");
        XmlDsigFilterTransform transform = new XmlDsigFilterTransform();
        transform.LoadInnerXml(transformXml.DocumentElement!.ChildNodes);

        Assert.Equal("<t:b xmlns:t=\"urn:t\">1</t:b>", ApplyAndCanonicalize(transform, "<a xmlns:t=\"urn:t\"><t:b>1</t:b><c>2</c></a>"));
    }

    private static string ApplyAndCanonicalize(Transform transform, string xml)
    {
        XmlDocument document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(xml);

        transform.LoadInput(document);
        object nodes = transform.GetOutput();

        XmlDsigC14NWithCommentsTransform c14n = new XmlDsigC14NWithCommentsTransform();
        c14n.LoadInput(nodes);
        using (Stream output = (Stream)c14n.GetOutput(typeof(Stream)))
        using (StreamReader reader = new StreamReader(output, Encoding.UTF8))
            return reader.ReadToEnd();
    }
}

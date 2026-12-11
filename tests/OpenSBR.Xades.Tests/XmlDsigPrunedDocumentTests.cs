using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// Issue #3: XmlDsigFilterTransform returns a pruned copy of the document instead of the node-set when the node-set keeps
/// the parent of every node, because .NET canonicalizes a node-set in quadratic time. These tests canonicalize both
/// outputs and require identical octets, with and without comments, and check which path was taken.
/// </summary>
public class XmlDsigPrunedDocumentTests
{
    /// <summary>Namespaces (default, undeclared, redeclared, unused), xml:* attributes, comments and PIs inside and outside
    /// the root element, CDATA, characters that C14N escapes, and whitespace.</summary>
    private const string Document =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
        "<!-- before -->\n" +
        "<?pi before?>\n" +
        "<r:root xmlns:r=\"urn:r\" xmlns=\"urn:default\" xmlns:unused=\"urn:unused\" xml:lang=\"nl\" attr=\"a&amp;b&lt;&quot;&#9;&#10;&#13;\" r:z=\"1\">\n" +
        "  <child xml:space=\"preserve\" b=\"2\" a=\"1\">text &amp; &lt;more&gt; &#13; \"quoted\"</child>\n" +
        "  <r:x xmlns=\"\" xmlns:r=\"urn:r2\"><y z=\"1\"/><![CDATA[cdata <here> & ]]></r:x>\n" +
        "  <!-- inside -->\n" +
        "  <remove-me xml:lang=\"en\" xmlns:m=\"urn:m\"><keep m:k=\"v\">kept</keep></remove-me>\n" +
        "  <?pi inside?>\n" +
        "  <deep xmlns:d=\"urn:d\"><d:e d:attr=\"v\" plain=\"p\"/><d:f xml:lang=\"\"/></deep>\n" +
        "</r:root>\n" +
        "<!-- after -->\n" +
        "<?pi after?>";

    public static TheoryData<string, XmlDSigFilterType, bool> SingleFilterCases => new TheoryData<string, XmlDSigFilterType, bool>
    {
        { "//*[local-name()='remove-me']", XmlDSigFilterType.subtract, true },
        { "//comment()", XmlDSigFilterType.subtract, true },
        { "//processing-instruction()", XmlDSigFilterType.subtract, true },
        { "//text()[normalize-space()='']", XmlDSigFilterType.subtract, true },
        { "//@b | //@xml:space", XmlDSigFilterType.subtract, true },
        { "//@xml:lang", XmlDSigFilterType.subtract, true },
        { "//*[local-name()='x']", XmlDSigFilterType.subtract, true },
        { "//*[local-name()='y']", XmlDSigFilterType.subtract, true },
        { "//*[local-name()='e']/@*", XmlDSigFilterType.subtract, true },
        { "//*[local-name()='child'] | //comment()[1]", XmlDSigFilterType.subtract, true },
        { "/*/@*", XmlDSigFilterType.subtract, true },
        { "/", XmlDSigFilterType.intersect, true },
        { "/", XmlDSigFilterType.union, true },
        { "//*", XmlDSigFilterType.intersect, true },
        // keeps nodes whose parent is left out: node-set path
        { "//*[local-name()='child']", XmlDSigFilterType.intersect, false },
        { "/*/*", XmlDSigFilterType.intersect, false },
        // only nodes outside the root element remain: node-set path
        { "/*", XmlDSigFilterType.subtract, false },
    };

    [Theory]
    [MemberData(nameof(SingleFilterCases))]
    public void SingleFilter_PrunedDocument_CanonicalizesLikeNodeSet(string xpath, XmlDSigFilterType filter, bool pruned)
    {
        AssertBothPathsEqual(() => new XmlDsigFilterTransform(xpath, filter), Document, pruned);
    }

    [Fact]
    public void SubtractThenUnionInsideRemovedSubtree_UsesNodeSet()
    {
        AssertBothPathsEqual(
            () => new XmlDsigFilterTransform(
                new[] { "//*[local-name()='remove-me']", "//*[local-name()='keep']" },
                new[] { XmlDSigFilterType.subtract, XmlDSigFilterType.union }),
            Document, expectPruned: false);
    }

    [Fact]
    public void SubtractWithNamespacePrefix_PrunedDocument_CanonicalizesLikeNodeSet()
    {
        Dictionary<string, string> namespaces = new Dictionary<string, string> { { "d", "urn:d" }, { "r", "urn:r" } };
        AssertBothPathsEqual(() => new XmlDsigFilterTransform("//d:e | /r:root/@r:z", XmlDSigFilterType.subtract, namespaces), Document, expectPruned: true);
    }

    [Fact]
    public void DocumentWithDtd_UsesNodeSet()
    {
        string withDtd = "<!DOCTYPE a [<!ATTLIST b c CDATA \"default\">]><a><b>1</b><b c=\"x\">2</b><d/></a>";

        AssertBothPathsEqual(() => new XmlDsigFilterTransform("//d", XmlDSigFilterType.subtract), withDtd, expectPruned: false);
    }

    public static TheoryData<string, string, bool> TransformSetCases()
    {
        TheoryData<string, string, bool> data = new TheoryData<string, string, bool>();
        foreach (string document in new[] { "instance.xbrl", "linkbase.xml", "plain.xml", "schema.xsd" })
        {
            data.Add(document, Baseline.TransformSetFilterSubtract, true);
            data.Add(document, Baseline.TransformSetFilterIntersect, false);
        }
        return data;
    }

    /// <summary>The filter transforms of the shipped transform sets, on the test documents</summary>
    [Theory]
    [MemberData(nameof(TransformSetCases))]
    public void TransformSet_PrunedDocument_CanonicalizesLikeNodeSet(string documentName, string transformSetName, bool pruned)
    {
        Settings settings = Baseline.LoadSettings();
        TransformSet transformSet = settings.TransformSets.Single(x => x.Name == transformSetName);
        XmlDsigFilterTransform filter = (XmlDsigFilterTransform)transformSet.TransformChain[0];
        string xml = File.ReadAllText(TestPaths.Document(documentName));

        AssertBothPathsEqual(() => (XmlDsigFilterTransform)XmlDsigTransforms.Clone(Chain(filter))[0], xml, pruned);
    }

    /// <summary>
    /// A generated instance of about 40,000 elements with the subtract set: the node-set path takes minutes for this size,
    /// the pruned document well under the limit. Guards against falling back to the node-set path for the shipped set.
    /// </summary>
    [Fact]
    public void TransformSetSubtract_LargeDocument_IsLinear()
    {
        Settings settings = Baseline.LoadSettings();
        TransformChain chain = settings.TransformSets.Single(x => x.Name == Baseline.TransformSetFilterSubtract).TransformChain;
        StringBuilder xml = new StringBuilder("<xbrli:xbrl xmlns:xbrli=\"http://www.xbrl.org/2003/instance\" xmlns:td=\"urn:td\">\n");
        for (int i = 0; i < 20000; i++)
            xml.Append("  <td:Fact").Append(i).Append(" contextRef=\"c\">").Append(i).Append("</td:Fact").Append(i).Append(">\n  <!-- c -->\n");
        xml.Append("  <td:EmailAddressContact contextRef=\"c\">a@example.org</td:EmailAddressContact>\n</xbrli:xbrl>");

        Stopwatch stopwatch = Stopwatch.StartNew();
        using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(xml.ToString())))
            XadesUtils.ComputeDigest(stream, chain, SignedXml.XmlDsigSHA256Url);
        stopwatch.Stop();

        Assert.True(stopwatch.Elapsed.TotalSeconds < 20, $"digest took {stopwatch.Elapsed.TotalSeconds:0.0} s");
    }

    /// <summary>
    /// Generated documents (nesting, prefixes, default namespace declarations and undeclarations, xml:lang and xml:space,
    /// escaped characters, comments, processing instructions, CDATA, whitespace) with generated filters. Fixed seeds, so a
    /// failure can be reproduced; the seed is in the message.
    /// </summary>
    [Fact]
    public void GeneratedDocumentsAndFilters_PrunedDocument_CanonicalizesLikeNodeSet()
    {
        int pruned = 0;
        for (int seed = 0; seed < 400; seed++)
        {
            System.Random random = new System.Random(seed);
            string xml = GenerateDocument(random);
            string[] xpaths = new string[random.Next(1, 4)];
            XmlDSigFilterType[] filters = new XmlDSigFilterType[xpaths.Length];
            for (int i = 0; i < xpaths.Length; i++)
            {
                xpaths[i] = GenerateXPath(random);
                filters[i] = random.Next(4) == 0 ? (XmlDSigFilterType)random.Next(3) : XmlDSigFilterType.subtract;
            }

            foreach (bool withComments in new[] { true, false })
            {
                object nodeSetOutput = Apply(new XmlDsigFilterTransform(xpaths, filters), xml, allowPrunedDocument: false);
                object output = Apply(new XmlDsigFilterTransform(xpaths, filters), xml, allowPrunedDocument: true);
                if (withComments && output is XmlDocument)
                    pruned++;
                string expected = Canonicalize(nodeSetOutput, withComments);
                string actual = Canonicalize(output, withComments);
                Assert.True(expected == actual, $"seed {seed}, comments {withComments}, filters {string.Join(" ; ", xpaths.Zip(filters, (x, f) => f + " " + x))}\n{xml}\nexpected: {expected}\nactual:   {actual}");
            }
        }
        // most generated filters are subtract filters: the pruned path must actually be exercised
        Assert.True(pruned > 200, $"pruned path taken {pruned} times");
    }

    private static readonly string[] Prefixes = { "", "p", "q" };
    private static readonly string[] NamespaceUris = { "urn:a", "urn:b", "urn:c" };
    private static readonly string[] Names = { "e", "f", "g" };
    private static readonly string[] Texts = { "x", " ", "\n  ", "a &amp; b", "&lt;c&gt;", "&#13;", "\"q\"", "téxt" };

    private static string GenerateDocument(System.Random random)
    {
        StringBuilder xml = new StringBuilder();
        if (random.Next(2) == 0)
            xml.Append("<!-- c0 -->\n");
        if (random.Next(3) == 0)
            xml.Append("<?pi0 data?>\n");
        GenerateElement(random, xml, 0);
        if (random.Next(2) == 0)
            xml.Append("\n<!-- c1 -->");
        return xml.ToString();
    }

    private static void GenerateElement(System.Random random, StringBuilder xml, int depth)
    {
        // every prefix is declared on the root element and may be redeclared below
        string prefix = Prefixes[random.Next(Prefixes.Length)];
        string name = (prefix.Length > 0 ? prefix + ":" : "") + Names[random.Next(Names.Length)];
        xml.Append('<').Append(name);
        if (depth == 0)
            xml.Append(" xmlns:p=\"urn:a\" xmlns:q=\"urn:b\"");
        if (random.Next(4) == 0)
            xml.Append(" xmlns=\"").Append(random.Next(3) == 0 ? "" : NamespaceUris[random.Next(NamespaceUris.Length)]).Append('"');
        if (depth > 0 && random.Next(6) == 0)
            xml.Append(" xmlns:p=\"").Append(NamespaceUris[random.Next(NamespaceUris.Length)]).Append('"');
        if (random.Next(4) == 0)
            xml.Append(" xml:lang=\"").Append(random.Next(3) == 0 ? "" : "nl").Append('"');
        if (random.Next(6) == 0)
            xml.Append(" xml:space=\"preserve\"");
        if (random.Next(2) == 0)
            xml.Append(" b=\"v&amp;&lt;&quot;&#9;&#10;\"");
        if (random.Next(3) == 0)
            xml.Append(" a=\"1\"");
        if (random.Next(4) == 0)
            xml.Append(" q:c=\"2\"");
        xml.Append('>');

        int children = depth < 4 ? random.Next(0, 5) : 0;
        for (int i = 0; i < children; i++)
        {
            switch (random.Next(6))
            {
                case 0:
                case 1:
                    GenerateElement(random, xml, depth + 1);
                    break;
                case 2:
                    xml.Append(Texts[random.Next(Texts.Length)]);
                    break;
                case 3:
                    xml.Append("<!-- c").Append(random.Next(10)).Append(" -->");
                    break;
                case 4:
                    xml.Append("<?pi").Append(random.Next(3)).Append(" d?>");
                    break;
                default:
                    xml.Append("<![CDATA[ <cdata> & ]]>");
                    break;
            }
        }
        xml.Append("</").Append(name).Append('>');
    }

    private static string GenerateXPath(System.Random random)
    {
        string name = Names[random.Next(Names.Length)];
        switch (random.Next(10))
        {
            case 0: return $"//*[local-name()='{name}']";
            case 1: return $"//*[local-name()='{name}'][{random.Next(1, 3)}]";
            case 2: return "//comment()";
            case 3: return "//processing-instruction()";
            case 4: return "//text()[normalize-space()='']";
            case 5: return "//@b | //@a";
            case 6: return "//@xml:lang | //@xml:space";
            case 7: return $"//*[local-name()='{name}']/@*";
            case 8: return "//text()";
            default: return $"/*/*[local-name()='{name}'] | /*/comment()";
        }
    }

    private static TransformChain Chain(Transform transform)
    {
        TransformChain chain = new TransformChain();
        chain.Add(transform);
        return chain;
    }

    /// <summary>Applies a new transform from createTransform on separate copies of the document, once per path, and
    /// compares the canonical forms with and without comments.</summary>
    private static void AssertBothPathsEqual(System.Func<XmlDsigFilterTransform> createTransform, string xml, bool expectPruned)
    {
        foreach (bool withComments in new[] { true, false })
        {
            object nodeSetOutput = Apply(createTransform(), xml, allowPrunedDocument: false);
            object output = Apply(createTransform(), xml, allowPrunedDocument: true);

            Assert.IsAssignableFrom<XmlNodeList>(nodeSetOutput);
            Assert.Equal(expectPruned, output is XmlDocument);
            Assert.Equal(Canonicalize(nodeSetOutput, withComments), Canonicalize(output, withComments));
        }
    }

    private static object Apply(XmlDsigFilterTransform transform, string xml, bool allowPrunedDocument)
    {
        XmlDocument document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using (XmlReader reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = null }))
            document.Load(reader);
        transform.LoadInput(document);
        return transform.GetOutput(allowPrunedDocument);
    }

    private static string Canonicalize(object input, bool withComments)
    {
        Transform c14n = withComments ? new XmlDsigC14NWithCommentsTransform() : new XmlDsigC14NTransform();
        c14n.LoadInput(input);
        using (Stream output = (Stream)c14n.GetOutput(typeof(Stream)))
        using (StreamReader reader = new StreamReader(output, Encoding.UTF8))
            return reader.ReadToEnd();
    }
}

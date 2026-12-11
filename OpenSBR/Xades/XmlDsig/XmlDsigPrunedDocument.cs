using System.Collections.Generic;
using System.Xml;

namespace OpenSBR.Xades
{
	/// <summary>
	/// Linear-time alternative for canonicalizing the node-set of a filter transform (issue #3).
	///
	/// .NET canonicalizes a node-set (CanonicalXml with an XmlNodeList) by looking up every node of the document in the
	/// node list with a linear scan, so the time grows with the square of the document size: hours for a document of tens of
	/// megabytes. Canonicalizing a whole document doesn't have that problem.
	///
	/// A node-set that keeps the parent of every node it contains (every node of a removed subtree is removed too, as with
	/// subtract filters) canonicalizes to the same octets as a copy of the document from which the other nodes are removed:
	/// no element in the output has an omitted ancestor, so no namespace or xml:* attribute has to be taken over from one.
	/// Node-sets without that property (an intersect filter that leaves out the root element, for example) keep the
	/// node-set path.
	///
	/// The equivalence is verified by XmlDsigPrunedDocumentTests, which compare both paths octet for octet.
	/// </summary>
	internal static class XmlDsigPrunedDocument
	{
		private const string XmlnsNamespaceUrl = "http://www.w3.org/2000/xmlns/";
		private const string XmlNamespaceUrl = "http://www.w3.org/XML/1998/namespace";

		/// <summary>
		/// A copy of document with only the nodes in nodeSet, or null if the node-set doesn't qualify
		/// </summary>
		/// <param name="document">The input document of the filter transform</param>
		/// <param name="nodeSet">The filter result: nodes of document, including namespace declaration attributes</param>
		public static XmlDocument TryCreate(XmlDocument document, XmlNodeList nodeSet)
		{
			// a DTD can supply default attributes and entities that a copy without it would render differently
			if (document.DocumentType != null || document.DocumentElement == null)
				return null;

			HashSet<XmlNode> included = new HashSet<XmlNode>();
			foreach (XmlNode node in nodeSet)
				if (node != null)
					included.Add(node);

			if (!included.Contains(document.DocumentElement) || !IsParentClosed(included))
				return null;

			return Copy(document, included);
		}

		/// <summary>
		/// Every node in the set has its parent (or for an attribute, its element) in the set too. The document node itself
		/// produces no output and counts as included. Namespace declarations are exempt: the filter adds them for every
		/// element, and they matter only on elements that are kept.
		/// </summary>
		private static bool IsParentClosed(HashSet<XmlNode> included)
		{
			foreach (XmlNode node in included)
			{
				switch (node.NodeType)
				{
					case XmlNodeType.Document:
						break;
					case XmlNodeType.Attribute:
						XmlAttribute attribute = (XmlAttribute)node;
						if (attribute.NamespaceURI == XmlnsNamespaceUrl)
							break;
						if (attribute.OwnerElement == null || !included.Contains(attribute.OwnerElement))
							return false;
						break;
					default:
						XmlNode parent = node.ParentNode;
						if (parent == null)
							return false;
						if (parent.NodeType != XmlNodeType.Document && !included.Contains(parent))
							return false;
						break;
				}
			}
			return true;
		}

		/// <summary>
		/// Builds a copy of original with only the nodes in the set. Children are walked forward and appended, both constant
		/// time per node; PreviousSibling and RemoveChild are linear in System.Xml and would make this quadratic again.
		/// Null if a kept element would lose a namespace declaration: the copy would then declare namespaces that the
		/// node-set doesn't render.
		/// </summary>
		private static XmlDocument Copy(XmlDocument original, HashSet<XmlNode> included)
		{
			XmlDocument copy = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
			Queue<KeyValuePair<XmlNode, XmlNode>> pending = new Queue<KeyValuePair<XmlNode, XmlNode>>();
			pending.Enqueue(new KeyValuePair<XmlNode, XmlNode>(original, copy));
			while (pending.Count > 0)
			{
				KeyValuePair<XmlNode, XmlNode> pair = pending.Dequeue();
				for (XmlNode child = pair.Key.FirstChild; child != null; child = child.NextSibling)
				{
					if (!included.Contains(child))
						continue;
					XmlNode childCopy = copy.ImportNode(child, false);     // an element comes with its attributes
					if (child is XmlElement element && !RemoveExcludedAttributes(element, (XmlElement)childCopy, included))
						return null;
					pair.Value.AppendChild(childCopy);
					if (child.HasChildNodes && child.NodeType == XmlNodeType.Element)
						pending.Enqueue(new KeyValuePair<XmlNode, XmlNode>(child, childCopy));
				}
			}
			return copy;
		}

		/// <summary>
		/// Removes from copy the attributes of original that aren't in the set (ImportNode keeps their order), except xml:*
		/// attributes. False if a namespace declaration other than xmlns="" isn't in the set.
		/// </summary>
		private static bool RemoveExcludedAttributes(XmlElement original, XmlElement copy, HashSet<XmlNode> included)
		{
			XmlAttributeCollection attributes = original.Attributes;
			for (int i = attributes.Count - 1; i >= 0; i--)
			{
				XmlAttribute attribute = attributes[i];
				if (included.Contains(attribute))
					continue;
				// .NET renders the xml:* attributes of an element in the node-set even when the attribute itself was filtered out;
				// the copy keeps them to give the same octets (verified by the tests)
				if (attribute.NamespaceURI == XmlNamespaceUrl)
					continue;
				// xmlns="" has no namespace node in XPath, so it is never in the set; the copy keeps it to undeclare the default
				// namespace, which canonicalization renders as the node-set path does (verified by the tests)
				if (attribute.NamespaceURI == XmlnsNamespaceUrl)
				{
					if (attribute.Prefix.Length == 0 && attribute.Value.Length == 0)
						continue;
					return false;
				}
				copy.Attributes.RemoveAt(i);
			}
			return true;
		}
	}
}

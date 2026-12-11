using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace OpenSBR.Xades
{
	/// <summary>
	/// Creates a transform from its algorithm URI.
	///
	/// CryptoConfig.CreateFromName depends on the runtime's name mappings, and not every runtime resolves the C14N URIs:
	/// code using CryptoConfig would then silently drop those transforms. This factory maps the
	/// standard transforms explicitly, with the same overrides that XadesSignature registers (the filter2 transform and the
	/// fixed XPath transform), and falls back to CryptoConfig for anything else.
	/// </summary>
	public static class XmlDsigTransforms
	{
		/// <summary>Algorithm URI of XPath Filter 2.0</summary>
		public const string Filter2Url = "http://www.w3.org/2002/06/xmldsig-filter2";

		/// <summary>
		/// A new chain with new transform instances, configured from the XML of the originals (B09).
		///
		/// Transform objects keep state: LoadInput stores the input until GetOutput. A chain that is shared, such as a parsed
		/// transform set or policy, gives wrong digests when it's used by two threads at once. The library therefore runs
		/// every digest calculation on a copy; only the configuration of the original is read.
		/// </summary>
		/// <exception cref="CryptographicException">A transform in the chain can't be recreated</exception>
		public static TransformChain Clone(TransformChain transformChain)
		{
			if (transformChain == null)
				return null;

			TransformChain clone = new TransformChain();
			foreach (Transform transform in transformChain)
			{
				Transform copy = Create(transform.Algorithm);
				if (copy == null)
					throw new CryptographicException($"Transform {transform.Algorithm} can't be copied");
				XmlElement xml = transform.GetXml();
				copy.LoadInnerXml(xml.ChildNodes);
				clone.Add(copy);
			}
			return clone;
		}

		/// <summary>Returns a new transform instance, or null if the algorithm is unknown.</summary>
		public static Transform Create(string algorithm)
		{
			switch (algorithm)
			{
				case SignedXml.XmlDsigC14NTransformUrl:
					return new XmlDsigC14NTransform();
				case SignedXml.XmlDsigC14NWithCommentsTransformUrl:
					return new XmlDsigC14NWithCommentsTransform();
				case SignedXml.XmlDsigExcC14NTransformUrl:
					return new XmlDsigExcC14NTransform();
				case SignedXml.XmlDsigExcC14NWithCommentsTransformUrl:
					return new XmlDsigExcC14NWithCommentsTransform();
				case SignedXml.XmlDsigBase64TransformUrl:
					return new XmlDsigBase64Transform();
				case SignedXml.XmlDsigEnvelopedSignatureTransformUrl:
					return new XmlDsigEnvelopedSignatureTransform();
				case SignedXml.XmlDsigXsltTransformUrl:
					return new XmlDsigXsltTransform();
				case SignedXml.XmlDsigXPathTransformUrl:
					return new XmlDsigXPathTransformFix();
				case Filter2Url:
					return new XmlDsigFilterTransform();
				default:
					return CryptoConfig.CreateFromName(algorithm) as Transform;
			}
		}
	}
}

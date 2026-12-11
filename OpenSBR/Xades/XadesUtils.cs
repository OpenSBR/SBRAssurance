using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace OpenSBR.Xades
{
	/// <summary>Digest helpers shared by signing, checking and policy handling</summary>
	public class XadesUtils
	{
		/// <summary>
		/// Digest of a document after the transform chain, as used for references and signature policies.
		/// The transform chain is stateful: don't share one instance between threads.
		/// </summary>
		/// <param name="stream">Document content</param>
		/// <param name="transformChain">Transforms to apply first; null or empty for the raw bytes</param>
		/// <param name="digestMethod">Digest algorithm URI, for example SignedXml.XmlDsigSHA256Url</param>
		public static byte[] ComputeDigest(Stream stream, TransformChain transformChain, string digestMethod)
		{
			if (stream == null)
				throw new ArgumentNullException(nameof(stream));
			return CalculateHash(stream, transformChain, digestMethod);
		}

		/// <summary>
		/// Compare two digests; false if either is null
		/// </summary>
		public static bool DigestEquals(byte[] a, byte[] b)
		{
			return a != null && b != null && DigestEqual(a, b);
		}

		/// <summary>
		/// Calculate hash
		/// </summary>
		/// <param name="obj">Stream, XmlNodeList or XmlDocument</param>
		/// <param name="transformChain">Transforms to apply first (on a copy); null or empty for the raw bytes</param>
		/// <param name="digestMethod">Digest algorithm URI</param>
		internal static byte[] CalculateHash(object obj, TransformChain transformChain, string digestMethod)
		{
			if (!(obj is Stream) && !(obj is XmlNodeList) && !(obj is XmlDocument))
				throw new CryptographicException("Invalid data type");

			Stream stream = obj as Stream;
			if (transformChain != null && transformChain.Count > 0)
				stream = TransformToOctetStream(obj, XmlDsigTransforms.Clone(transformChain));     // copy: transforms keep state (B09)
			if (stream == null)
				throw new CryptographicException("Invalid data type");

			HashAlgorithm hashAlg = CryptoConfig.CreateFromName(digestMethod) as HashAlgorithm;
			if (hashAlg == null)
				throw new CryptographicException("Invalid digest method");
			return hashAlg.ComputeHash(stream);
		}

		/// <summary>
		/// Runs the input through the transform chain and returns the result as an octet stream.
		///
		/// Public-API equivalent of the internal TransformChain.TransformToOctetStream, which this library used to call through
		/// reflection (internal members can change with any framework update). Same steps: each transform gets the previous output, with
		/// Stream -> XmlDocument and node-set -> Stream conversion where a transform doesn't accept the type; a node-set
		/// result is serialized with C14N (without comments). Resolver null and DTD processing as in the framework.
		/// </summary>
		private static Stream TransformToOctetStream(object input, TransformChain transformChain)
		{
			object current = input;
			foreach (Transform transform in transformChain)
			{
				transform.Resolver = null;
				if (!AcceptsType(transform, current.GetType()))
					current = ConvertInput(current, transform);
				transform.LoadInput(current);
				current = transform.GetOutput();
			}

			if (current is Stream stream)
				return stream;
			if (current is XmlNodeList || current is XmlDocument)
				return Canonicalize(current);
			throw new CryptographicException("Invalid transform output type");
		}

		private static object ConvertInput(object current, Transform transform)
		{
			if (current is Stream stream && AcceptsType(transform, typeof(XmlDocument)))
			{
				XmlReaderSettings settings = new XmlReaderSettings
				{
					XmlResolver = null,
					DtdProcessing = DtdProcessing.Parse,
					MaxCharactersFromEntities = 10_000_000,
					MaxCharactersInDocument = 0,
				};
				XmlDocument document = new XmlDocument { PreserveWhitespace = true };
				using (XmlReader reader = XmlReader.Create(stream, settings))
					document.Load(reader);
				stream.Close();
				return document;
			}
			if ((current is XmlNodeList || current is XmlDocument) && AcceptsType(transform, typeof(Stream)))
				return Canonicalize(current);
			throw new CryptographicException("Transform does not accept the input type");
		}

		/// <summary>C14N without comments, as the framework's CanonicalXml(…, includeComments: false).</summary>
		private static Stream Canonicalize(object nodes)
		{
			XmlDsigC14NTransform c14n = new XmlDsigC14NTransform();
			c14n.Resolver = null;
			c14n.LoadInput(nodes);
			return (Stream)c14n.GetOutput(typeof(Stream));
		}

		/// <summary>Same rule as the internal Transform.AcceptsType: exact type or a subclass of one of the input types.</summary>
		private static bool AcceptsType(Transform transform, Type inputType)
		{
			return transform.InputTypes.Any(x => inputType == x || inputType.IsSubclassOf(x));
		}

		internal static bool DigestEqual(byte[] a, byte[] b)
		{
			if (a.Length != b.Length)
				return false;
			for (int i = 0; i < a.Length; i++)
				if (a[i] != b[i])
					return false;
			return true;
		}

		internal static byte[] HexToBytes(string str)
		{
			int len = str.Length;
			if (len % 2 == 1)
			{
				str = $"0{str}";
				len++;
			}
			byte[] b = new byte[len >> 1];
			for (int i = 0; i < len; i += 2)
				b[i >> 1] = Convert.ToByte(str.Substring(i, 2), 16);
			return b;
		}

		/// <summary>
		/// Convert a byte array to a decimal string ([0] msb ..... [x] lsb)
		/// </summary>
		internal static string ToDecimal(byte[] num)
		{
			byte[] n = (byte[])num.Clone();
			int len = n.Length;

			List<char> digits = new List<char>();
			while (n.Any(x => x != 0))
			{
				int rem = 0;
				for (int i = 0; i < len; i++)
				{
					int a = rem * 256 + n[i];
					n[i] = (byte)Math.DivRem(a, 10, out rem);
				}
				digits.Add((char)(rem + '0'));
			}
			if (digits.Count == 0)
				digits.Add('0');
			digits.Reverse();
			return new string(digits.ToArray());
		}
	}
}

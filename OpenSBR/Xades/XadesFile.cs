using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;
using System.Xml.XPath;

namespace OpenSBR.Xades
{
	public class XadesFile
	{
		private string _uri;

		private TransformChain _transformChain;
		private string _digestMethod;
		private Reference _reference;

		private string _id;

		private string _description;
		private string _identifier;
		private string _mimeType;
		private string _encoding;

		private string _commitmentTypeId;

		private bool _isValid;

		/// <summary>
		/// Create new document reference
		/// </summary>
		/// <param name="uri"></param>
		/// <param name="transformChain"></param>
		/// <param name="digestMethod"></param>
		/// <param name="digestMethod">Digest algorithm URI; null for SHA-256</param>
		public XadesFile(string uri, TransformChain transformChain, string digestMethod)
		{
			_uri = uri;
			_transformChain = transformChain;
			_digestMethod = digestMethod ?? SignedXml.XmlDsigSHA256Url;     // was always SHA-256 (B08a)
		}

		/// <summary>
		/// Create new instance from Reference (from existing document)
		/// </summary>
		/// <param name="reference"></param>
		internal XadesFile(Reference reference)
		{
			_uri = Uri.UnescapeDataString(reference.Uri);
			_transformChain = reference.TransformChain;
			_digestMethod = reference.DigestMethod;
			_id = reference.Id;
			_reference = reference;
		}

		public string Id
		{
			get { return _id; }
			set { _id = value; }
		}

		public string URI
		{
			get { return _uri; }
			set { _uri = value; }
		}

		public string Description
		{
			get { return _description; }
			set { _description = value; }
		}

		public string Identifier
		{
			get { return _identifier; }
			set { _identifier = value; }
		}

		public string MimeType
		{
			get { return _mimeType; }
			set { _mimeType = value; }
		}

		public string Encoding
		{
			get { return _encoding; }
			set { _encoding = value; }
		}

		public string CommitmentTypeId
		{
			get { return _commitmentTypeId; }
			set { _commitmentTypeId = value; }
		}

		public bool IsValid
		{
			get { return _isValid; }
		}

		/// <summary>
		/// Create Reference for this document
		/// </summary>
		/// <param name="resolver"></param>
		/// <returns></returns>
		/// <param name="resolver">Opens the document; the library never opens the URI itself</param>
		/// <param name="stream">The opened document; the caller disposes it after the signature is computed</param>
		/// <exception cref="InvalidOperationException">No resolver, or the resolver returned no stream</exception>
		internal Reference GetReference(XadesSignature.UriResolver resolver, out Stream stream)
		{
			stream = resolver?.Invoke(_uri);
			if (stream == null)
				throw new InvalidOperationException($"No content for '{_uri}': pass a resolver that opens the documents to sign");
			Reference reference = new Reference(stream);

			reference.Uri = Uri.EscapeDataString(_uri);
			reference.TransformChain = XmlDsigTransforms.Clone(_transformChain) ?? new TransformChain();     // copy: transforms keep state (B09)
			reference.DigestMethod = _digestMethod ?? SignedXml.XmlDsigSHA256Url;
			reference.Id = _id;

			_reference = reference;
			return reference;
		}

		/// <summary>
		/// Create <DataObjectFormat> for this document
		/// </summary>
		/// <param name="document"></param>
		/// <returns></returns>
		internal XmlElement GetObjectFormat(XmlDocument document)
		{

			XmlElement objectFormat = document.CreateElement("DataObjectFormat", XadesSignature.XadesNamespaceUrl);
			objectFormat.SetAttribute("ObjectReference", $"#{_id}");

			if (_description != null || (_identifier == null && _mimeType == null))
			{
				XmlElement description = objectFormat.CreateChild("Description", XadesSignature.XadesNamespaceUrl);
				description.InnerText = _description ?? _uri;
			}

			if (_identifier != null)
			{
				XmlElement objectIdentifier = objectFormat.CreateChild("ObjectIdentifier", XadesSignature.XadesNamespaceUrl);
				XmlElement identifier = objectIdentifier.CreateChild("Identifier", XadesSignature.XadesNamespaceUrl);
				identifier.InnerText = _identifier;
			}

			if (_mimeType != null)
			{
				XmlElement mimeType = objectFormat.CreateChild("MimeType", XadesSignature.XadesNamespaceUrl);
				mimeType.InnerText = _mimeType;
			}
			if (_encoding != null)
			{
				XmlElement encoding = objectFormat.CreateChild("Encoding", XadesSignature.XadesNamespaceUrl);
				encoding.InnerText = _encoding;
			}

			return objectFormat;
		}

		/// <summary>
		/// Create <CommitmentTypeIndication> for this document
		/// </summary>
		/// <param name="document"></param>
		/// <returns></returns>
		internal XmlElement GetCommitmentTypeIndication(XmlDocument document)
		{
			XmlElement commitmentTypeIndication = document.CreateElement("CommitmentTypeIndication", XadesSignature.XadesNamespaceUrl);
			XmlElement typeId = commitmentTypeIndication.CreateChild("CommitmentTypeId", XadesSignature.XadesNamespaceUrl);
			XmlElement identifier = typeId.CreateChild("Identifier", XadesSignature.XadesNamespaceUrl);
			identifier.InnerText = _commitmentTypeId;
			XmlElement objectReference = commitmentTypeIndication.CreateChild("ObjectReference", XadesSignature.XadesNamespaceUrl);
			objectReference.InnerText = $"#{_id}";

			return commitmentTypeIndication;
		}

		/// <summary>
		/// Parse the DataObjectFormat and CommitmentTypeIndication properties for this document id
		/// </summary>
		/// <param name="element"></param>
		/// <param name="nsm"></param>
		internal void ParseProperties(XmlElement element, XmlNamespaceManager nsm)
		{
			// The id comes from the signature: compared in code, not put into an XPath expression (a quote broke parsing)
			string objectReference = $"#{_id}";

			// data object format
			XmlElement objectFormat = element.SelectNodes("xades:SignedDataObjectProperties/xades:DataObjectFormat", nsm)
				.OfType<XmlElement>()
				.FirstOrDefault(x => x.GetAttribute("ObjectReference") == objectReference);

			_description = objectFormat.GetInnerText("xades:Description", nsm);

			_identifier = objectFormat.GetInnerText("xades:ObjectIdentifier/xades:Identifier", nsm);

			_mimeType = objectFormat.GetInnerText("xades:MimeType", nsm);
			_encoding = objectFormat.GetInnerText("xades:Encoding", nsm);

			// commitment type indication
			XmlElement commitmentTypeIndication = element.SelectNodes("xades:SignedDataObjectProperties/xades:CommitmentTypeIndication", nsm)
				.OfType<XmlElement>()
				.FirstOrDefault(x => x.SelectNodes("xades:ObjectReference", nsm).OfType<XmlElement>().Any(y => y.InnerText == objectReference));

			_commitmentTypeId = commitmentTypeIndication.GetInnerText("xades:CommitmentTypeId/xades:Identifier", nsm);
		}

		/// <summary>
		/// Calculate the hash of the document and compare with the stored value
		/// </summary>
		/// <param name="resolver"></param>
		/// <returns></returns>
		internal bool CheckDigest(XadesSignature.UriResolver resolver)
		{
			// The URI comes from the (untrusted) signature: only the caller's resolver may open it. Opening it here would let a
			// signature make the verifier read local files, network shares or URLs.
			if (resolver == null)
			{
				_isValid = false;
				return false;
			}

			try
			{
				using (Stream stream = resolver(_uri))
				{
					byte[] digest = XadesUtils.CalculateHash(stream, _transformChain, _digestMethod);
					_isValid = XadesUtils.DigestEqual(digest, _reference.DigestValue);
				}
			}
			catch (Exception ex) when (ex is CryptographicException || ex is IOException || ex is XmlException || ex is XPathException || ex is UnauthorizedAccessException || ex is NotSupportedException || ex is InvalidOperationException)
			{
				// document missing (resolver returned null: "Invalid data type"), unreadable, not XML for an XML transform,
				// an XPath in a transform that can't be evaluated (B11), or an unknown digest/transform algorithm:
				// the reference can't be confirmed
				_isValid = false;
			}
			return _isValid;
		}
	}
}

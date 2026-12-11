using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace OpenSBR.Xades
{
	/// <summary>
	/// A detached XAdES signature (ETSI TS 101 903 v1.3.2) over one or more documents, built on XMLDSig (SignedXml).
	/// Create an instance with the default constructor to sign, or from a signature stream to check.
	/// See docs/architecture.md.
	/// </summary>
	public class XadesSignature
	{
		/// <summary>XAdES 1.3.2 namespace</summary>
		public static string XadesNamespaceUrl = "http://uri.etsi.org/01903/v1.3.2#";
		/// <summary>
		/// Type of the SignedProperties reference, as ETSI TS 101 903 v1.3.2 clause 6.3.1 mandates. Versions 1.1.1 and 1.2.2 of
		/// the specification used a versioned value (for example http://uri.etsi.org/01903/v1.1.1#SignedProperties); 1.3.2 and later use this one.
		/// </summary>
		public static string XadesReferenceType = "http://uri.etsi.org/01903#SignedProperties";
		/// <summary>Id of the SignedProperties element in signatures this library creates</summary>
		public static string XadesSignedPropertiesId = "signed-properties";
		/// <summary>Id of the ds:Signature element in signatures this library creates</summary>
		public static string XadesSignatureRootId = "signature-root";

		/// <summary>
		/// Opens a document named in a signature. Return null if the document isn't available; the library disposes the stream.
		/// The resolver decides what a name means: the library never opens a URI from a signature itself.
		/// </summary>
		/// <param name="uri">Document name as written in the signature (unescaped)</param>
		public delegate Stream UriResolver(string uri);

		private SignedXml _signedXml;

		private XmlElement _signedProperties;
		private Reference _signedPropertiesReference;

		/// <summary>
		/// Static constructor to add xmldsig-filter2 and apply nodelist fixes
		/// </summary>
		static XadesSignature()
		{
			CryptoConfig.AddAlgorithm(typeof(XmlDsigFilterTransform), new string[] { "http://www.w3.org/2002/06/xmldsig-filter2" });
			CryptoConfig.AddAlgorithm(typeof(XmlDsigXPathTransformFix), new string[] { SignedXml.XmlDsigXPathTransformUrl });
		}

		/// <summary>
		/// Allows for manual initialization (forces invocation of static constructor)
		/// This would only be useful in case Transforms are parsed before a XadesSignature instance is created
		/// </summary>
		public static void Init()
		{ }

		/// <summary>
		/// Create a signature document
		/// </summary>
		public XadesSignature()
		{
			SignatureProperties = new XadesSignatureProperties();
			Files = new List<XadesFile>();

			// set defaults
			CanonicalizationMethod = SignedXml.XmlDsigC14NWithCommentsTransformUrl;
			SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
		}

		/// <summary>
		/// Create new instance from existing document - allows signature checking
		/// </summary>
		/// <param name="signatureStream">The signature file; parsed without DTD processing and without a resolver</param>
		/// <exception cref="XmlException">Not XML, or the file contains a DTD</exception>
		/// <exception cref="CryptographicException">Not a valid XML signature</exception>
		public XadesSignature(Stream signatureStream)
		{
			// untrusted input: no DTD (entity expansion, external entities) and no resolver (B08d)
			// whitespace is part of the signed content: without it, SignedInfo and SignedProperties of a signature written with
			// indentation no longer match their signature and digest (issue #2)
			XmlDocument document = new XmlDocument { PreserveWhitespace = true };
			XmlReaderSettings readerSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
			using (XmlReader reader = XmlReader.Create(signatureStream, readerSettings))
				document.Load(reader);
			_signedXml = new SignedXml(document);
			_signedXml.LoadXml(document.DocumentElement);

			CanonicalizationMethod = _signedXml.SignedInfo.CanonicalizationMethod;
			SignatureMethod = _signedXml.SignedInfo.SignatureMethod;

			XmlNamespaceManager nsm = new XmlNamespaceManager(new NameTable());
			nsm.AddNamespace("ds", SignedXml.XmlDsigNamespaceUrl);
			nsm.AddNamespace("xades", XadesSignature.XadesNamespaceUrl);

			// find the xades reference
			Files = new List<XadesFile>();
			foreach (Reference reference in _signedXml.SignedInfo.References)
			{
				// an empty URI crashed the parser (B08b); the id is compared in code, not put into an XPath expression
				if (reference.Type == XadesSignature.XadesReferenceType && !string.IsNullOrEmpty(reference.Uri) && reference.Uri[0] == '#')
				{
					string id = reference.Uri.Substring(1);
					XmlElement signedProperties = document.SelectNodes("//xades:SignedProperties", nsm).OfType<XmlElement>().FirstOrDefault(x => x.GetAttribute("Id") == id);
					if (signedProperties != null)
					{
						_signedProperties = signedProperties;
						_signedPropertiesReference = reference;
						continue;
					}
				}
				// external reference; fix %20 in uri and allow manual resolution to stream
				Files.Add(new XadesFile(reference));
			}
			if (_signedProperties == null)
				return;

			// parse signature policy
			SignatureProperties = new XadesSignatureProperties(_signedProperties, nsm);

			// create xades files
			foreach (XadesFile file in Files)
				file.ParseProperties(_signedProperties, nsm);
		}

		/// <summary>
		/// Get or set the canonicalization method; use a value from System.Security.Cryptography.Xml.SignedXml
		/// </summary>
		public string CanonicalizationMethod { get; set; }

		/// <summary>
		/// Get or set the signature method; use a value from System.Security.Cryptography.Xml.SignedXml
		/// </summary>
		public string SignatureMethod { get; set; }

		/// <summary>
		/// Signature properties (Signature policy)
		/// </summary>
		public XadesSignatureProperties SignatureProperties { get; }

		/// <summary>
		/// List of files to sign
		/// </summary>
		public List<XadesFile> Files { get; }

		/// <summary>
		/// Flag indicating whether the XmlDsig <c>SignedInfo</c> matched the signature after the last call to CheckSignature
		/// </summary>
		public bool ValidSignedInfo { get; private set; }

		/// <summary>
		/// Flag indicating whether the Xades <c>SignedProperties</c> hash matched the hash value stored in the corresponding reference after the last call to CheckSignature
		/// </summary>
		public bool ValidSignedProperties { get; private set; }

		/// <summary>
		/// Flag indicating whether a certificate in KeyInfo that verifies SignedInfo also matches the Xades SigningCertificate
		/// property (certificate digest and serial number) after the last call to CheckSignature
		/// </summary>
		public bool ValidSigningCertificate { get; private set; }

		/// <summary>
		/// All certificates in KeyInfo of a parsed signature (signer and any chain certificates the signer included).
		/// KeyInfo isn't signed: use these only as candidates for chain building, never as trust anchors.
		/// </summary>
		public IReadOnlyList<X509Certificate2> KeyInfoCertificates
		{
			get
			{
				if (_signedXml == null)
					return Array.Empty<X509Certificate2>();
				return _signedXml.KeyInfo.OfType<KeyInfoX509Data>().SelectMany(x => x.Certificates.OfType<X509Certificate2>()).ToList().AsReadOnly();
			}
		}

		/// <summary>
		/// Create Xades signature of the included files
		/// </summary>
		/// <param name="certificate">Signer certificate with an RSA private key</param>
		/// <param name="resolver">Opens the documents in Files</param>
		/// <returns>The signature document (UTF-8), positioned at the start</returns>
		/// <exception cref="InvalidOperationException">No policy digest set, or the resolver returned no stream for a document</exception>
		public Stream CreateSignature(X509Certificate2 certificate, UriResolver resolver = null)
		{
			XmlDocument document = new XmlDocument();
			document.AppendChild(document.CreateElement("Object", SignedXml.XmlDsigNamespaceUrl));

			SignedXml signedXml = new SignedXml(document);
			signedXml.SignedInfo.CanonicalizationMethod = CanonicalizationMethod;
			signedXml.SignedInfo.SignatureMethod = SignatureMethod;

			// default settings for signature properties
			TransformChain xadesTransformChain = new TransformChain();
			xadesTransformChain.Add(new XmlDsigC14NWithCommentsTransform());
			string xadesDigestMethod = SignedXml.XmlDsigSHA256Url;

			// create valid ids for all files
			CreateFileIds();

			// build xades XML
			XmlElement signatureProperties = SignatureProperties.CreateXadesSignatureProperties(document, certificate);
			XmlElement dataObjectProperties = CreateXadesDataObjectProperties(document);
			XmlElement qualifyingProperties = CreateXadesQualifyingProperties(document, signatureProperties, dataObjectProperties);
			document.DocumentElement.AppendChild(qualifyingProperties);

			// add reference to xades XML
			signedXml.AddObject(new DataObject(null, null, null, qualifyingProperties));
			Reference signedPropertiesReference = new Reference($"#{XadesSignedPropertiesId}") { TransformChain = xadesTransformChain, DigestMethod = xadesDigestMethod, Type = XadesSignature.XadesReferenceType };
			signedXml.AddReference(signedPropertiesReference);
			signedXml.Signature.Id = XadesSignature.XadesSignatureRootId;

			// add reference for each file; the documents are read during ComputeSignature and closed afterwards (B08e)
			List<Stream> documentStreams = new List<Stream>();
			XmlElement root;
			try
			{
				foreach (XadesFile file in Files)
				{
					signedXml.AddReference(file.GetReference(resolver, out Stream documentStream));
					documentStreams.Add(documentStream);
				}

				// set key
				KeyInfo keyInfo = new KeyInfo();
				keyInfo.AddClause(new KeyInfoX509Data(certificate));
				signedXml.SigningKey = certificate.GetRSAPrivateKey();
				signedXml.KeyInfo = keyInfo;

				// calculate signature
				signedXml.ComputeSignature();
				root = signedXml.GetXml();
			}
			finally
			{
				foreach (Stream documentStream in documentStreams)
					documentStream.Dispose();
			}

			return new MemoryStream(Encoding.UTF8.GetBytes(document.CreateXmlDeclaration("1.0", "UTF-8", null).OuterXml + root.OuterXml));
		}

		/// <summary>
		/// Create Xades <c>QualifyingProperties</c> from the <c>SignatureProperties</c> and <c>DataObjectProperties</c> elements
		/// </summary>
		private XmlElement CreateXadesQualifyingProperties(XmlDocument document, XmlElement signatureProperties, XmlElement dataObjectProperties)
		{
			XmlElement qualifyingProperties = document.CreateElement("QualifyingProperties", XadesSignature.XadesNamespaceUrl);
			qualifyingProperties.SetAttribute("Target", $"#{XadesSignature.XadesSignatureRootId}");
			XmlElement signedProperties = qualifyingProperties.CreateChild("SignedProperties", XadesSignature.XadesNamespaceUrl);
			signedProperties.SetAttribute("Id", XadesSignature.XadesSignedPropertiesId);

			signedProperties.AppendChild(signatureProperties);
			signedProperties.AppendChild(dataObjectProperties);

			return qualifyingProperties;
		}

		/// <summary>
		/// Create Xades <c>DataObjectProperties</c>
		/// </summary>
		private XmlElement CreateXadesDataObjectProperties(XmlDocument document)
		{
			XmlElement dataObjectProperties = document.CreateElement("SignedDataObjectProperties", XadesSignature.XadesNamespaceUrl);
			foreach (XadesFile file in Files)
				dataObjectProperties.AppendChild(file.GetObjectFormat(document));
			foreach (XadesFile file in Files)
				dataObjectProperties.AppendChild(file.GetCommitmentTypeIndication(document));
			return dataObjectProperties;
		}

		/// <summary>
		/// Create unique ids for any files without
		/// </summary>
		private void CreateFileIds()
		{
			HashSet<string> ids = new HashSet<string>();
			int n = 0;
			foreach (XadesFile file in Files)
			{
				if (file.Id == null || ids.Contains(file.Id))
				{
					string id;
					for (; ids.Contains(id = $"xmldsig-ref{n}"); n++) { }
					file.Id = id;
				}
				ids.Add(file.Id);
			}
		}

		/// <summary>
		/// Check Xades signature
		/// </summary>
		/// <param name="resolver">Opens the referenced documents; without it, every document is reported invalid</param>
		/// <returns>True if SignedInfo, the signing certificate binding, the signed properties and every document are valid</returns>
		public bool CheckSignature(UriResolver resolver = null)
		{
			return CheckSignature(out X509Certificate2 certificate, resolver);
		}

		/// <summary>
		/// Check Xades signature
		/// </summary>
		/// <param name="certificate">The signing certificate; null unless it verifies SignedInfo and matches the SigningCertificate property</param>
		/// <param name="resolver">Opens the referenced files. The library never opens a URI from the signature itself:
		/// without a resolver every referenced file is reported invalid.</param>
		public bool CheckSignature(out X509Certificate2 certificate, UriResolver resolver = null)
		{
			certificate = null;

			if (_signedXml == null)
				return false;

			// find appropriate public key and verify signature
			MethodInfo checkSignedInfo = typeof(SignedXml).GetMethod("CheckSignedInfo", BindingFlags.NonPublic | BindingFlags.Instance, null, new Type[] { typeof(AsymmetricAlgorithm) }, null);

			// find the certificate: its key must verify SignedInfo, and (because KeyInfo isn't signed) it must match the signed
			// XAdES SigningCertificate property; otherwise a different certificate for the same key could be substituted
			ValidSignedInfo = false;
			ValidSigningCertificate = false;
			foreach (KeyValuePair<AsymmetricAlgorithm, X509Certificate2> algInfo in GetPublicKeys(_signedXml.KeyInfo))
			{
				if (!(bool)checkSignedInfo.Invoke(_signedXml, new object[] { algInfo.Key }))
					continue;
				ValidSignedInfo = true;
				if (SignatureProperties != null && SignatureProperties.IsSigningCertificate(algInfo.Value))
				{
					ValidSigningCertificate = true;
					certificate = algInfo.Value;
					break;
				}
			}

			// verify referenced document hashes
			bool validReferences = true;
			foreach (XadesFile file in Files)
				validReferences = file.CheckDigest(resolver) && validReferences;

			// verify Xades signed properties
			if (_signedProperties != null)
			{
				XmlDocument document = new XmlDocument() { PreserveWhitespace = true };
				using (TextReader textReader = new StringReader(_signedProperties.OuterXml))
					document.Load(XmlReader.Create(textReader));
				byte[] xadesDigest = XadesUtils.CalculateHash(document, _signedPropertiesReference.TransformChain, _signedPropertiesReference.DigestMethod);
				ValidSignedProperties = XadesUtils.DigestEqual(xadesDigest, _signedPropertiesReference.DigestValue);
			}
			else
				ValidSignedProperties = false;

			return ValidSignedInfo && ValidSigningCertificate && validReferences && ValidSignedProperties;
		}

		/// <summary>
		/// Enumerate the public keys of the certificates in keyInfo.
		/// Bare RSAKeyValue/DSAKeyValue clauses are ignored on purpose: a key without a certificate identifies nobody, and
		/// anyone can sign with a key of their own.
		/// </summary>
		private IEnumerable<KeyValuePair<AsymmetricAlgorithm, X509Certificate2>> GetPublicKeys(KeyInfo keyInfo)
		{
			foreach (KeyInfoClause clause in keyInfo)
			{
				if (!(clause is KeyInfoX509Data keyInfoX509Data))
					continue;
				foreach (X509Certificate2 certificate in keyInfoX509Data.Certificates)
				{
					AsymmetricAlgorithm asyncAlg = (AsymmetricAlgorithm)certificate.GetRSAPublicKey() ?? (AsymmetricAlgorithm)certificate.GetDSAPublicKey() ?? (AsymmetricAlgorithm)certificate.GetECDsaPublicKey();
					if (asyncAlg != null)
						yield return new KeyValuePair<AsymmetricAlgorithm, X509Certificate2>(asyncAlg, certificate);
				}
			}
		}
	}
}

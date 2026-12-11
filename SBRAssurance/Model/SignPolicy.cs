using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;
using OpenSBR.Xades;

namespace SBRAssurance.Model
{
	public class SignPolicy
	{
		private string _url;
		private byte[] _content;

		private string _policyDigest;
		private TransformChain _transformChain;
		private XmlElement _transformsElement;
		private byte[] _digest;

		private string _policyId;
		private string _policyDescription;

		private string[] _allowedMethods;

		private CommitmentType[] _commitmentTypes;

		/// <summary>
		/// Load the local copy of a configured policy and check it against the pinned digest.
		/// Never downloads anything.
		/// </summary>
		/// <exception cref="SignPolicyException">No local file or pinned digest configured, file unreadable or not a
		/// policy, or the digest of the file doesn't match the pinned digest</exception>
		public static SignPolicy Load(SignPolicyReference reference, string preferredLanguage)
		{
			if (reference == null)
				throw new ArgumentNullException(nameof(reference));
			if (reference.FilePath == null)
				throw new SignPolicyException($"No local file is configured for signature policy {reference.Url}. Policies are not downloaded.");
			if (reference.Digest == null)
				throw new SignPolicyException($"No valid pinned digest is configured for signature policy {reference.Url}.");

			byte[] content;
			try
			{
				content = File.ReadAllBytes(reference.FilePath);
			}
			catch (IOException ex)
			{
				throw new SignPolicyException($"Signature policy file {reference.FilePath} can't be read: {ex.Message}", ex);
			}
			catch (UnauthorizedAccessException ex)
			{
				throw new SignPolicyException($"Signature policy file {reference.FilePath} can't be read: {ex.Message}", ex);
			}

			SignPolicy policy;
			try
			{
				policy = new SignPolicy(reference.Url, content, preferredLanguage);
			}
			catch (XmlException ex)
			{
				throw new SignPolicyException($"Signature policy file {reference.FilePath} is not valid XML: {ex.Message}", ex);
			}
			catch (CryptographicException ex)
			{
				throw new SignPolicyException($"The digest of signature policy file {reference.FilePath} can't be computed: {ex.Message}", ex);
			}

			if (!XadesUtils.DigestEquals(policy.Digest, reference.Digest))
				throw new SignPolicyException($"Signature policy file {reference.FilePath} has digest {Convert.ToBase64String(policy.Digest)}, not the pinned digest {Convert.ToBase64String(reference.Digest)}. The file has been changed or replaced.");
			return policy;
		}

		/// <summary>
		/// Simple parser of signature policy
		///
		/// This is a very rough implementation aimed at getting the required information in a version-independent manner
		/// </summary>
		/// <param name="url">Official location (informational)</param>
		/// <param name="content">Policy document</param>
		/// <param name="preferredLanguage"></param>
		private SignPolicy(string url, byte[] content, string preferredLanguage)
		{
			XmlDocument document = new XmlDocument();
			XmlReaderSettings readerSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
			using (MemoryStream stream = new MemoryStream(content, writable: false))
			using (XmlReader reader = XmlReader.Create(stream, readerSettings))
				document.Load(reader);
			_url = url;
			_content = content;

			XmlNamespaceManager nsm = new XmlNamespaceManager(new NameTable());
			nsm.AddNamespace("sbrsp", document.SelectSingleNode("/*")?.NamespaceURI);
			nsm.AddNamespace("ds", SignedXml.XmlDsigNamespaceUrl);
			nsm.AddNamespace("xades", OpenSBR.Xades.XadesSignature.XadesNamespaceUrl);

			// signature policy digest information
			XmlElement policyDigest = document.SelectSingleNode("//sbrsp:SignPolicyDigestAlg", nsm) as XmlElement;
			_policyDigest = policyDigest?.GetAttribute("Algorithm");
			XmlElement transformChain = document.SelectSingleNode("//ds:Transforms", nsm) as XmlElement;
			if (transformChain != null)
			{
				// kept in its document (not cloned): XPath expressions in the transforms may use namespace prefixes declared on ancestors
				_transformsElement = transformChain;
				_transformChain = CreateTransformChain();
			}

			// policy identifier and description
			XmlElement policyId = document.SelectSingleNode("//sbrsp:SignPolicyIdentifier/*[local-name()='Identifier']", nsm) as XmlElement;
			_policyId = policyId?.InnerText;
			XmlElement policyDescription = document.SelectSingleNode($"//sbrsp:SignPolicyIdentifier/*[local-name()='Description' and @xml:lang='{preferredLanguage}']", nsm) as XmlElement;
			if (policyDescription == null)
				policyDescription = document.SelectNodes("//sbrsp:SignPolicyIdentifier/*[local-name()='Description']", nsm)?.Item(0) as XmlElement;
			_policyDescription = policyDescription?.InnerText;

			// supported algorithms
			_allowedMethods = document.SelectNodes("//sbrsp:SignerAlgConstraints/sbrsp:AlgAndLength/sbrsp:AlgId", nsm).OfType<XmlElement>().Select(x => x?.InnerText).ToArray();

			// commitment types
			_commitmentTypes = document.SelectNodes("//sbrsp:SelCommitmentType/sbrsp:RecognizedCommitmentType/sbrsp:CommitmentIdentifier", nsm).OfType<XmlElement>().Select(x => new CommitmentType(x, nsm, preferredLanguage)).ToArray();

			// wrong value in http://nltaxonomie.nl/sbr/signature_policy_schema/v1.0/SBR-signature-policy-v1.0.xml
			if (_policyId == "urn:sbr:signature-policy:xml:1.0")
				_policyDigest = SignedXml.XmlDsigSHA256Url;

			if (_policyDigest == null)
				throw new XmlException("The policy has no SignPolicyDigestAlg");
			_digest = ComputeDigest(_policyDigest);
		}

		/// <summary>
		/// Digest of the policy with the given algorithm, after the policy's own transforms.
		/// Uses a new transform chain for every call: transform objects keep state (B09).
		/// </summary>
		/// <exception cref="CryptographicException">Unknown digest algorithm</exception>
		public byte[] ComputeDigest(string digestMethod)
		{
			using (MemoryStream stream = new MemoryStream(_content, writable: false))
				return XadesUtils.ComputeDigest(stream, CreateTransformChain(), digestMethod);
		}

		/// <summary>
		/// True if a signature's policy digest (SigPolicyHash) is the digest of this policy.
		/// The transforms named in the signature are not used: the digest is always computed with the policy's own
		/// transforms, so a signature can't make a different document (or nothing at all) count as this policy.
		/// </summary>
		public bool Matches(string digestMethod, byte[] digest)
		{
			if (string.IsNullOrEmpty(digestMethod) || digest == null)
				return false;
			if (digestMethod == _policyDigest)
				return XadesUtils.DigestEquals(digest, _digest);
			try
			{
				return XadesUtils.DigestEquals(digest, ComputeDigest(digestMethod));
			}
			catch (CryptographicException)
			{
				return false;
			}
		}

		private TransformChain CreateTransformChain()
		{
			TransformChain chain = new TransformChain();
			if (_transformsElement != null)
			{
				MethodInfo loadXmlInfo = typeof(TransformChain).GetMethod("LoadXml", BindingFlags.NonPublic | BindingFlags.Instance);
				loadXmlInfo.Invoke(chain, new object[] { _transformsElement });
			}
			return chain;
		}

		/// <summary>Official location of the policy (informational; never opened)</summary>
		public string URL
		{
			get { return _url; }
		}

		/// <summary>Digest of the local copy with PolicyDigest (the algorithm the policy prescribes), checked against the pinned digest</summary>
		public byte[] Digest
		{
			get { return (byte[])_digest.Clone(); }
		}

		public string PolicyDigest
		{
			get { return _policyDigest; }
		}

		public TransformChain TransformChain
		{
			get { return _transformChain; }
		}

		public string Id
		{
			get { return _policyId; }
		}

		public string Description
		{
			get { return _policyDescription; }
		}

		public string[] DigestMethods
		{
			get { return _allowedMethods; }
		}

		public CommitmentType[] CommitmentTypes
		{
			get { return _commitmentTypes; }
		}
	}

	public class CommitmentType
	{
		private string _commitmentTypeId;
		private string _commitmentTypeDescription;

		public CommitmentType(XmlElement commitmentIdentifier, XmlNamespaceManager nsm, string preferredLanguage)
		{
			XmlElement identifier = commitmentIdentifier.SelectSingleNode("*[local-name()='Identifier']", nsm) as XmlElement;
			_commitmentTypeId = identifier?.InnerText;
			XmlElement description = commitmentIdentifier.SelectSingleNode($"*[local-name()='Description' and @xml:lang='{preferredLanguage}']", nsm) as XmlElement;
			if (description == null)
				description = commitmentIdentifier.SelectNodes("*[local-name()='Description']", nsm)?.Item(0) as XmlElement;
			_commitmentTypeDescription = description?.InnerText;
		}

		public string Id
		{
			get { return _commitmentTypeId; }
		}

		public string Description
		{
			get { return _commitmentTypeDescription; }
		}
	}
}

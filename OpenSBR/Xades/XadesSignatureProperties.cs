using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace OpenSBR.Xades
{
	/// <summary>
	/// The XAdES SignedSignatureProperties: signing time, signing certificate reference and signature policy.
	/// </summary>
	public class XadesSignatureProperties
	{
		private DateTime _signingTime;

		private string _policyId;
		private TransformChain _policyTransformChain;
		private string _policyDigestMethod;
		private byte[] _policyDigest;

		internal XadesSignatureProperties()
		{ }

		/// <summary>
		/// Create signature properties from existing document
		/// </summary>
		internal XadesSignatureProperties(XmlElement element, XmlNamespaceManager nsm)
		{
			// read from xml

			// signing time
			XmlElement signingTime = element.SelectSingleNode("xades:SignedSignatureProperties/xades:SigningTime", nsm) as XmlElement;
			if (signingTime != null)
				_signingTime = ParseSigningTime(signingTime.InnerText);

			// signing certificate
			List<XadesCertificateReference> signingCertificates = new List<XadesCertificateReference>();
			foreach (XmlElement cert in element.SelectNodes("xades:SignedSignatureProperties/xades:SigningCertificate/xades:Cert", nsm))
			{
				XadesCertificateReference reference = XadesCertificateReference.Parse(cert, nsm);
				if (reference != null)
					signingCertificates.Add(reference);
			}
			SigningCertificates = signingCertificates.AsReadOnly();

			// signature policy
			XmlElement signaturePolicyId = element.SelectSingleNode("xades:SignedSignatureProperties/xades:SignaturePolicyIdentifier/xades:SignaturePolicyId", nsm) as XmlElement;
			if (signaturePolicyId != null)
			{
				_policyId = signaturePolicyId.GetInnerText("xades:SigPolicyId/xades:Identifier", nsm);

				XmlElement transformChain = signaturePolicyId.SelectSingleNode("ds:Transforms", nsm) as XmlElement;
				if (transformChain != null)
				{
					_policyTransformChain = new TransformChain();
					MethodInfo loadXmlInfo = typeof(TransformChain).GetMethod("LoadXml", BindingFlags.NonPublic | BindingFlags.Instance);
					loadXmlInfo.Invoke(_policyTransformChain, new object[] { transformChain });
				}

				XmlElement policyDigestMethod = signaturePolicyId.SelectSingleNode("xades:SigPolicyHash/ds:DigestMethod", nsm) as XmlElement;
				_policyDigestMethod = policyDigestMethod?.GetAttribute("Algorithm");

				string base64Hash = signaturePolicyId.GetInnerText("xades:SigPolicyHash/ds:DigestValue", nsm);
				_policyDigest = base64Hash != null ? Convert.FromBase64String(base64Hash) : null;
			}
		}

		/// <summary>
		/// The xades:Cert entries of the SigningCertificate property of a parsed signature (empty when creating a signature).
		/// CheckSignature requires the signing certificate to match one of them.
		/// </summary>
		public IReadOnlyList<XadesCertificateReference> SigningCertificates { get; } = Array.Empty<XadesCertificateReference>();

		/// <summary>True if the certificate matches one of the SigningCertificate entries</summary>
		internal bool IsSigningCertificate(X509Certificate2 certificate)
		{
			return SigningCertificates.Any(x => x.Matches(certificate));
		}

		/// <summary>
		/// xsd:dateTime as local time without a timezone, as this tool has always written it (ToString("s")) and as filed
		/// signatures carry it; the receiving parties are known to accept this format. A UTC value is converted to local time
		/// first, so the text has the same meaning as before; Local and Unspecified values are written as they are.
		/// </summary>
		internal static string FormatSigningTime(DateTime value)
		{
			DateTime local = value.Kind == DateTimeKind.Utc ? value.ToLocalTime() : value;
			return local.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
		}

		/// <summary>
		/// Parse an xsd:dateTime independent of the current culture (B06). With a timezone the result is UTC; without one
		/// (older signatures) it is Unspecified. Not a valid xsd:dateTime: default(DateTime).
		/// </summary>
		internal static DateTime ParseSigningTime(string text)
		{
			try
			{
				DateTime value = XmlConvert.ToDateTime(text.Trim(), XmlDateTimeSerializationMode.RoundtripKind);
				return value.Kind == DateTimeKind.Local ? value.ToUniversalTime() : value;
			}
			catch (FormatException)
			{
				return default;
			}
		}

		/// <summary>
		/// Signing time claimed by the signer. Parsed signatures: UTC if the signature states a timezone, otherwise
		/// Unspecified. When creating, the value is written as local time without a timezone (see FormatSigningTime).
		/// </summary>
		public DateTime SigningTime
		{
			get { return _signingTime; }
			set { _signingTime = value; }
		}

		/// <summary>Identifier of the signature policy, for example urn:sbr:signature-policy:xml:2.0</summary>
		public string PolicyId
		{
			get { return _policyId; }
			set { _policyId = value; }
		}

		/// <summary>Transforms applied to the policy document before its digest is computed, as the policy prescribes</summary>
		public TransformChain PolicyTransformChain
		{
			get { return _policyTransformChain; }
			set { _policyTransformChain = value; }
		}

		/// <summary>Digest algorithm URI of the policy digest</summary>
		public string PolicyDigestMethod
		{
			get { return _policyDigestMethod; }
			set { _policyDigestMethod = value; }
		}

		/// <summary>
		/// Digest of the policy document. Required for signing: the library never downloads a policy. When checking, compare
		/// it with a policy you have pinned yourself.
		/// </summary>
		public byte[] PolicyDigest
		{
			get { return _policyDigest; }
			set { _policyDigest = value; }
		}

		/// <summary>
		/// Update hash value from stream
		/// </summary>
		public void UpdateHash(Stream stream)
		{
			_policyDigest = XadesUtils.CalculateHash(stream, _policyTransformChain, _policyDigestMethod);
		}

		/// <summary>
		/// Create <c>SignedSignatureProperties</c>
		/// </summary>
		internal XmlElement CreateXadesSignatureProperties(XmlDocument document, X509Certificate2 certificate)
		{
			XmlElement signatureProperties = document.CreateElement("SignedSignatureProperties", XadesSignature.XadesNamespaceUrl);

			// signing time
			if (_signingTime.Ticks == 0)
				_signingTime = DateTime.UtcNow;
			XmlElement signingTime = signatureProperties.CreateChild("SigningTime", XadesSignature.XadesNamespaceUrl);
			signingTime.InnerText = FormatSigningTime(_signingTime);

			// signing certificate
			XmlElement signingCertificate = signatureProperties.CreateChild("SigningCertificate", XadesSignature.XadesNamespaceUrl);
			XmlElement signingCert = signingCertificate.CreateChild("Cert", XadesSignature.XadesNamespaceUrl);
			// certificate digest
			XmlElement certDigest = signingCert.CreateChild("CertDigest", XadesSignature.XadesNamespaceUrl);
			XmlElement certDigestMethod = certDigest.CreateChild("DigestMethod", SignedXml.XmlDsigNamespaceUrl);
			certDigestMethod.SetAttribute("Algorithm", SignedXml.XmlDsigSHA256Url);
			XmlElement certDigestValue = certDigest.CreateChild("DigestValue", SignedXml.XmlDsigNamespaceUrl);
			using (SHA256 sha = SHA256.Create())
				certDigestValue.InnerText = Convert.ToBase64String(sha.ComputeHash(certificate.RawData));
			// certificate issuer
			XmlElement issuerSerial = signingCert.CreateChild("IssuerSerial", XadesSignature.XadesNamespaceUrl);
			XmlElement issuerName = issuerSerial.CreateChild("X509IssuerName", SignedXml.XmlDsigNamespaceUrl);
			issuerName.InnerText = certificate.Issuer;
			XmlElement serial = issuerSerial.CreateChild("X509SerialNumber", SignedXml.XmlDsigNamespaceUrl);
			serial.InnerText = XadesUtils.ToDecimal(XadesUtils.HexToBytes(certificate.SerialNumber));

			// signature policy
			XmlElement signaturePolicyIdentifier = signatureProperties.CreateChild("SignaturePolicyIdentifier", XadesSignature.XadesNamespaceUrl);
			XmlElement signaturePolicyId = signaturePolicyIdentifier.CreateChild("SignaturePolicyId", XadesSignature.XadesNamespaceUrl);

			XmlElement sigPolicyId = signaturePolicyId.CreateChild("SigPolicyId", XadesSignature.XadesNamespaceUrl);
			XmlElement sigPolicyIdIdentifier = sigPolicyId.CreateChild("Identifier", XadesSignature.XadesNamespaceUrl);
			sigPolicyIdIdentifier.InnerText = _policyId;

			if (_policyTransformChain != null && _policyTransformChain.Count > 0)
			{
				MethodInfo getXmlInfo = typeof(TransformChain).GetMethod("GetXml", BindingFlags.NonPublic | BindingFlags.Instance);
				signaturePolicyId.AppendChild((XmlElement)getXmlInfo.Invoke(_policyTransformChain, new object[] { document, SignedXml.XmlDsigNamespaceUrl }));
			}

			// The policy is never downloaded here: the caller sets PolicyDigest, or calls UpdateHash(Stream) with a policy
			// document it has obtained and verified itself
			if (_policyDigest == null)
				throw new InvalidOperationException("The signature policy digest is not set; set PolicyDigest or call UpdateHash(Stream) first");

			XmlElement sigPolicyHash = signaturePolicyId.CreateChild("SigPolicyHash", XadesSignature.XadesNamespaceUrl);
			XmlElement digestMethod = sigPolicyHash.CreateChild("DigestMethod", SignedXml.XmlDsigNamespaceUrl);
			digestMethod.SetAttribute("Algorithm", _policyDigestMethod);
			XmlElement digestValue = sigPolicyHash.CreateChild("DigestValue", SignedXml.XmlDsigNamespaceUrl);
			digestValue.InnerText = Convert.ToBase64String(_policyDigest);

			return signatureProperties;
		}

		/// <summary>
		/// Check signature policy hash
		/// </summary>
		public bool CheckDigest(Stream stream)
		{
			byte[] digest = XadesUtils.CalculateHash(stream, _policyTransformChain, _policyDigestMethod);
			return XadesUtils.DigestEqual(digest, _policyDigest);
		}
	}
}

using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace OpenSBR.Xades
{
	/// <summary>
	/// One xades:Cert entry of the signed SigningCertificate property: the digest of a certificate and its issuer/serial number.
	/// </summary>
	public sealed class XadesCertificateReference
	{
		internal XadesCertificateReference(string digestMethod, byte[] digestValue, string issuerName, string serialNumber)
		{
			DigestMethod = digestMethod;
			DigestValue = digestValue;
			IssuerName = issuerName;
			SerialNumber = serialNumber;
		}

		/// <summary>Digest algorithm URI of the certificate digest</summary>
		public string DigestMethod { get; }

		/// <summary>Digest of the DER-encoded certificate</summary>
		public byte[] DigestValue { get; }

		/// <summary>Issuer name as written by the signer (string format differs between implementations)</summary>
		public string IssuerName { get; }

		/// <summary>Serial number as a decimal string</summary>
		public string SerialNumber { get; }

		/// <summary>
		/// True if the certificate's digest and serial number match this entry.
		///
		/// The issuer name is not compared as a string: implementations write distinguished names in different formats
		/// (for example .NET "CN=a, O=b" against RFC 4514 "CN=a,O=b"), and the digest already covers the whole certificate,
		/// issuer included.
		/// </summary>
		public bool Matches(X509Certificate2 certificate)
		{
			if (certificate == null || DigestMethod == null || DigestValue == null || SerialNumber == null)
				return false;

			byte[] digest;
			using (HashAlgorithm hashAlgorithm = CryptoConfig.CreateFromName(DigestMethod) as HashAlgorithm)
			{
				if (hashAlgorithm == null)
					return false;
				digest = hashAlgorithm.ComputeHash(certificate.RawData);
			}
			if (!XadesUtils.DigestEqual(digest, DigestValue))
				return false;

			if (!BigInteger.TryParse(SerialNumber.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out BigInteger serialNumber))
				return false;
			BigInteger certificateSerialNumber = BigInteger.Parse(XadesUtils.ToDecimal(XadesUtils.HexToBytes(certificate.SerialNumber)), NumberStyles.None, CultureInfo.InvariantCulture);
			return serialNumber == certificateSerialNumber;
		}

		/// <summary>Parse a xades:Cert element; null if it has no usable digest</summary>
		internal static XadesCertificateReference Parse(XmlElement cert, XmlNamespaceManager nsm)
		{
			XmlElement digestMethod = cert.SelectSingleNode("xades:CertDigest/ds:DigestMethod", nsm) as XmlElement;
			string digestValue = cert.GetInnerText("xades:CertDigest/ds:DigestValue", nsm);
			if (digestMethod == null || digestValue == null)
				return null;

			byte[] digest;
			try
			{
				digest = System.Convert.FromBase64String(digestValue.Trim());
			}
			catch (System.FormatException)
			{
				return null;
			}

			return new XadesCertificateReference(
				digestMethod.GetAttribute("Algorithm"),
				digest,
				cert.GetInnerText("xades:IssuerSerial/ds:X509IssuerName", nsm),
				cert.GetInnerText("xades:IssuerSerial/ds:X509SerialNumber", nsm));
		}
	}
}

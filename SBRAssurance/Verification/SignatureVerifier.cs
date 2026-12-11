using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using OpenSBR.Xades;
using SBRAssurance.Model;

namespace SBRAssurance.Verification
{
	/// <summary>Result for one file referenced by the signature</summary>
	public sealed class FileVerificationResult
	{
		internal FileVerificationResult(string name, string commitmentTypeId, bool isValid)
		{
			Name = name;
			CommitmentTypeId = commitmentTypeId;
			IsValid = isValid;
		}

		public string Name { get; }
		public string CommitmentTypeId { get; }
		public bool IsValid { get; }
	}

	public sealed class SignatureVerificationResult
	{
		/// <summary>Cryptographic result: SignedInfo, signing certificate binding, signed properties and all referenced files</summary>
		public bool SignatureIsValid { get; internal set; }

		/// <summary>The signature file itself: SignedInfo, signing certificate binding and signed properties</summary>
		public bool SignatureFileIsValid { get; internal set; }

		public string PolicyId { get; internal set; }

		/// <summary>True if the policy is a configured (pinned) policy and the signature's policy digest matches it</summary>
		public bool PolicyIsValid { get; internal set; }

		/// <summary>Signing certificate; null if no certificate verifies the signature and matches SigningCertificate</summary>
		public X509Certificate2 Certificate { get; internal set; }

		/// <summary>Chain, validity period and revocation of the signing certificate; null if there is no certificate</summary>
		public CertificateValidationResult CertificateValidation { get; internal set; }

		public IReadOnlyList<FileVerificationResult> Files { get; internal set; } = Array.Empty<FileVerificationResult>();
	}

	/// <summary>
	/// Checks a signature the way the application shows it: signature and files, signature policy, signing certificate.
	/// No user interface dependencies; safe to run on a background thread as long as the resolver is.
	/// </summary>
	public static class SignatureVerifier
	{
		/// <param name="signatureStream">signature.xml</param>
		/// <param name="policies">Configured policies, loaded and checked against their pinned digests</param>
		/// <param name="resolver">Opens the files the signature refers to; the library itself never opens them</param>
		/// <param name="certificateOptions">Chain validation options; null for the defaults (system trust, online revocation)</param>
		/// <exception cref="System.Xml.XmlException">The signature file is not XML</exception>
		/// <exception cref="System.Security.Cryptography.CryptographicException">The signature file is not a valid XML signature</exception>
		public static SignatureVerificationResult Verify(Stream signatureStream, IEnumerable<SignPolicy> policies, XadesSignature.UriResolver resolver, CertificateValidationOptions certificateOptions)
		{
			XadesSignature signature = new XadesSignature(signatureStream);
			SignatureVerificationResult result = new SignatureVerificationResult();

			result.SignatureIsValid = signature.CheckSignature(out X509Certificate2 certificate, resolver);
			result.SignatureFileIsValid = signature.ValidSignedInfo && signature.ValidSigningCertificate && signature.ValidSignedProperties;
			result.Files = signature.Files.Select(x => new FileVerificationResult(x.URI, x.CommitmentTypeId, x.IsValid)).ToList().AsReadOnly();

			// signature policy: compared with the pinned policy, never downloaded
			if (signature.SignatureProperties != null)
			{
				result.PolicyId = signature.SignatureProperties.PolicyId;
				SignPolicy policy = policies?.SingleOrDefault(x => x.Id == result.PolicyId);
				result.PolicyIsValid = policy != null && policy.Matches(signature.SignatureProperties.PolicyDigestMethod, signature.SignatureProperties.PolicyDigest);
			}

			// signing certificate: chain, validity and revocation
			result.Certificate = certificate;
			if (certificate != null)
			{
				CertificateValidationOptions options = WithKeyInfoCertificates(certificateOptions ?? new CertificateValidationOptions(), signature, certificate);
				result.CertificateValidation = CertificateValidator.Validate(certificate, options);
			}
			return result;
		}

		/// <summary>Copy of the options with the other KeyInfo certificates added as chain-building candidates (not as trust anchors)</summary>
		private static CertificateValidationOptions WithKeyInfoCertificates(CertificateValidationOptions options, XadesSignature signature, X509Certificate2 certificate)
		{
			X509Certificate2Collection extra = new X509Certificate2Collection();
			if (options.ExtraCertificates != null)
				extra.AddRange(options.ExtraCertificates);
			foreach (X509Certificate2 keyInfoCertificate in signature.KeyInfoCertificates)
				if (!keyInfoCertificate.RawData.SequenceEqual(certificate.RawData))
					extra.Add(keyInfoCertificate);

			return new CertificateValidationOptions
			{
				RevocationMode = options.RevocationMode,
				RevocationFlag = options.RevocationFlag,
				TrustedRoots = options.TrustedRoots,
				ExtraCertificates = extra,
				VerificationTime = options.VerificationTime,
				UrlRetrievalTimeout = options.UrlRetrievalTimeout,
			};
		}
	}
}

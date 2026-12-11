using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;

namespace SBRAssurance.Verification
{
	public enum CertificateStatus
	{
		/// <summary>Chain to a trusted root, time valid, not revoked</summary>
		Valid,
		/// <summary>Chain problem other than revocation: untrusted root, incomplete chain, expired, wrong usage, ...</summary>
		Invalid,
		/// <summary>The certificate or a CA certificate in its chain is revoked</summary>
		Revoked,
		/// <summary>The chain is otherwise valid, but revocation could not be checked (offline, no CRL/OCSP)</summary>
		RevocationUnknown,
	}

	public sealed class CertificateValidationOptions
	{
		/// <summary>Online by default (CRL/OCSP); NoCheck only for tests or explicit offline use</summary>
		public X509RevocationMode RevocationMode { get; set; } = X509RevocationMode.Online;

		/// <summary>Root certificates are not revocation-checked (they can't be revoked by a CRL of their own)</summary>
		public X509RevocationFlag RevocationFlag { get; set; } = X509RevocationFlag.ExcludeRoot;

		/// <summary>
		/// Trust only these roots (for example a private root such as PKIoverheid G4); null to use the system trust store
		/// </summary>
		public X509Certificate2Collection TrustedRoots { get; set; }

		/// <summary>Additional certificates for chain building (intermediates); never trusted by themselves</summary>
		public X509Certificate2Collection ExtraCertificates { get; set; } = new X509Certificate2Collection();

		/// <summary>
		/// Time at which the chain is validated; null for the current time.
		/// Without a trusted timestamp the signing time in the signature is only a claim by the signer, so the application
		/// validates at the current time (ETSI EN 319 102-1: no proof of existence, best signature time is now).
		/// </summary>
		public DateTime? VerificationTime { get; set; }

		/// <summary>Upper limit for fetching CRLs, OCSP responses and AIA certificates</summary>
		public TimeSpan UrlRetrievalTimeout { get; set; } = TimeSpan.FromSeconds(15);
	}

	public sealed class CertificateValidationResult
	{
		internal CertificateValidationResult(CertificateStatus status, X509ChainStatusFlags flags, string error, X509Certificate2 caCertificate)
		{
			Status = status;
			Flags = flags;
			Error = error;
			CaCertificate = caCertificate;
		}

		public CertificateStatus Status { get; }

		/// <summary>True if valid, false if invalid or revoked, null if revocation could not be checked</summary>
		public bool? IsValid
		{
			get
			{
				switch (Status)
				{
					case CertificateStatus.Valid:
						return true;
					case CertificateStatus.RevocationUnknown:
						return null;
					default:
						return false;
				}
			}
		}

		/// <summary>All chain status flags combined</summary>
		public X509ChainStatusFlags Flags { get; }

		/// <summary>Message for the user; null if valid</summary>
		public string Error { get; }

		/// <summary>The top CA certificate of the chain that was built (as shown by the application), if any</summary>
		public X509Certificate2 CaCertificate { get; }
	}

	/// <summary>
	/// Validates a signing certificate: chain to a trusted root, validity period and revocation (B03).
	/// </summary>
	public static class CertificateValidator
	{
		private const X509ChainStatusFlags RevocationUnknownFlags = X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation;

		public static CertificateValidationResult Validate(X509Certificate2 certificate, CertificateValidationOptions options)
		{
			if (certificate == null)
				throw new ArgumentNullException(nameof(certificate));
			options ??= new CertificateValidationOptions();

			using (X509Chain chain = new X509Chain())
			{
				chain.ChainPolicy.RevocationMode = options.RevocationMode;
				chain.ChainPolicy.RevocationFlag = options.RevocationFlag;
				chain.ChainPolicy.UrlRetrievalTimeout = options.UrlRetrievalTimeout;
				chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
				if (options.VerificationTime.HasValue)
				{
					chain.ChainPolicy.VerificationTime = options.VerificationTime.Value;
				}
				// The trusted roots are offered for chain building only; whether the chain ends at one of them is decided
				// below (ApplyCustomRootTrust)
				if (options.TrustedRoots != null)
					chain.ChainPolicy.ExtraStore.AddRange(options.TrustedRoots);
				if (options.ExtraCertificates != null)
					chain.ChainPolicy.ExtraStore.AddRange(options.ExtraCertificates);

				chain.Build(certificate);

				X509ChainStatus[] statuses = CollectStatuses(chain);
				if (options.TrustedRoots != null)
					statuses = ApplyCustomRootTrust(chain, statuses, options.TrustedRoots);
				X509ChainStatusFlags flags = statuses.Aggregate(X509ChainStatusFlags.NoError, (all, x) => all | x.Status);
				CertificateStatus status = Classify(flags);

				X509Certificate2 caCertificate = chain.ChainElements
					.Cast<X509ChainElement>()
					.Select(x => x.Certificate)
					.LastOrDefault(x => x.Extensions.OfType<X509BasicConstraintsExtension>().Any(y => y.CertificateAuthority));
				// copy: the chain owns its element certificates
				X509Certificate2 caCopy = caCertificate != null ? new X509Certificate2(caCertificate.RawData) : null;

				return new CertificateValidationResult(status, flags, CreateError(status, statuses), caCopy);
			}
		}

		/// <summary>
		/// Map chain status flags to a status. Revoked wins; revocation-unknown counts only if nothing else is wrong.
		/// </summary>
		public static CertificateStatus Classify(X509ChainStatusFlags flags)
		{
			if (flags == X509ChainStatusFlags.NoError)
				return CertificateStatus.Valid;
			if (flags.HasFlag(X509ChainStatusFlags.Revoked))
				return CertificateStatus.Revoked;
			if ((flags & ~RevocationUnknownFlags) == X509ChainStatusFlags.NoError)
				return CertificateStatus.RevocationUnknown;
			return CertificateStatus.Invalid;
		}

		/// <summary>
		/// Custom root trust: the chain is trusted only if its last element is exactly one of the given roots (compared by
		/// encoded certificate), and then the "untrusted root" status of that root is dropped. Any other end of the chain,
		/// including a root from the Windows store that isn't in the list, is untrusted.
		/// </summary>
		private static X509ChainStatus[] ApplyCustomRootTrust(X509Chain chain, X509ChainStatus[] statuses, X509Certificate2Collection trustedRoots)
		{
			X509ChainElement last = chain.ChainElements.Count > 0 ? chain.ChainElements[chain.ChainElements.Count - 1] : null;
			bool endsAtTrustedRoot = last != null
				&& last.Certificate.SubjectName.RawData.SequenceEqual(last.Certificate.IssuerName.RawData)
				&& trustedRoots.Cast<X509Certificate2>().Any(x => x.RawData.SequenceEqual(last.Certificate.RawData));

			if (endsAtTrustedRoot)
				return statuses.Where(x => x.Status != X509ChainStatusFlags.UntrustedRoot).ToArray();
			if (statuses.Any(x => x.Status == X509ChainStatusFlags.UntrustedRoot || x.Status == X509ChainStatusFlags.PartialChain))
				return statuses;
			X509ChainStatus untrusted = new X509ChainStatus
			{
				Status = X509ChainStatusFlags.UntrustedRoot,
				StatusInformation = "The certificate chain does not end at one of the trusted root certificates.",
			};
			return statuses.Concat(new[] { untrusted }).ToArray();
		}

		/// <summary>Chain-level statuses plus element statuses (some platforms report a problem only on the element)</summary>
		private static X509ChainStatus[] CollectStatuses(X509Chain chain)
		{
			IEnumerable<X509ChainStatus> elementStatuses = chain.ChainElements.Cast<X509ChainElement>().SelectMany(x => x.ChainElementStatus);
			return chain.ChainStatus.Concat(elementStatuses).Where(x => x.Status != X509ChainStatusFlags.NoError).ToArray();
		}

		private static string CreateError(CertificateStatus status, X509ChainStatus[] statuses)
		{
			if (status == CertificateStatus.Valid)
				return null;
			string details = string.Join("; ", statuses.Select(x => x.StatusInformation?.Trim()).Where(x => !string.IsNullOrEmpty(x)).Distinct());
			switch (status)
			{
				case CertificateStatus.Revoked:
					return $"Certificate revoked: {details}";
				case CertificateStatus.RevocationUnknown:
					return $"Revocation status could not be checked: {details}";
				default:
					return details;
			}
		}
	}
}

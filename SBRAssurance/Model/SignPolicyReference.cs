using System;
using System.IO;
using System.Xml;

namespace SBRAssurance.Model
{
	/// <summary>
	/// A signature policy configured in Settings.xml: its official URL, the local copy shipped with the application and the
	/// pinned digest of that copy (computed with the policy's own digest algorithm and transforms).
	///
	/// Policies are never downloaded: the official URL is informational. A changed or replaced local file doesn't match the
	/// pinned digest and is rejected by SignPolicy.Load.
	/// </summary>
	public sealed class SignPolicyReference
	{
		public SignPolicyReference(string url, string filePath, byte[] digest)
		{
			Url = url;
			FilePath = filePath;
			Digest = digest;
		}

		/// <summary>Official location of the policy (not opened)</summary>
		public string Url { get; }

		/// <summary>Absolute path of the local copy; null if not configured</summary>
		public string FilePath { get; }

		/// <summary>Pinned digest of the local copy; null if not configured or not valid base64</summary>
		public byte[] Digest { get; }

		/// <summary>
		/// Parse a SignaturePolicy element: <c>&lt;SignaturePolicy file="Policies/x.xml" digest="base64"&gt;official URL&lt;/SignaturePolicy&gt;</c>
		/// </summary>
		/// <param name="element"></param>
		/// <param name="baseDirectory">Directory that a relative file path is relative to (the directory of Settings.xml)</param>
		internal static SignPolicyReference Parse(XmlElement element, string baseDirectory)
		{
			string file = element.GetAttribute("file");
			string filePath = string.IsNullOrWhiteSpace(file) ? null : Path.GetFullPath(Path.Combine(baseDirectory, file.Trim()));

			byte[] digest = null;
			string digestText = element.GetAttribute("digest");
			if (!string.IsNullOrWhiteSpace(digestText))
			{
				try
				{
					digest = Convert.FromBase64String(digestText.Trim());
				}
				catch (FormatException)
				{
					digest = null;
				}
			}

			return new SignPolicyReference(element.InnerText.Trim(), filePath, digest);
		}
	}
}

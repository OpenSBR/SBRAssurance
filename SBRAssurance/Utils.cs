using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;

namespace SBRAssurance
{
	public static class Utils
	{
		/// <summary>
		/// List all certificate with a private key and usage non-repudiation
		/// </summary>
		/// <returns></returns>
		public static X509Certificate2Collection GetCertificates(bool allowAllCertificate = false)
		{
			using (X509Store store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
			{
				store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

				X509Certificate2Collection collection = allowAllCertificate ? store.Certificates : store.Certificates.Find(X509FindType.FindByKeyUsage, X509KeyUsageFlags.NonRepudiation, true);
				for (int i = collection.Count - 1; i >= 0; i--)
					if (!collection[i].HasPrivateKey)
						collection.RemoveAt(i);
				return collection;
			}
		}
	}

	public static class Extensions
	{
		/// <summary>
		/// Open a local file, or an entry of a local zip file (file URI with the entry name as fragment).
		/// Only local files are supported: the application never downloads documents or policies.
		/// </summary>
		/// <exception cref="NotSupportedException">The URI is not a file URI</exception>
		public static Stream OpenRead(this Uri uri)
		{
			if (!uri.IsFile)
				throw new NotSupportedException($"Only local files are supported, not {uri.Scheme} URIs");

			if (!String.IsNullOrEmpty(uri.Fragment) && uri.GetComponents(UriComponents.Path, UriFormat.Unescaped).EndsWith(".zip", StringComparison.InvariantCultureIgnoreCase))
			{
				// copy the entry and close the archive; the archive was left open until garbage collection (B08e)
				using (ZipArchive zip = ZipFile.OpenRead(uri.LocalPath))
				{
					ZipArchiveEntry entry = zip.GetEntry(uri.GetComponents(UriComponents.Fragment, UriFormat.Unescaped));
					if (entry == null)
						return null;
					MemoryStream copy = new MemoryStream();
					using (Stream entryStream = entry.Open())
						entryStream.CopyTo(copy);
					copy.Position = 0;
					return copy;
				}
			}
			return File.OpenRead(uri.LocalPath);
		}
	}
}

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;

namespace SBRAssurance
{
	public abstract class SignedFileSet : IDisposable
	{
		public virtual void Dispose()
		{ }

		public virtual void AddFile(string name, Uri uri)
		{ }

		public virtual void AddFile(string name, Stream stream)
		{ }

		public virtual void Close()
		{ }

		public virtual void Abort()
		{ }

		/// <summary>
		/// Check a file name for the output set and return it with '/' separators.
		/// Names can come from entries of a zip file the user added, so they are untrusted: an absolute path, a drive or
		/// a ".." segment would write outside the output folder, or put such a name into the output zip (B07, zip slip).
		/// </summary>
		/// <exception cref="InvalidOperationException">The name is empty or not a safe relative path</exception>
		public static string ValidateName(string name)
		{
			if (string.IsNullOrWhiteSpace(name))
				throw new InvalidOperationException("Empty file name in signed set");
			string normalized = name.Replace('\\', '/');
			string[] segments = normalized.Split('/');
			if (normalized.StartsWith("/", StringComparison.Ordinal) || name.Contains(':') || Path.IsPathRooted(name)
				|| segments.Any(x => x.Length == 0 || x == "." || x == "..")
				|| name.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
				throw new InvalidOperationException($"Unsafe file name in signed set: '{name}'");
			return normalized;
		}
	}

	public class SignedSetPath : SignedFileSet
	{
		private string _path;
		private List<string> _fileList;

		public SignedSetPath(string path)
		{
			_path = Path.GetFullPath(path);
			_fileList = new List<string>();
		}

		public override void AddFile(string name, Uri uri)
		{
			string file = GetTargetPath(name);
			if (uri.IsFile && string.Equals(Path.GetFullPath(uri.LocalPath), file, StringComparison.OrdinalIgnoreCase))
				return;
			using (Stream stream = uri.OpenRead())
				Copy(stream, file);
		}

		public override void AddFile(string name, Stream stream)
		{
			string file = GetTargetPath(name);
			if (stream is FileStream srcStream && string.Equals(Path.GetFullPath(srcStream.Name), file, StringComparison.OrdinalIgnoreCase))
				return;
			Copy(stream, file);
		}

		/// <summary>Full path of a name inside the output folder; never outside it</summary>
		private string GetTargetPath(string name)
		{
			string file = Path.GetFullPath(Path.Combine(_path, ValidateName(name)));
			string root = _path.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal) ? _path : _path + Path.DirectorySeparatorChar;
			if (!file.StartsWith(root, StringComparison.OrdinalIgnoreCase))
				throw new InvalidOperationException($"Unsafe file name in signed set: '{name}'");
			return file;
		}

		private void Copy(Stream stream, string file)
		{
			Directory.CreateDirectory(Path.GetDirectoryName(file));
			// File.Create truncates; File.OpenWrite left the tail of a longer existing file in place (B07)
			using (Stream dstStream = File.Create(file))
				stream.CopyTo(dstStream);
			_fileList.Add(file);
		}

		public override void Abort()
		{
			foreach (string file in _fileList)
				File.Delete(file);
		}
	}

	public class SignedSetZip : SignedFileSet
	{
		private string _zipFile;
		private ZipArchive _zip;

		public SignedSetZip(string zipFile)
		{
			if (File.Exists(zipFile))
				File.Delete(zipFile);
			_zipFile = zipFile;
			_zip = ZipFile.Open(zipFile, ZipArchiveMode.Create);
		}

		public override void Dispose()
		{
			_zip.Dispose();
		}

		public override void AddFile(string name, Uri uri)
		{
			using (Stream stream = uri.OpenRead())
				AddFile(name, stream);
		}

		public override void AddFile(string name, Stream stream)
		{
			ZipArchiveEntry zipEntry = _zip.CreateEntry(ValidateName(name), CompressionLevel.Optimal);
			using (Stream zipStream = zipEntry.Open())
				stream.CopyTo(zipStream);
		}

		public override void Close()
		{
			_zip.Dispose();
		}

		public override void Abort()
		{
			_zip.Dispose();
			File.Delete(_zipFile);
		}
	}
}

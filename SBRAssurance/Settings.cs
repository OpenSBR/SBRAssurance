using SBRAssurance.Model;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml;

namespace SBRAssurance
{
	public class Settings
	{
		/// <summary>
		/// Load Settings.xml from the application directory
		/// </summary>
		public static Settings Load()
		{
			return Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Settings.xml"));
		}

		/// <summary>
		/// Load a settings file; relative policy file paths are relative to its directory
		/// </summary>
		public static Settings Load(string filename)
		{
			XmlDocument document = new XmlDocument();
			XmlReaderSettings readerSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
			using (XmlReader reader = XmlReader.Create(filename, readerSettings))
				document.Load(reader);
			string baseDirectory = Path.GetDirectoryName(Path.GetFullPath(filename));

			Settings settings = new Settings();

			// create list of transforms, with default ampty entry
			settings.TransformSets = new List<TransformSet>();
			settings.TransformSets.Add(new TransformSet());
			foreach (XmlElement transformSet in document.SelectNodes("SBRAssuranceSettings/TransformSets/Transforms"))
				settings.TransformSets.Add(new TransformSet(transformSet));

			settings.PreferredLanguage = document.SelectSingleNode("SBRAssuranceSettings/PreferredLanguage")?.InnerText ?? "en";
			settings.SignaturePolicies = document.SelectNodes("SBRAssuranceSettings/SignaturePolicies/SignaturePolicy").OfType<XmlElement>().Select(x => SignPolicyReference.Parse(x, baseDirectory)).ToArray();
			settings.AllowAllCertificates = document.SelectSingleNode("SBRAssuranceSettings/AllowAllCertificates")?.InnerText?.ToLower() == "true";

			return settings;
		}

		public List<TransformSet> TransformSets { get; set; }
		public string PreferredLanguage { get; set; }

		/// <summary>Configured signature policies (local copy and pinned digest)</summary>
		public SignPolicyReference[] SignaturePolicies { get; set; }

		/// <summary>Official URLs of the configured policies (informational; policies are never downloaded)</summary>
		public string[] PolicyURLs
		{
			get { return SignaturePolicies?.Select(x => x.Url).ToArray(); }
		}

		public bool AllowAllCertificates { get; set; }
	}
}

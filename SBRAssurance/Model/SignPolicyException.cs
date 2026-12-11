using System;

namespace SBRAssurance.Model
{
	/// <summary>
	/// A configured signature policy can't be used: missing configuration, unreadable file or digest mismatch.
	/// </summary>
	public sealed class SignPolicyException : Exception
	{
		public SignPolicyException(string message)
			: base(message)
		{ }

		public SignPolicyException(string message, Exception innerException)
			: base(message, innerException)
		{ }
	}
}

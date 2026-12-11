using System.Security.Cryptography;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>SHA-256 and SHA-512 of a byte array.</summary>
internal static class TestHash
{
    public static byte[] Sha256(byte[] data)
    {
        using (SHA256 sha = SHA256.Create())
            return sha.ComputeHash(data);
    }

    public static byte[] Sha512(byte[] data)
    {
        using (SHA512 sha = SHA512.Create())
            return sha.ComputeHash(data);
    }
}

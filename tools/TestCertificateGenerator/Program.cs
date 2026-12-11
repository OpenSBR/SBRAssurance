using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace OpenSBR.Tools.TestCertificateGenerator;

/// <summary>
/// Generates the fixed TEST-ONLY PKI used by the unit tests:
///
///   OpenSBR TEST Root CA - G1                    (self-signed, RSA 4096)
///   └─ OpenSBR TEST Issuing CA - G1              (RSA 3072)
///      ├─ Test Signer A                          (RSA 2048, nonRepudiation)        main signing certificate, G3-style (no EKU)
///      ├─ Test Signer B                          (RSA 2048, nonRepudiation)        G4-style (EKU documentSigning), serial with high bit set
///      ├─ Test Signer No NonRepudiation          (RSA 2048, digitalSignature)      excluded by the default certificate filter
///      ├─ Test Signer Expired                    (RSA 2048, nonRepudiation)        valid 2020-2021 only
///      └─ Test Signer ECDSA                      (ECDSA P-256, nonRepudiation)     non-RSA key
///
/// The private keys are published in the repository. These certificates must never be trusted outside tests.
/// Regenerating creates new keys, which changes every golden signature file, so the generator refuses to
/// overwrite existing output unless --force is passed.
/// </summary>
internal static class Program
{
    internal const string PfxPassword = "OpenSBR-test-only";

    private const string OrganizationSuffix = "O=OpenSBR TEST ONLY - NOT FOR PRODUCTION, C=NL";
    private const string DocumentSigningEkuOid = "1.3.6.1.5.5.7.3.36";
    private const string ClientAuthEkuOid = "1.3.6.1.5.5.7.3.2";

    private static readonly DateTimeOffset _caNotBefore = new DateTimeOffset(2015, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset _leafNotBefore = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset _leafNotAfter = new DateTimeOffset(2046, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static int Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: TestCertificateGenerator <output directory> [--force | --add-reissued]");
            return 1;
        }

        string outputDirectory = Path.GetFullPath(args[0]);
        bool force = args.Contains("--force", StringComparer.OrdinalIgnoreCase);

        // Adds only the re-issued Signer A certificate to an existing set; all existing keys stay unchanged
        if (args.Contains("--add-reissued", StringComparer.OrdinalIgnoreCase))
            return AddReissuedSignerA(outputDirectory);

        if (Directory.Exists(outputDirectory) && Directory.EnumerateFiles(outputDirectory, "*.pfx").Any() && !force)
        {
            Console.Error.WriteLine($"Certificates already exist in {outputDirectory}. Regenerating invalidates all golden test files; pass --force to do it anyway.");
            return 2;
        }

        Directory.CreateDirectory(outputDirectory);

        List<X509Certificate2> generated = new List<X509Certificate2>();

        using X509Certificate2 root = CreateRootCa();
        generated.Add(root);

        using X509Certificate2 issuingCa = CreateIssuingCa(root);
        generated.Add(issuingCa);

        generated.Add(CreateRsaSigner(issuingCa, "Test Signer A", SerialFromHex("1A2B3C4D5E6F708192A3B4C5D6E7F801"),
            X509KeyUsageFlags.NonRepudiation, ekuOid: null, _leafNotBefore, _leafNotAfter));

        // Leading 0x00 + high bit set: exercises the serial-number-to-decimal conversion for X509SerialNumber
        generated.Add(CreateRsaSigner(issuingCa, "Test Signer B", SerialFromHex("00F1E2D3C4B5A6978869504132231405"),
            X509KeyUsageFlags.NonRepudiation, DocumentSigningEkuOid, _leafNotBefore, _leafNotAfter));

        generated.Add(CreateRsaSigner(issuingCa, "Test Signer No NonRepudiation", SerialFromHex("2B3C4D5E6F708192A3B4C5D6E7F8091A"),
            X509KeyUsageFlags.DigitalSignature, ClientAuthEkuOid, _leafNotBefore, _leafNotAfter));

        generated.Add(CreateRsaSigner(issuingCa, "Test Signer Expired", SerialFromHex("3C4D5E6F708192A3B4C5D6E7F8091A2B"),
            X509KeyUsageFlags.NonRepudiation, ekuOid: null,
            new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2021, 1, 1, 0, 0, 0, TimeSpan.Zero)));

        generated.Add(CreateEcdsaSigner(issuingCa, "Test Signer ECDSA", SerialFromHex("4D5E6F708192A3B4C5D6E7F8091A2B3C")));

        StringBuilder manifest = new StringBuilder();
        manifest.AppendLine("| File | Subject | Issuer | Serial (hex) | Not before (UTC) | Not after (UTC) | SHA-256 thumbprint |");
        manifest.AppendLine("|---|---|---|---|---|---|---|");

        foreach (X509Certificate2 certificate in generated)
        {
            string fileName = ToFileName(certificate);
            File.WriteAllBytes(Path.Combine(outputDirectory, fileName + ".cer"), certificate.Export(X509ContentType.Cert));
            File.WriteAllBytes(Path.Combine(outputDirectory, fileName + ".pfx"),
                certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, PfxPassword));

            manifest.AppendLine(ManifestRow(fileName, certificate));

            Console.WriteLine($"Wrote {fileName}.cer/.pfx  ({certificate.Subject})");
        }

        File.WriteAllText(Path.Combine(outputDirectory, "certificates.generated.md"), manifest.ToString());

        foreach (X509Certificate2 certificate in generated.Skip(2))
            certificate.Dispose();

        return AddReissuedSignerA(outputDirectory);
    }

    /// <summary>
    /// A second certificate for Signer A's existing key pair, with a different subject. Public part only (.cer).
    /// Used to test certificate substitution: KeyInfo isn't covered by the signature, so it can be swapped for
    /// another certificate with the same key without invalidating SignedInfo. Only the XAdES SigningCertificate
    /// digest check detects that.
    /// </summary>
    private static int AddReissuedSignerA(string outputDirectory)
    {
        const string fileName = "test-signer-a-reissued";
        string target = Path.Combine(outputDirectory, fileName + ".cer");
        if (File.Exists(target))
        {
            Console.Error.WriteLine($"{target} already exists.");
            return 2;
        }

        using X509Certificate2 issuingCa = X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(outputDirectory, "issuing-ca-g1.pfx"), PfxPassword);
        using X509Certificate2 signerA = X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(outputDirectory, "test-signer-a.pfx"), PfxPassword);
        using RSA signerAPublicKey = signerA.GetRSAPublicKey() ?? throw new InvalidOperationException("Signer A has no RSA key.");

        CertificateRequest request = new CertificateRequest($"CN=Test Signer A Reissued, {OrganizationSuffix}", signerAPublicKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        AddLeafExtensions(request, issuingCa, X509KeyUsageFlags.NonRepudiation, ekuOid: null);

        using X509Certificate2 reissued = request.Create(issuingCa, _leafNotBefore, _leafNotAfter, SerialFromHex("5E6F708192A3B4C5D6E7F8091A2B3C4D"));
        File.WriteAllBytes(target, reissued.Export(X509ContentType.Cert));
        File.AppendAllText(Path.Combine(outputDirectory, "certificates.generated.md"), ManifestRow(fileName + " (.cer only, same key as test-signer-a)", reissued) + Environment.NewLine);

        Console.WriteLine($"Wrote {fileName}.cer  ({reissued.Subject})");
        return 0;
    }

    private static string ManifestRow(string fileName, X509Certificate2 certificate)
    {
        return $"| {fileName} | {certificate.Subject} | {certificate.Issuer} | {certificate.SerialNumber} | " +
            $"{certificate.NotBefore.ToUniversalTime():yyyy-MM-dd} | {certificate.NotAfter.ToUniversalTime():yyyy-MM-dd} | " +
            $"{certificate.GetCertHashString(HashAlgorithmName.SHA256)} |";
    }

    private static X509Certificate2 CreateRootCa()
    {
        using RSA key = RSA.Create(4096);
        CertificateRequest request = new CertificateRequest($"CN=OpenSBR TEST Root CA - G1, {OrganizationSuffix}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 1, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        return request.CreateSelfSigned(_caNotBefore, new DateTimeOffset(2055, 1, 1, 0, 0, 0, TimeSpan.Zero));
    }

    private static X509Certificate2 CreateIssuingCa(X509Certificate2 root)
    {
        using RSA key = RSA.Create(3072);
        CertificateRequest request = new CertificateRequest($"CN=OpenSBR TEST Issuing CA - G1, {OrganizationSuffix}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        using X509Certificate2 publicOnly = request.Create(root, _caNotBefore, new DateTimeOffset(2050, 1, 1, 0, 0, 0, TimeSpan.Zero), SerialFromHex("0A1B2C3D4E5F6071"));
        return publicOnly.CopyWithPrivateKey(key);
    }

    private static X509Certificate2 CreateRsaSigner(X509Certificate2 issuer, string commonName, byte[] serial,
        X509KeyUsageFlags keyUsage, string? ekuOid, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest($"CN={commonName}, {OrganizationSuffix}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        AddLeafExtensions(request, issuer, keyUsage, ekuOid);

        using X509Certificate2 publicOnly = request.Create(issuer, notBefore, notAfter, serial);
        return publicOnly.CopyWithPrivateKey(key);
    }

    private static X509Certificate2 CreateEcdsaSigner(X509Certificate2 issuer, string commonName, byte[] serial)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new CertificateRequest($"CN={commonName}, {OrganizationSuffix}", key, HashAlgorithmName.SHA256);
        AddLeafExtensions(request, issuer, X509KeyUsageFlags.NonRepudiation, ekuOid: null);

        // The issuing CA has an RSA key, so the certificate is signed with an explicit RSA generator
        using RSA issuerKey = issuer.GetRSAPrivateKey() ?? throw new InvalidOperationException("Issuing CA has no RSA private key.");
        X509SignatureGenerator generator = X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1);
        using X509Certificate2 publicOnly = request.Create(issuer.SubjectName, generator, _leafNotBefore, _leafNotAfter, serial);
        return publicOnly.CopyWithPrivateKey(key);
    }

    private static void AddLeafExtensions(CertificateRequest request, X509Certificate2 issuer, X509KeyUsageFlags keyUsage, string? ekuOid)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        if (ekuOid != null)
        {
            OidCollection ekus = new OidCollection { new Oid(ekuOid) };
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekus, critical: false));
        }
    }

    private static byte[] SerialFromHex(string hex) => Convert.FromHexString(hex);

    private static string ToFileName(X509Certificate2 certificate)
    {
        string commonName = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        return commonName
            .Replace("OpenSBR TEST ", string.Empty, StringComparison.Ordinal)
            .Replace(" - ", "-", StringComparison.Ordinal)
            .Replace(' ', '-')
            .ToLowerInvariant();
    }
}

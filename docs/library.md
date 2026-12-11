# Using the library

For developers who want to create or check SBR Assurance signatures from their own .NET Framework code. [architecture.md](architecture.md) explains how the library works inside.

The library, `OpenSBR.Xades`, creates and checks the XAdES signature itself. You supply the policy digest, the transforms and a resolver that opens the documents. The desktop tool shows how to add the rest: `SBRAssurance/Verification/SignatureVerifier.cs` and `CertificateValidator.cs` check the policy and the certificate chain, and `SBRAssurance/Model/SignPolicy.cs` loads a pinned policy. These files have no user interface dependencies; copy them into your own project if you need the same checks.

## Creating a signature

```csharp
using OpenSBR.Xades;
using System.Security.Cryptography.Xml;

XadesSignature signature = new XadesSignature();
signature.SignatureProperties.PolicyId = "urn:sbr:signature-policy:xml:2.0";
signature.SignatureProperties.PolicyTransformChain = policyTransforms;     // the transforms the policy prescribes for its own digest
signature.SignatureProperties.PolicyDigestMethod = SignedXml.XmlDsigSHA256Url;
signature.SignatureProperties.PolicyDigest = pinnedPolicyDigest;

TransformChain genericXml = new TransformChain();
genericXml.Add(new XmlDsigC14NWithCommentsTransform());

XadesFile report = new XadesFile("report.xbrl", genericXml, SignedXml.XmlDsigSHA256Url);
report.CommitmentTypeId = "urn:sbr:signature-policy:proof-of-integrity-of-the-object-for-which-the-practitioner-expresses-an-opinion";
signature.Files.Add(report);

string folder = @"C:\Filings\2025 annual report";
using (Stream output = signature.CreateSignature(certificate, uri => File.OpenRead(Path.Combine(folder, uri))))
using (FileStream file = File.Create(Path.Combine(folder, "signature.xml")))
    output.CopyTo(file);
```

- `certificate` must have an RSA private key. The desktop tool offers certificates from the CurrentUser\My store with the non-repudiation key usage.
- `SigningTime` defaults to the current time and is written as local time without a timezone, as filed signatures carry it.
- `CreateSignature` throws `InvalidOperationException` when no policy digest is set: the library never downloads a policy. The desktop tool takes the policy and its pinned digest from `Settings.xml` and `Policies/`; `SignPolicy.Load` shows how.
- The resolver receives the document name exactly as given to `XadesFile` and must return a readable stream. The library disposes the streams after signing. The resolver above trusts its input; when names come from outside, check them first (`SignedFileSet.ValidateName` in the desktop tool).
- Document names are relative URIs. Keep the signature file in the same folder as the documents, as the desktop tool does.
- The transform sets in the desktop tool's `Settings.xml` are the usual choices; [sbr-signatures.md](sbr-signatures.md#transform-sets-what-exactly-is-signed) explains them.

## Checking a signature

```csharp
using (Stream stream = File.OpenRead(Path.Combine(folder, "signature.xml")))
{
    XadesSignature signature = new XadesSignature(stream);
    X509Certificate2 certificate;
    bool valid = signature.CheckSignature(out certificate, uri => OpenFromMyPackage(uri));

    foreach (XadesFile file in signature.Files)
        Console.WriteLine($"{file.URI}: {(file.IsValid ? "valid" : "INVALID")} ({file.CommitmentTypeId})");

    bool policyValid = signature.SignatureProperties.PolicyId == "urn:sbr:signature-policy:xml:2.0"
        && XadesUtils.DigestEquals(signature.SignatureProperties.PolicyDigest, pinnedPolicyDigest);
}
```

`CheckSignature` checks cryptography only and sets four results:

| Property | Meaning |
|---|---|
| `ValidSignedInfo` | A certificate in KeyInfo verifies the signature over `SignedInfo`. |
| `ValidSigningCertificate` | That certificate matches the signed `SigningCertificate` property. `certificate` is null otherwise. |
| `ValidSignedProperties` | The signed properties match their digest. |
| `XadesFile.IsValid` | Per document: the resolver opened it and its digest matches. |

It doesn't check the policy or the certificate chain. Compare the policy digest with a policy you have pinned yourself (as above, or with `SignPolicy.Matches` from the desktop tool), and validate the certificate:

- `CertificateValidator.Validate` in the desktop tool validates the chain with an online revocation check (CRL/OCSP) and can trust a given set of roots instead of the Windows trust store.
- Validate at the current time, not at the signing time: without a trusted timestamp, the signing time is only the signer's claim. Validating at the signing time would let a signer backdate a signature made with an expired or revoked certificate.
- `signature.KeyInfoCertificates` returns all certificates in KeyInfo. Use them as intermediates for chain building, never as trusted roots.

Without a resolver, every document is reported invalid: the library never opens a URI from a signature on its own. Make the resolver open only files that belong to the package; reject names with `..`, absolute paths and URLs.

## Thread safety

- A `XadesSignature` instance is not thread-safe; use one instance per thread.
- Transform chains and policies can be shared between threads: every digest calculation works on its own copy of the chain.
- The static constructor of `XadesSignature` registers two transforms with `CryptoConfig` for the whole process (see [architecture.md](architecture.md#transform-registration)).

## Changes for code written against version 1.1.1

| Change | What to do |
|---|---|
| `UpdateHash(string)` and `CheckDigest(string)` (download a policy by URL) are removed. | Pass a stream of a policy you obtained and checked yourself, or set `PolicyDigest`. |
| `CreateSignature` throws when no policy digest is set. | Set `PolicyDigest` or call `UpdateHash(Stream)`. |
| `CheckSignature` without a resolver no longer opens files or URLs named in the signature. | Pass a resolver. |
| A bare `RSAKeyValue` in KeyInfo no longer verifies a signature; the signer certificate must match `SigningCertificate`. | Nothing, unless you created such signatures. |
| Signature files with a DTD are rejected. | Nothing for signatures this library writes. |
| Version 1.3 requires .NET Framework 4.8. | Target 4.8 or later. |

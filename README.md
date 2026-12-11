Current version: 1.3 (.NET Framework 4.8). The next version is [SBRAssuranceV2](https://github.com/OpenSBR/SBRAssuranceV2).

# Versions
- **This repository:** the .NET Framework version of the library and the desktop tool. It receives security and compatibility fixes.
- **[SBRAssuranceV2](https://github.com/OpenSBR/SBRAssuranceV2):** the next version of the library and the tool, on current .NET, plus a command line tool for verification. New development (PKIoverheid G4, XAdES B-LTA) happens there.

## Version 1.3 (December 2026)
- Requires .NET Framework 4.8 instead of 4.6.2, whose support ends on 12 January 2027. No functional changes: signatures are byte-identical to those of 1.2.1.

## Version 1.2.1 (December 2026)
- Signatures written with indentation or line breaks by other tools now verify (issue #2): whitespace in a signature is part of what was signed and is kept when the signature is read. Filter transforms with whitespace or comments between their XPath elements are read correctly.
- The desktop tool runs as a 64-bit process on 64-bit Windows, so large documents have more memory available and are processed faster (issue #3).
- Large documents signed with an XPath filter transform set are still slow: .NET Framework canonicalizes a filtered document in quadratic time. Use the "Generic XML" transform set (the default) for very large documents.

## Security update 1.2 (December 2026)
Version 1.2 fixes weaknesses in signature verification. Update the library and the tool; signatures made with earlier versions remain valid. The bugs and the behaviour now are described in [tests/KNOWN-BUGS.md](tests/KNOWN-BUGS.md). Changes that affect users of the library:
- Only certificates in the signature are used to verify it, and the certificate must match the signed `SigningCertificate` reference.
- `CheckSignature` without a resolver no longer opens files or URLs named in the signature; every referenced document is reported invalid.
- Signature policies are no longer downloaded. The tool ships a copy of each policy with a pinned digest (`Settings.xml`, `Policies/`). `XadesSignatureProperties.UpdateHash(string)` and `CheckDigest(string)` are removed; `CreateSignature` requires a policy digest.
- The tool checks the revocation status of the signing certificate (CRL/OCSP).
- The signing time is written as before (local time, no timezone), and is now read independently of the PC's regional settings.

# Introduction
Standard Business Reporting is a Dutch program, which applies technical and semantical standards to reduce the administrative burden for businesses.
Key components of SBR are the reporting standard XBRL, system-to-system filing and a public-private partnership.

To be able to provide assurance on annual reports, the standard SBR Assurance was created. SBR Assurance specifies a detached signature, based on C14N and XAdES to be able to verify the origin and authenticity of annual reports and assurance reports.

This GIT contains a library for the creation and verification of detached signature with a digital PKI certificate.

# Getting Started
This .NET solution contains the following projects:
1. A library for the creation and verification of detached signatures
2. A simple user interface for the creation and verification of detached signatures.

# Build and Test
The library can be used as a standard .NET project.

The user interface can be built and run as a desktop tool.

Only certificates issued by a valid trusted root can be selected to create a signature. Test signing is still possible by creating a self-signed certificate chain. Since this involves adding a certificate to the trusted root certificate store, extensive knowledge on the subject is advised.
The requirements for these test certificates are:
- A self-signed root certificate, placed in the "Trusted Root Certification Authorities" store of the current user
- A document signing certificate, created with the aforementioned root certificate, placed in the "Personal" store with:
  - "Non-Repudiation" included in key usage
  - RSA-SHA256 signature algorithm

The Microsoft utility CertReq can be used to create both certificates.

# Limitations
The user interface should be considered a proof of concept and has minimal error handling. It has been made to support v1.0 of the Dutch SBR signature policy specifically and some assumptions have been made based on this.

This project has a number of limitations and architecture choices:
- .NET Framework 4.8: included in Windows 10 version 1903 and later, Windows 11 and Windows Server 2022; it can be installed on older Windows versions that are still supported
- .NET limitations:
  - The XMLDSig filter transform implemented in the library is built on default .NET components and therefore limited to XPath 1.0
  - Certain XPath filters result in incorrect output due to a bug in the .NET framework; a workaround is included in the library

Limitations and assumptions specific to the user interface:
- Fixed signature algorithm of RSA-SHA256
- Fixed hash algorithm of SHA256

# Contribute
OpenSBR encourages coders, enthousiasts and software vendors to contribute to the OpenSBR project. We appreciate improvements to code, extensions, new projects and functionality and other contributions.
Check [http://opensbr.org/](http://opensbr.org/) for more information on how to contribute.

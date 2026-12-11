Current version: 1.4 (.NET Framework 4.8). The next version is [SBRAssuranceV2](https://github.com/OpenSBR/SBRAssuranceV2).

# SBR Assurance

Standard Business Reporting (SBR) is a Dutch program that applies technical and semantic standards to reduce the administrative burden for businesses. Its key components are the reporting standard XBRL, system-to-system filing and a public-private partnership.

SBR Assurance specifies a detached signature, based on C14N and XAdES, with which an auditor or accountant signs an annual report and the auditor's report. Anyone receiving them can verify their origin and integrity.

This repository contains:

1. **OpenSBR.Xades**: a library that creates and checks detached XAdES signatures with a PKI certificate.
2. **SBRAssurance**: a desktop tool (Windows) for signing and checking.

# Versions

- **This repository:** the .NET Framework version of the library and the desktop tool. It receives security and compatibility fixes.
- **[SBRAssuranceV2](https://github.com/OpenSBR/SBRAssuranceV2):** the next version of the library and the tool, on current .NET, plus a command line tool for verification. New development (PKIoverheid G4, XAdES B-LTA) happens there.

What changed in each version is in the [CHANGELOG](CHANGELOG.md). Version 1.2 was a security update: update to the latest version.

# Documentation

| Document | For |
|---|---|
| [SBR Assurance signatures explained](docs/sbr-signatures.md) | Accountants, auditors and reporting staff: the policy, commitment types, transform sets, and what a check does and doesn't verify. |
| [Using the library](docs/library.md) | Developers who sign or check from their own code. |
| [Architecture](docs/architecture.md) | Maintainers: how signing and checking work, and the .NET defects the library works around. |
| [CONTRIBUTING](CONTRIBUTING.md) | Building, testing, golden files and releases. |
| [SECURITY](SECURITY.md) | Reporting a vulnerability. |
| [Known bugs](tests/KNOWN-BUGS.md) | Bugs found in the 2026 code review, fixed and open. |

# Getting started

Requires Windows with .NET Framework 4.8, and Visual Studio 2022 or later (or its MSBuild) to build. Open `SBRAssurance.sln` in Visual Studio, or see [CONTRIBUTING](CONTRIBUTING.md) for the command line.

The desktop tool signs with a certificate from the Windows certificate store (CurrentUser\My) that has the non-repudiation key usage and chains to a trusted root, such as a PKIoverheid certificate. For trying it out without a real certificate, see the test certificates in [tests/TestCertificates](tests/TestCertificates/README.md); use a dedicated test machine for that, because it involves trusting a test root.

The signing time is written as local time without a timezone, as filed signatures carry it.

# Limitations

- .NET Framework 4.8 is included in Windows 10 version 1903 and later, Windows 11 and Windows Server 2022; it can be installed on older Windows versions that are still supported.
- The desktop tool is a reference implementation with basic error handling. It supports version 2.0 of the Dutch SBR signature policy, signs with RSA-SHA256 and uses SHA-256 for document digests.
- The XPath Filter 2.0 transform in the library is built on .NET components and therefore limited to XPath 1.0 expressions.
- .NET Framework canonicalizes documents signed with the "Remove DocumentAdoption and e-mail (intersect)" transform set in quadratic time, so very large documents (tens of megabytes and more) are slow with that set. The "Generic XML" set (the default) and the subtract set are not affected.
- The library works around several defects in .NET's XML signature implementation and uses reflection on its internals; see [docs/architecture.md](docs/architecture.md).
- The tool does not check that the signer certificate is a PKIoverheid certificate for document signing, or that the signer is a registered auditor; see [what a check does not verify](docs/sbr-signatures.md#what-a-check-does-not-verify).

# Contribute

OpenSBR encourages coders, enthusiasts and software vendors to contribute: improvements to code, extensions, new functionality and documentation. See [CONTRIBUTING.md](CONTRIBUTING.md) and [http://opensbr.org/](http://opensbr.org/).

# License

See [LICENSE](LICENSE).

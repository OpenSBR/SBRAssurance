# Changelog

All notable changes to SBRAssurance, the .NET Framework version of the library and the desktop tool.

## 1.4 (2026-12-11)

### Documentation
- New: [architecture](docs/architecture.md), [using the library](docs/library.md), [SBR Assurance signatures explained](docs/sbr-signatures.md), [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) and this changelog. The release notes moved here from the README.
- XML documentation comments for the public API of the library; the build writes `OpenSBR.Xades.xml`, so the comments show up in IntelliSense.
- Corrected the comment on `XadesSignature.XadesReferenceType`: the value is the one ETSI TS 101 903 v1.3.2 mandates, not a deviation from the standard.

### Fixed
- Issue #3: documents with the "Remove DocumentAdoption and e-mail (subtract, remove whitespace)" transform set are canonicalized in linear instead of quadratic time. A generated 20 MB XBRL instance is signed in 3.5 s and checked in 3.3 s (before: hours); 150 MB in 31 s and 28 s. Signatures and digests are unchanged. When the filtered node-set keeps the parent of every node, `XmlDsigFilterTransform` returns a pruned copy of the document instead of the node-set; tests compare both paths octet for octet.

### Changed
- `XmlDsigFilterTransform(string[], XmlDSigFilterType[], …)` throws `ArgumentException` instead of `Exception` when the arrays differ in length.
- `XmlDsigFilterTransform.GetOutput()` can return an `XmlDocument` (see above); `GetOutput(typeof(XmlNodeList))` still returns the node-set, and `OutputTypes` lists both.

### Known issues
- The "Remove DocumentAdoption and e-mail (intersect)" transform set is still slow for very large documents: its node-set leaves out the root element, which a pruned copy can't express.

## 1.3 (2026-12-11)

- Requires .NET Framework 4.8 instead of 4.6.2, whose support ends on 12 January 2027. 4.8 is included in Windows 10 version 1903 and later, Windows 11 and Windows Server 2022, and can be installed on Windows Server 2016 and 2019.
- No functional changes: signatures are byte-identical to those of 1.2.1.

## 1.2.1 (2026-12-11)

### Fixed
- Issue #2: signatures written with indentation or line breaks by other tools now verify. Whitespace in a signature is part of what was signed and is kept when the signature is read. Filter transforms with whitespace or comments between their XPath elements are read correctly.

### Changed
- Issue #3: the desktop tool runs as a 64-bit process on 64-bit Windows, so large documents have more memory available and are processed faster (a 300 MB XBRL instance: signing 52 s → 22 s).

### Known issues
- Large documents signed with an XPath filter transform set are still slow: .NET Framework canonicalizes a filtered document in quadratic time. Use the "Generic XML" transform set (the default) for very large documents.

## 1.2 (2026-12-11): security update

Fixes weaknesses in signature verification. Signatures made with earlier versions remain valid. The bugs (B01 to B10) and the behaviour now are described in [tests/KNOWN-BUGS.md](tests/KNOWN-BUGS.md).

### Security
- Only certificates in the signature's KeyInfo are used to verify it, and the certificate must match the signed `SigningCertificate` reference (digest and serial number).
- The desktop tool checks the revocation status of the signing certificate (CRL/OCSP) on a background thread.
- `CheckSignature` without a resolver no longer opens files or URLs named in the signature; every referenced document is reported invalid.
- Signature policies are no longer downloaded. The tool ships a copy of each policy with a pinned digest (`Settings.xml`, `Policies/`). `XadesSignatureProperties.UpdateHash(string)` and `CheckDigest(string)` are removed; `CreateSignature` requires a policy digest.
- Signature files with a DTD are rejected; output file names are checked, and existing files are replaced completely.

### Fixed
- The signing time is read independently of the PC's regional settings. It is still written as local time without a timezone.
- Empty or quoted reference URIs, XPath filters containing `<`, the digest algorithm argument of `XadesFile`, filter transforms with several XPath elements.
- Streams and zip files are closed; every digest calculation uses its own copy of the transform chain, so concurrent use gives correct digests.

### Added
- Test project with golden signatures and negative, robustness and thread-safety tests; a test-only certificate hierarchy and its generator.

## 1.1.1 and earlier

The original OpenSBR releases (2017 to 2022).

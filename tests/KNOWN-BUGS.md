# Known bugs

These bugs were found during a code review in December 2026 and are fixed in version 1.2.

A bug that the tests can reach gets a test marked `[KnownBugFact("Bnn")]`. The test describes the **correct** behaviour and is skipped by default. To run these tests (they must fail while the bug exists):

```
set OPENSBR_RUN_KNOWN_BUGS=1
dotnet test tests/OpenSBR.Xades.Tests
```

When a bug is fixed, change its attribute to `[Fact]`; from then on it's the regression test.

## Open

| Id | Where | Bug | Test |
|---|---|---|---|
| B11 | Library: `XmlDsigFilterTransform` | The namespace context of a filter XPath is taken only from declarations on the `XPath` element itself, not from its ancestors as XPath Filter 2.0 requires. A signature from another tool that declares a prefix on, for example, `ds:Signature` and uses it in the XPath can't be verified (the reference is reported invalid). The shipped transform sets and the SBR policy are not affected: they declare their prefixes on the `XPath` element or use `local-name()`. Fixing it changes how the transform is written back (`GetInnerXml`), so it needs care to keep signatures and transform copies (B09) identical | `XmlDsigFilterTransformTests.LoadInnerXml_PrefixDeclaredOnAncestor_IsInScope` |

## Fixed

The "Bug" column describes the bug as it was; the regression test is a regular `[Fact]`.

| Id | Where | Bug | Test |
|---|---|---|---|
| B01 | Library: `XadesSignature.GetPublicKeys` | A signature with a bare `RSAKeyValue` (no certificate) verifies as valid; the certificate is null | `NegativeTests.CheckSignature_BareRsaKeyValueInsteadOfCertificate_IsInvalid` |
| B02 | Library: `XadesSignatureProperties` | The XAdES `SigningCertificate` digest is never checked against the KeyInfo certificate. A re-issued certificate with the same key can be substituted | `NegativeTests.CheckSignature_KeyInfoReplacedByOtherCertificateWithSameKey_IsInvalid`, `XadesCertificateReferenceTests` |
| B03 | App: `MainWindow.UpdateViewState` | No revocation check. The chain is validated at the current time, not the signing time, and there's no timestamp | `CertificateValidationTests` |
| B04 | Library: `XadesFile.CheckDigest` | Without a resolver, any URI named in the signature is opened (`WebClient`: local files, network shares, HTTP) | `NegativeTests.CheckSignature_WithoutResolver_DoesNotOpenReferencedUris` |
| B05 | App: `MainWindow` constructor, `Sign_Click` | Policies are fetched over `http://` and hashed at signing time (not pinned); this blocks the UI thread and crashes when offline. The library also downloaded the policy identifier named in a signature (`CheckDigest()` without an argument) | `PolicyPinningTests` |
| B06 | Library: `XadesSignatureProperties` | `SigningTime` is written without a timezone (`ToString("s")`) and parsed with culture-dependent `DateTime.TryParse` | `RoundTripTests.CreateSignature_SigningTime_IsLocalTimeWithoutTimezone`, `RobustnessTests` |
| B07 | App: `SignedFileSet` | `File.OpenWrite` doesn't truncate an existing file; zip entry names are used as paths without checks (zip slip) | `RobustnessTests` (`ValidateName_*`, `SignedSet*`) |
| B08a | Library: `XadesFile` constructor | The `digestMethod` argument is ignored (always SHA-256) | `RoundTripTests.XadesFile_DigestMethodArgument_IsUsed` |
| B08b | Library: `XadesSignature(Stream)`, `XadesFile.ParseProperties` | A SignedProperties-type reference with an empty URI crashes the parser (`Uri[0]`); ids from the signature are put into XPath expressions, so a quote breaks parsing | `NegativeTests.Parse_SignedPropertiesReferenceWithEmptyUri_DoesNotThrow`, `RobustnessTests.Parse_SignedPropertiesReferenceWithQuoteInUri_DoesNotThrow` |
| B08c | Library: `XmlDsigFilterTransform` | The XPath is read with `InnerXml`, so an expression containing `<` arrives escaped (`&lt;`) and fails | `XmlDsigFilterTransformTests.LoadInnerXml_XPathWithLessThan_IsEvaluated` |
| B08d | Library: `XadesSignature(Stream)` | Signature files are parsed with DTD processing allowed | `NegativeTests.Parse_SignatureWithDtd_IsRejected` |
| B08e | Library, app | Streams and zip handles are never disposed; empty `catch` blocks | `RobustnessTests` (`CreateSignature_DisposesDocumentStreams`, `OpenRead_*`, `FileEntry_*`) |
| B09 | Library + app | `Transform`/`TransformChain` objects are stateful. Sharing one parsed transform set or policy between threads gives wrong digests without an error | `ThreadSafetyTests`, `RobustnessTests.ComputeDigest_SharedChainInParallel_IsCorrect` |
| B10 | Library: `XmlDsigFilterTransform.GetInnerXml` | A filter transform with more than one XPath element can't be serialized ("This document already has a 'DocumentElement' node"), so no signature can be created with it | `XmlDsigFilterTransformTests.GetXml_ThenLoadInnerXml_MultipleXPaths_GivesSameOutput` |

### Behaviour now

| Id | Behaviour |
|---|---|
| B01 | Only keys from certificates in `KeyInfo` are tried. A bare `RSAKeyValue`/`DSAKeyValue` never verifies `SignedInfo`. |
| B02 | The `SigningCertificate` entries are parsed (`XadesSignatureProperties.SigningCertificates`). The signer certificate must match one of them by digest and serial number; otherwise `CheckSignature` returns false and no certificate, and `ValidSigningCertificate` is false. The issuer name is not compared as a string (formats differ between implementations; the digest covers it). |
| B03 | Checking moved to `SBRAssurance/Verification` (`SignatureVerifier`, `CertificateValidator`) and runs on a background thread. The signing certificate is validated with online revocation checking (CRL/OCSP, root excluded); intermediates from `KeyInfo` are used for chain building, never as trust anchors. Status: valid, invalid, revoked, or revocation unknown (shown without a check mark, with the reason). The chain is still validated at the current time, on purpose: without a trusted timestamp the signing time is only the signer's claim (ETSI EN 319 102-1). Validation at the signing time needs a timestamp (XAdES B-T and up), which is part of the B-LTA work. Custom trust anchors are supported (`TrustedRoots`) for private roots such as PKIoverheid G4: the chain must then end at exactly one of those roots. The app still uses the system trust store. |
| B04 | Without a resolver, `CheckSignature` doesn't open any URI from the signature; every referenced file is reported invalid. `CreateSignature` without a resolver (or with one that returns no stream) throws. The app always passes its own resolver, which only opens files the user loaded. |
| B05 | Policies ship with the app (`SBRAssurance/Policies/`) and Settings.xml pins their digest (`<SignaturePolicy file="…" digest="…">official URL</SignaturePolicy>`). `SignPolicy.Load` rejects a missing, unreadable or changed file; the app leaves that policy out, reports it, and keeps running. Signing uses the pinned digest; checking compares the signature's `SigPolicyHash` with it, computed with the policy's own transforms (never those named in the signature). Nothing is downloaded: the library's `UpdateHash(string)` and `CheckDigest(string)` are removed, `CreateSignature` throws if no policy digest is set, and `Uri.OpenRead` only opens local files. |
| B06 | Parsing uses `XmlConvert` (culture-independent): with a timezone the result is UTC, without one Unspecified. **Writing is unchanged:** local time without a timezone, as filed signatures carry it and as the receiving parties are known to accept. A UTC value is converted to local time first. The golden signatures are byte-identical to those of version 1.1.1. |
| B07 | Output names are checked (`SignedFileSet.ValidateName`): no absolute paths, drives, empty, `.` or `..` segments; in folder mode the target must stay inside the folder (subfolders are created). Existing files are replaced completely (`File.Create`). |
| B08a | The digest algorithm passed to `XadesFile` is used; null means SHA-256. |
| B08b | Empty reference URIs are skipped; ids from the signature are compared in code, not put into XPath expressions. |
| B08c | The XPath is read and written as text (`InnerText`). |
| B08d | Signature files are parsed without DTD processing and without a resolver; a DTD throws `XmlException`. Settings and policy files likewise; file type detection skips DTDs. |
| B08e | Document streams are disposed after signing and after checking; `Uri.OpenRead` copies a zip entry and closes the archive; `FileEntry` closes the file it opened. The empty `catch` in `FileEntry` and the catch-all in `XadesFile.CheckDigest` now catch specific exceptions. |
| B09 | Every digest calculation runs on a copy of the transform chain (`XmlDsigTransforms.Clone`): when signing (`XadesFile.GetReference`) and in `XadesUtils.CalculateHash`. Shared transform sets and policies are only read. |
| B10 | The XPath elements are collected under a container element. |

# Architecture

This document explains how the library creates and checks SBR Assurance signatures, and why parts of it work around .NET. It is meant for developers who maintain the library or want to understand a verification result in detail.

## Projects

| Project | Purpose | Depends on |
|---|---|---|
| `OpenSBR/Xades` (`OpenSBR.Xades`) | XAdES signatures on top of XMLDSig (`System.Security.Cryptography.Xml`). Knows nothing about SBR, settings or files on disk. | `System.Security` (.NET Framework) |
| `SBRAssurance` | WPF desktop tool for signing and checking. Its `Settings`, `Model` and `Verification` folders hold the parts without user interface: settings, pinned signature policies, transform sets, certificate validation and `SignatureVerifier`. | `OpenSBR.Xades` |
| `tests/OpenSBR.Xades.Tests` | Unit, golden-file, negative, robustness and thread-safety tests for the library and the tool's classes without user interface. | both |
| `tools/TestCertificateGenerator` | Generates the test-only certificate hierarchy in `tests/TestCertificates`. | none |

## What an SBR Assurance signature is

An SBR Assurance signature is a detached XAdES signature (ETSI TS 101 903 v1.3.2), stored in its own file (`signature.xml`) next to the documents it covers. The documents are not changed.

```
ds:Signature Id="signature-root"
├─ ds:SignedInfo                    signed by the private key
│  ├─ ds:Reference URI="#signed-properties" Type="http://uri.etsi.org/01903#SignedProperties"
│  └─ ds:Reference URI="report.xbrl"           one per document, each with its own transforms and digest
├─ ds:SignatureValue
├─ ds:KeyInfo                       signer certificate (not signed itself)
└─ ds:Object
   └─ xades:QualifyingProperties Target="#signature-root"
      └─ xades:SignedProperties Id="signed-properties"
         ├─ SignedSignatureProperties: SigningTime, SigningCertificate (digest + issuer/serial), SignaturePolicyIdentifier (id + digest)
         └─ SignedDataObjectProperties: DataObjectFormat and CommitmentTypeIndication per document
```

The `Type` value of the SignedProperties reference is the one TS 101 903 v1.3.2 clause 6.3.1 mandates. Versions 1.1.1 and 1.2.2 used a versioned value (for example `.../01903/v1.1.1#SignedProperties`); 1.3.2 and later use the version-independent value above.

Because KeyInfo isn't signed, the signer certificate is bound to the signature through the signed `SigningCertificate` property: the certificate that verifies `SignedInfo` must also match that property by digest and serial number.

## Signing

`XadesSignature.CreateSignature(certificate, resolver)`:

1. Builds `QualifyingProperties` with the signing time, the signer certificate reference, the policy identifier and digest (supplied by the caller; the library never downloads a policy), and a `DataObjectFormat` and `CommitmentTypeIndication` per file.
2. Adds a reference to `SignedProperties` (C14N with comments, SHA-256).
3. Adds a reference per file. The resolver opens each file; the transform chain of the file (from its transform set) is applied to a copy of the chain, and the digest is computed.
4. Signs `SignedInfo` with the certificate's RSA key (`SignedXml.ComputeSignature`) and returns the signature document as a stream.

## Checking

`new XadesSignature(stream)` parses the signature (no DTD, no resolver, whitespace preserved). `CheckSignature(out certificate, resolver)` then sets four results:

| Result | Meaning |
|---|---|
| `ValidSignedInfo` | A certificate in KeyInfo verifies the signature over `SignedInfo`. Bare `RSAKeyValue` clauses are ignored. |
| `ValidSigningCertificate` | That certificate matches the signed `SigningCertificate` property. |
| per file `IsValid` | The resolver opened the file and its digest after the transforms matches the reference. Without a resolver, every file is invalid. |
| `ValidSignedProperties` | The digest of `SignedProperties` matches its reference. |

The library stops there. `SignatureVerifier` in the desktop tool adds the checks that need configuration: the policy digest is compared with a pinned policy from `Settings.xml`, and the signer certificate is validated with `CertificateValidator` (chain, validity period, revocation). See [sbr-signatures.md](sbr-signatures.md) for what is and isn't checked.

## Transform registration

The library registers two transform types with `CryptoConfig.AddAlgorithm` in the static constructor of `XadesSignature`:

| URI | Type | Why |
|---|---|---|
| `http://www.w3.org/2002/06/xmldsig-filter2` | `XmlDsigFilterTransform` | .NET has no XPath Filter 2.0 transform. |
| `http://www.w3.org/TR/1999/REC-xpath-19991116` | `XmlDsigXPathTransformFix` | Replaces the .NET XPath transform to fix the `xml:*` attribute defect below. |

The registration is process-wide: other code in the same process that uses `SignedXml` with these URIs gets these types too. Call `XadesSignature.Init()` before parsing transforms if no `XadesSignature` has been created yet.

`XmlDsigTransforms.Create(uri)` creates transforms explicitly instead of through `CryptoConfig` (see the defects table), and `XmlDsigTransforms.Clone(chain)` gives every digest calculation its own copy of a transform chain, because transform objects keep state between `LoadInput` and `GetOutput`.

## .NET defects and how the library handles them

| Defect | Effect without a workaround | Workaround | Covered by | Status |
|---|---|---|---|---|
| Node-set C14N copies `xml:lang`/`xml:space` from omitted ancestors to every element of the selection, not only to the top-level ones. Present in .NET Framework 4.8 and in current .NET. | Wrong digests for filter or XPath transforms on documents with `xml:lang` (XBRL labels, for example). | `XmlDsigWorkaround.FixDocument` moves the attributes to the top-level selected elements and removes them from omitted ones, on the copy that is being digested. | `XmlDsigFilterTransformTests.FrameworkXPathTransform_WithoutWorkaround_PropagatesXmlLangToDescendants` shows the defect; the filter tests and golden files cover the fix. | Worked around |
| No XPath Filter 2.0 (`xmldsig-filter2`). | Filter transform sets can't be created or checked. | `XmlDsigFilterTransform`, limited to XPath 1.0 expressions. | `XmlDsigFilterTransformTests`, golden files | Implemented; B11 open (namespace context, see [KNOWN-BUGS](../tests/KNOWN-BUGS.md)) |
| `CryptoConfig.CreateFromName` depends on the runtime's name mappings; not every runtime resolves the C14N URIs. | Transform sets would silently lose their C14N transform. | `XmlDsigTransforms.Create` maps the standard URIs explicitly. | `SettingsTests` | Worked around |
| `TransformChain.TransformToOctetStream` is internal, and internal members can change with any framework update. | No public way to run a chain on detached content. | `XadesUtils.TransformToOctetStream` reimplements it with public API. | golden files | Worked around |
| On .NET Framework, `Transform.GetDigestedOutput` gives wrong digests for comments or processing instructions outside the root element. | Wrong document digests. | The library doesn't use `GetDigestedOutput`. | golden and negative tests | Avoided |
| Node-set C14N looks up every node of the document in the selection with a linear scan. | Canonicalization time grows quadratically with document size for filter transform sets: hours for documents of tens of megabytes. "Generic XML" (whole document) isn't affected. | When the filtered node-set keeps the parent of every node it contains (subtract filters), `XmlDsigFilterTransform` returns a copy of the document without the other nodes (`XmlDsigPrunedDocument`); C14N of a whole document is linear and gives the same octets. | `XmlDsigPrunedDocumentTests`: both paths compared octet for octet on fixed and generated documents and filters | Worked around for subtract filters (issue #3); open for filters that leave out the root element, such as the intersect set |
| Node-set C14N writes the `xml:*` attributes of an element in the node-set even when a filter removed the attribute itself. | A filter can't remove `xml:lang` or `xml:space` from an element it keeps. | None: signatures depend on this output. The pruned copy keeps these attributes too. | `XmlDsigPrunedDocumentTests` | Replicated |

## Reflection

The library reaches into `System.Security.Cryptography.Xml` internals at four points. A change to these internals in a future .NET version breaks them at run time (a `NullReferenceException` or wrong results), not at compile time; the tests cover each one.

| Member | Used by | Why |
|---|---|---|
| `SignedXml.CheckSignedInfo(AsymmetricAlgorithm)` | `XadesSignature.CheckSignature` | Verifies `SignedInfo` with a given key without resolving the detached references (the public `CheckSignature` would try to open them). |
| `TransformChain.LoadXml` / `GetXml` | `XadesSignatureProperties`, `SignPolicy` | Read and write the policy transform chain. |
| `XmlDsigXPathTransform._document`, `_xpathexpr`, `_nsm` | `XmlDsigFilterTransform`, `XmlDsigXPathTransformFix` | Access the input document and the expression of the inherited XPath transform. |

## Security choices

- Signature, settings and policy files are parsed without DTD processing and without a resolver. Documents that are signed may contain an internal DTD; it is parsed without a resolver and with a limit on entity expansion.
- The library never opens a URI from a signature: the caller's resolver decides what a document name means. The desktop tool's resolver only opens the files it has listed.
- Policies are never downloaded. `Settings.xml` pins the digest of the local copy.
- KeyInfo certificates are candidates for chain building, never trust anchors.

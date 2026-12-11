# SBR Assurance signatures explained

For accountants, auditors and reporting staff who sign or receive annual reports with an SBR Assurance signature. No programming knowledge needed.

## What the signature does

An auditor or accountant signs an annual report and the auditor's report with their PKIoverheid certificate. The signature is a separate file (`signature.xml`) next to the documents; the documents themselves are not changed. Anyone can later check that:

- the documents are exactly the ones that were signed;
- the signature was made with the certificate shown;
- that certificate was issued by a trusted authority and has not been revoked;
- the signer signed under the SBR signature policy, with a stated purpose per document.

The signature format is XAdES, a European standard for electronic signatures on XML documents. The SBR signature policy sets the rules for using it in Standard Business Reporting.

## The SBR signature policy

The tool supports SBR signature policy 2.0 (`urn:sbr:signature-policy:xml:2.0`, issued by the SBR Programme, valid from 1 November 2017). A copy ships with the tool in the `Policies` folder. The tool never downloads the policy: it checks the local copy against a fixed fingerprint in `Settings.xml`, so a changed policy file is noticed.

The policy requires, among other things:

- a signing certificate whose revocation status is checked;
- RSA keys of at least 2048 bits, with SHA-256 or SHA-512;
- for every document, a description of its format and a commitment type (see below).

## Commitment types

For each document the signer states why they sign it. The policy defines three commitment types:

| Commitment type | Meaning | Typical document |
|---|---|---|
| Proof of intent of practitioner to express an opinion (`…:proof-of-intent-of-practitioner-to-express-an-opinion`) | The signer issues this report, compiled it themselves and issues it voluntarily. | The auditor's report or compilation report |
| Proof of intent of practitioner to add a copy of the opinion (`…:proof-of-intent-of-practitioner-to-add-a-copy-of-the-opinion`) | The document is a copy of a report the signer issued. | A copy of the auditor's report, for example in another format |
| Proof of integrity of the object for which the practitioner expresses an opinion (`…:proof-of-integrity-of-the-object-for-which-the-practitioner-expresses-an-opinion`) | The signer fixes the content of the document their report is about. | The annual report (XBRL instance) |

## Transform sets: what exactly is signed

Before a document is signed, it can be prepared with a *transform set*. The transform set decides which changes after signing break the signature.

| Transform set | What is signed | Changes allowed after signing |
|---|---|---|
| **Generic XML** (default for XBRL instances, linkbases, schemas and other XML) | The whole document, in a standard (canonical) form that ignores differences such as attribute order and the type of quotes. Comments are included. | None that change content, comments or whitespace. |
| **Remove DocumentAdoption and e-mail (subtract, remove whitespace)** | The XBRL instance without the elements `DocumentAdoptionStatus`, `DocumentAdoptionDate`, `EmailAddressContact` and `EmailAddressFull`, and without whitespace-only text. | Those four elements, and indentation and line breaks. |
| **Remove DocumentAdoption and e-mail (intersect)** | Only the facts and other elements directly under the root of the XBRL instance, except `DocumentAdoptionStatus`, `DocumentAdoptionDate` and `EmailAddressContact`; plus comments outside those elements. | Those three elements (`EmailAddressFull` stays signed); also the attributes of the root element `xbrli:xbrl` itself, and whitespace between the top-level elements. |

The two "Remove DocumentAdoption" sets exist because the adoption status and date of the financial statements are often only known after the auditor signs (adoption by the general meeting). With these sets the company can fill them in without invalidating the signature.

Choose **Generic XML** unless the adoption data must still change after signing. It is the strictest set. If the adoption data must stay changeable, prefer the subtract set: the intersect set is slow for very large documents (tens of megabytes and more), see the README.

## What a check verifies

When the desktop tool checks a signed package, it verifies:

| Check | Fails when |
|---|---|
| Signature | The signature file was changed, or was not made with the private key of the certificate it contains. |
| Signing certificate | The certificate in the signature is not the one named in the signed properties. |
| Each document | The document is missing or changed (after the transforms of its transform set). |
| Signature policy | The signature names a policy the tool doesn't know, or the policy fingerprint differs. |
| Certificate chain | The certificate does not lead to a trusted root, has expired, or is not yet valid. |
| Revocation | The certificate or an intermediate certificate is revoked. If revocation can't be checked (offline, no response), the result is "unknown", not "valid". |


## What a check does not verify

- **The signing time.** The time in the signature is what the signer's computer said. It is not proven, because the signature contains no trusted timestamp. The certificate is therefore checked at the moment of checking, not at the signing time: a signature made with a certificate that has since expired is reported as invalid.
- **Whether the commitment types fit the documents.** The tool shows them; whether "proof of integrity" is the right choice for a document is up to the reader.
- **The signer's role.** The tool does not check that the signer is a registered auditor or accountant, or that the certificate is a PKIoverheid certificate for document signing. It checks that the certificate is trusted by Windows.
- **The content.** A valid signature says nothing about whether the XBRL instance is correct or complete, or whether it passes the filing rules of the receiving party.
- **The policy's algorithm rules.** Key length and algorithm are not checked against the policy when checking. Signatures made with the tool always use RSA with SHA-256.

## PKIoverheid G3 and G4

PKIoverheid certificates under the G3 root (*Staat der Nederlanden Root CA - G3*) are in the Windows trust store, so the tool validates them without extra configuration.

G3 ends no later than November 2028. G4 certificates are issued under a PKIoverheid root that is not in the Windows trust store by default, so this version of the tool reports them as untrusted unless that root has been added to the Windows trust store. G4 support is planned for the next version of the tool (see [Versions](../README.md#versions)).

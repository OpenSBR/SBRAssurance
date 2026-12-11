# Security policy

SBR Assurance signatures are used for filings with Dutch government bodies. A flaw that makes a changed document or a false signature look valid matters to everyone who relies on them, so please report it privately.

## Supported versions

| Version | Repository | Security fixes |
|---|---|---|
| 1.3 and later (.NET Framework 4.8) | SBRAssurance (this repository) | Yes |
| 1.2.1 and older | SBRAssurance | No: update to the latest version |

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then **Report a vulnerability**. Don't open a public issue.

Please include:

- the affected version and component (library or desktop tool);
- what an attacker can achieve, for example "a modified document is reported as valid";
- the steps or a test that shows the problem. Build test signatures with the test certificates in `tests/TestCertificates`; never send real certificates, real signed packages or documents of a real company.

SBR Assurance is an unpaid open source project: every report gets a response, on a best-effort basis and without a fixed response time. Once a fix is available, the report is published as a security advisory, with credit to the reporter if they want it.

## In scope

- A signature, document or signed property that is changed but still reported as valid.
- A certificate that is reported as valid while it isn't trusted, has expired or is revoked.
- Reading or writing files outside the package or output folder, or network access triggered by a signature or package.
- Parsing problems that let a signature file or document exhaust memory or CPU in a way that a normal annual report can't.

## Out of scope

- The known limitations described in [docs/sbr-signatures.md](docs/sbr-signatures.md#what-a-check-does-not-verify), such as the unproven signing time.
- The test certificates in `tests/TestCertificates`: their private keys are public on purpose.
- Slow canonicalization of very large documents with filter transform sets (a known issue).

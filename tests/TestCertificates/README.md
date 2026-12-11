# Test certificates — TEST ONLY

> **Warning:** the private keys of every certificate in this folder are published in this repository.
> Never install `root-ca-g1.cer` in a Trusted Root store on a machine used for real signing, and never use these certificates to sign real documents.

All `.pfx` files use the password `OpenSBR-test-only`. The files are PKCS#12, PBES2 with AES-256/SHA-256. They load on .NET Framework 4.6.2 (Windows 10 1709 or later).

## Hierarchy

```
OpenSBR TEST Root CA - G1                 RSA 4096, 2015-2055, pathLen 1
└─ OpenSBR TEST Issuing CA - G1           RSA 3072, 2015-2050, pathLen 0
   ├─ Test Signer A                       RSA 2048, nonRepudiation, no EKU (G3-style)          main signing certificate
   ├─ Test Signer A Reissued              .cer only: SAME KEY as Signer A, other subject        certificate substitution test (B02)
   ├─ Test Signer B                       RSA 2048, nonRepudiation, EKU documentSigning (G4-style)
   │                                      serial 00F1E2...: leading zero + high bit (X509SerialNumber edge case)
   ├─ Test Signer No NonRepudiation       RSA 2048, digitalSignature, EKU clientAuth           excluded by the default certificate filter
   ├─ Test Signer Expired                 RSA 2048, nonRepudiation, valid 2020-01-01..2021-01-01
   └─ Test Signer ECDSA                   ECDSA P-256, nonRepudiation                          library currently signs with RSA only
```

All certificates are signed with RSA PKCS#1 v1.5 / SHA-256. A G4-style chain signed with RSASSA-PSS will be added during the PKIoverheid G4 work.

Serial numbers, validity dates and SHA-256 thumbprints are listed in [certificates.generated.md](certificates.generated.md).

## Why the certificates are committed instead of generated per test run

The baseline ("golden file") tests compare `signature.xml` byte for byte. RSA PKCS#1 v1.5 signatures are deterministic, so with a fixed key, fixed input files and a fixed signing time, the output is byte-identical. A newly generated key would change every golden file.

## Regenerating

```
dotnet run --project tools/TestCertificateGenerator -- tests/TestCertificates --force
```

Regenerating creates new keys, so every golden signature file has to be re-approved afterwards. Only do this when the certificate set itself has to change.

## Manual testing with the WPF app (optional)

The app lists only certificates in the CurrentUser\My store, and its chain check uses the Windows trust store. For a manual test on a **dedicated test machine or VM**:

1. Import `test-signer-a.pfx` into *Current User → Personal*.
2. Import `issuing-ca-g1.cer` into *Current User → Intermediate Certification Authorities*.
3. Import `root-ca-g1.cer` into *Current User → Trusted Root Certification Authorities*.

Remove the root again afterwards. Automated tests don't use the certificate store.

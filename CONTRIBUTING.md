# Contributing

This repository is the .NET Framework version of SBR Assurance. It receives security and compatibility fixes; new functionality goes to the next version (see [Versions](README.md#versions)). Bug reports, fixes, tests and documentation are welcome. Report security problems privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Requirements

- Windows with .NET Framework 4.8 (Developer Pack)
- Visual Studio 2022 or later with the .NET desktop development workload, or its MSBuild. The library and the desktop tool use the classic project format; `dotnet build` can't compile the desktop tool's XAML.
- The .NET SDK, for the test project

## Build and test

Open `SBRAssurance.sln` in Visual Studio, or from a Developer Command Prompt:

```
msbuild SBRAssurance.sln -restore -p:Configuration=Release
dotnet test tests/OpenSBR.Xades.Tests
```

The tests change nothing on the machine: they don't install certificates, and they validate certificate chains against the test root given explicitly. The test certificates have no revocation URLs, so no network access is needed.

## Test layout

| Folder | Contents |
|---|---|
| `tests/OpenSBR.Xades.Tests` | All tests, one project. It compiles the desktop tool's classes without user interface (settings, policies, verification) from their source files. |
| `tests/OpenSBR.Xades.Tests/Golden` | Golden signatures (`*.signature.xml`) and readable summaries (`*.summary.txt`). |
| `tests/TestData` | Documents and policies the tests sign and check. |
| `tests/TestCertificates` | Test-only certificate hierarchy with private keys; see its [README](tests/TestCertificates/README.md). |
| `tests/KNOWN-BUGS.md` | Bugs found in the code review, with the tests that cover them. |

### Golden files

The golden-file tests sign fixed documents with a fixed test key and a fixed signing time, and compare the result byte for byte with the files in `Golden`. RSA PKCS#1 v1.5 signatures are deterministic, so any difference means the signature format changed.

Signatures written by this version must stay accepted by the receiving parties, so a golden file should not change in this repository. If a change is unavoidable, regenerate the files, review the diff and explain it in the pull request:

```
set OPENSBR_UPDATE_GOLDEN=1           (PowerShell: $env:OPENSBR_UPDATE_GOLDEN=1)
dotnet test tests/OpenSBR.Xades.Tests
git diff tests/OpenSBR.Xades.Tests/Golden
```

### Known-bug tests

A test marked `[KnownBugFact("Bnn")]` describes the correct behaviour for an open bug in `tests/KNOWN-BUGS.md`. These tests are skipped by default, so the build stays green. Set `OPENSBR_RUN_KNOWN_BUGS=1` to run them.

When you fix a bug, change its test to a normal `[Fact]` and move the bug to the "Fixed" section of `KNOWN-BUGS.md`.

### Test certificates

Never use the test certificates for anything but tests, and never install the test root in a trusted store on a machine used for real signing: the private keys are public. Never commit a real certificate, a real signed package or a document of a real company.

## Code

- Follow the style of the surrounding code. Use explicit types instead of `var`.
- Catch specific exceptions; no empty `catch` blocks.
- New public members get XML documentation comments; the library build reports missing ones as warnings.
- Every change to signing or checking needs a test, and a negative test where a check could be bypassed.
- The library must stay free of user interface code, settings and file system access: the caller supplies streams through the resolver.
- A new source file in the desktop tool must be added to `SBRAssurance.csproj` (classic project format), and to the test project if the tests use it.
- Avoid new reflection on `System.Security.Cryptography.Xml` internals. If there is no other way, document it in [docs/architecture.md](docs/architecture.md#reflection) and cover it with a test.

## Pull requests

- One topic per pull request.
- A Release build without warnings and all tests green.
- Update [CHANGELOG.md](CHANGELOG.md) under "Unreleased", and the documentation in `docs` if behaviour changes.

## Releases

1. Set `AssemblyVersion` and `AssemblyFileVersion` in `OpenSBR/Xades/Properties/AssemblyInfo.cs` and `SBRAssurance/Properties/AssemblyInfo.cs`.
2. Move the "Unreleased" entries in `CHANGELOG.md` to the new version, and update the version line at the top of the README.
3. Check that the golden files are unchanged.
4. Build Release with MSBuild and test the desktop tool with a real signed package.

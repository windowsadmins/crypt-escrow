# Development

## Prerequisites

| | |
|---|---|
| .NET SDK | 10.0.x |
| OS | Windows (the project targets `net10.0-windows` and the tests touch the registry and the certificate store) |
| Optional | Windows SDK `signtool.exe` for code signing |
| Optional | A code-signing certificate in the Windows certificate store |

Publishing the app needs `makepri.exe` from the Windows SDK, and building the MSI
needs `cimipkg.exe` in `tools\` or on `PATH`. The build restores everything else
from NuGet.

## Repo layout

```text
src/CryptEscrow/                 the CLI, checkin.exe
  Program.cs                     logger setup, command tree, exit code
  ExitCodes.cs                   the nine exit code constants
  Commands/
    EscrowCommand.cs
    RotateCommand.cs
    VerifyCommand.cs
    ConfigCommand.cs
    RegisterTaskCommand.cs
  Services/
    BitLockerService.cs          protector enumeration, creation, removal
    DeviceInfoService.cs         serial, username, machine name
    CryptServerClient.cs         HTTP, auth, retries, response models
    CredentialManager.cs         CredReadW wrapper
    DataDirectoryGuard.cs        data folder lockdown
    LevelNameEnricher.cs         padded level names for the file log
    EventJsonFormatter.cs        one JSON object per line for events.jsonl

src/CryptEscrow.Core/            shared by the CLI and the app
  ConfigService.cs               setting precedence + state files
  SecretStore.cs                 protected API key store
  TrustedFile.cs                 file trust rules
  LogLayout.cs                   log paths
  Gui/                           settings catalogue and other app logic

src/CryptEscrow.App/             Managed Encryption Escrow (WinUI 3)

tests/CryptEscrow.Tests/         xUnit suite
build/app/Publish-App.ps1        publishes the app and builds resources.pri
build/nupkg/                     nuspec per architecture
build/pkg/                       package inputs, including pre/postinstall and uninstall
resources/                       ADMX/ADML policy template
scripts/preinstall.ps1           standalone preinstall script
deploy/                          example package manifests
examples/config.example.yaml     commented config template
docs/                            Intune CSP/OMA-URI guide
build.ps1                        local build and packaging driver
.github/workflows/               ci.yml, release.yml
```

## Dependencies

| Package | Why |
|---|---|
| `System.CommandLine` (2.0.0-beta4) | Command tree, options, aliases |
| `YamlDotNet` 18.1.2 | Config file, underscored naming convention |
| `Serilog` 4.2.0 + Console and File sinks 6.0.0 | Logging |

No HTTP library beyond `HttpClient`, no WMI managed dependency — WMI/CIM access is
via a child `powershell.exe` because the trimmed single-file publish cannot carry
`System.Management` reliably.

## Project properties that matter

```text
TargetFramework       net10.0-windows
RuntimeIdentifiers    win-x64;win-arm64
PublishSingleFile     true
SelfContained         true
PublishTrimmed        true
TrimMode              partial
AssemblyName          checkin
```

`AssemblyName` is why the output is `checkin.exe` while the project is
`CryptEscrow`. `IL2026` and `IL2104` are suppressed — trim warnings from
reflection-based paths that are handled by the JSON source generator
(`CryptJsonContext`) and by keeping YAML models simple.

`InternalsVisibleTo` grants `CryptEscrow.Tests` access to the internal test seams, and
`CryptEscrow.Core` grants the CLI and the app access too.

## Build

Restore and build the solution:

```powershell
dotnet restore CryptEscrow.sln
```

```powershell
dotnet build CryptEscrow.sln --configuration Release
```

Publish a single-file binary by hand:

```powershell
dotnet publish src/CryptEscrow/CryptEscrow.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true -p:TrimMode=partial
```

The output lands at
`src/CryptEscrow/bin/Release/net10.0-windows/win-x64/publish/checkin.exe`.

## `build.ps1`

The local driver. With no switches it runs a full build plus MSI, nupkg and pkg
packaging.

| Parameter | Effect |
|---|---|
| `-Build` | Compile and publish only |
| `-Package` | Build plus all package formats |
| `-Msi` | MSI only |
| `-Nupkg` | NuGet package only |
| `-Pkg` | Management-system package only |
| `-Deploy` | Build, package and emit deployment manifests; requires `-CryptServer` |
| `-CryptServer <url>` | Server URL baked into the generated deployment manifests |
| `-Sign` | Force signing; fails if no certificate is found |
| `-NoSign` | Skip signing entirely |
| `-CertificateName <cn>` | Select the signing certificate by common name |
| `-Thumbprint <hex>` | Select the signing certificate by thumbprint |
| `-Configuration <cfg>` | `Release` (default) or `Debug` |
| `-Runtime <rids>` | Defaults to `win-x64, win-arm64` |

```powershell
.\build.ps1 -NoSign -Runtime win-x64
```

```powershell
.\build.ps1 -Sign -Thumbprint <your certificate thumbprint>
```

Nothing about signing is hardcoded — this is a public repo, so certificates are
discovered from the local certificate store or named explicitly. `signtool.exe` is
located automatically; `SIGNTOOL_PATH` is used when signtool is not on `PATH`. Multiple timestamp
servers are tried in turn.

## Tests

```powershell
dotnet test CryptEscrow.sln --configuration Release
```

The suite is xUnit, runs in about a second, and needs no administrator rights or
network access. Coverage areas:

| Test file | What it pins down |
|---|---|
| `Services/ConfigServiceTests.cs` | Setting resolution |
| `Services/SettingsPrecedenceTests.cs` | Policy → machine settings → environment → YAML |
| `Services/SecretStoreTests.cs` | The protected store and migration |
| `Services/TrustedFileTests.cs`, `Services/DataDirectoryGuardTests.cs` | File trust rules and the folder lockdown |
| `Gui/` | The app's logic and the ADMX template |
| `Services/CryptServerClientTests.cs` | HTTP behaviour via an injected mock handler: payload fields, headers, status handling |
| `Services/GetClientCertificateTests.cs` | mTLS strategy ordering and short-circuits |
| `Services/CredentialManagerTests.cs` | Credential Manager read round-trip |
| `Services/RegistryValueConversionTests.cs` | `REG_SZ` / `REG_DWORD` / `REG_QWORD` conversion |
| `LoggingConfigurationTests.cs` | Day-directory path resolution, retention sweep, level parsing, verbose interaction |

Fixtures under `tests/CryptEscrow.Tests/Fixtures/` provide a temp config file, a
temp `HKCU` registry key, an environment snapshot that restores variables after each
test, a self-signed certificate factory, a transient certificate-store entry, and a
Credential Manager writer.

The production seams the tests use — `ConfigService.ConfigPathOverride`,
`ConfigService.PolicyReaderOverride` and its settings and file-trust counterparts,
`SecretStore.LocationsOverride`, the internal `CryptServerClient` constructor taking
an `HttpMessageHandler`, and `internal GetClientCertificate` — all default to
null/no-op and have no production effect. Keep it that way: add a seam rather than
loosening real behaviour to make something testable.

## CI

`.github/workflows/ci.yml`, on pull requests and pushes to `main`.

| | |
|---|---|
| Runner | `windows-latest` |
| Timeout | 30 minutes |
| Concurrency | One run per ref, in-progress cancelled |
| Permissions | `contents: read` |
| Steps | checkout → setup .NET 10 → restore NuGet cache → `dotnet restore` → `dotnet build -c Release` → `dotnet test -c Release` with a `.trx` logger → upload test results |

Tests gate the merge. A red CI is a red PR.

## Releases

`.github/workflows/release.yml`, triggered by pushing a tag matching `v*`. There is
no manual dispatch and no release job on `main` — the tag is the trigger.

Version is derived from the tag by stripping the leading `v`. Tags are
`vYYYY.MM.DD.HHMM`, and the workflow rejects a version below `2026.9.3.2134`.

The job, on `windows-latest` with a 90-minute timeout and `contents: write`:

1. Checkout, setup .NET 10, restore the NuGet cache.
2. Derive the version from `github.ref_name`.
3. `dotnet restore`.
4. For each of `win-x64` and `win-arm64`: publish self-contained, single-file,
   trimmed, with `-p:Version=<version>`, copy `checkin.exe` to `dist/<arch>/`, and
   publish the app to `dist/<arch>/app` with `build/app/Publish-App.ps1`.
5. Download `cimipkg` from the `windowsadmins/cimian-pkg` releases (zip first, bare
   exe as a fallback) — this is the packaging tool.
6. For each architecture: stage `payload/` and `scripts/`, substitute `{{VERSION}}`,
   `{{ARCHITECTURE}}` and `${PACKAGE_ID_PREFIX}` into `build/pkg/build-info.yaml`
   and the preinstall, postinstall and uninstall scripts, run `cimipkg` to produce an MSI, and move it to
   `release/Crypt-<arch>-<version>.msi`.
7. Run `cimipkg --nupkg` over the same staging to produce
   `release/Crypt-<arch>-<version>.nupkg`.
8. Zip each install folder to `release/checkin-<arch>.zip`, and `resources/` to
   `release/Crypt-PolicyTemplates.zip`.
9. Create the GitHub release with `gh release create`, uploading everything in
   `release/`, with notes assembled from a build-info block, GitHub's
   auto-generated notes, and a signing block.

Cutting a release is therefore:

```powershell
git tag vYYYY.MM.DD.HHMM
```

```powershell
git push origin vYYYY.MM.DD.HHMM
```

The `${PACKAGE_ID_PREFIX}` substitution comes from `.env.example` in the repo
(`com.github.windowsadmins`); the release workflow hardcodes the same value. An
unset prefix deliberately leaves the literal placeholder in the package identifier
so the mistake is loud.

### Signing

**Release artifacts are unsigned.** The hosted runner has no certificate, and the
release notes say so and include the recipe for signing them yourself. Sign
binaries first, then repackage and sign the MSIs.

```powershell
$cert = "Your Certificate Name"
$timestampUrl = "http://timestamp.digicert.com"
Get-ChildItem -Recurse -Include *.exe,*.dll | ForEach-Object {
    signtool sign /fd SHA256 /tr $timestampUrl /td SHA256 /n $cert $_.FullName
}
```

```powershell
Get-ChildItem -Filter "Crypt-*.msi" | ForEach-Object {
    signtool sign /fd SHA256 /tr $timestampUrl /td SHA256 /n $cert $_.FullName
}
```

Locally, `build.ps1` handles both steps in the right order.

## MSI packaging

`build.ps1 -Msi` and the release workflow both build the MSI with `cimipkg`, from a
staging folder holding `build-info.yaml`, the payload (`checkin.exe` and the app) and
the scripts from `build/pkg/`. The preinstall and postinstall scripts run on every
install and upgrade, and the uninstall script on a standalone uninstall.

## Conventions

- **Exit codes are the API.** Every command returns an `ExitCodes` constant. Do not
  introduce a bare integer, and do not change the meaning of an existing code —
  detection scripts in the field depend on them.
- **Never log key material.** The recovery password does not go into the log, the
  console, the marker file, or an exception message. The request body is not logged;
  the response body is, with anything shaped like a recovery password redacted.
- **Fail before acting.** Elevation and configuration are checked up front so a
  command either does its whole job or does nothing.
- **Escrow before destroy.** Any change to rotation must keep the new key escrowed
  before old protectors are removed.
- **Config resolution is uniform.** New settings follow the same
  policy → settings → env → YAML helpers so Intune CSP delivery works for free.
- **XML doc comments carry the history.** Several of them record the bug that
  motivated the current shape (the dated-filename retention failure, the `file_path`
  binding, the
  `REG_DWORD` cast). Keep that context when you edit the code around them.
- **Do not put explanatory comments inside code blocks in documentation.** Prose goes
  above the block.

## Contributing

Open a pull request against `main`. CI must be green — build and tests both. Update
`CHANGELOG.md` in the Keep-a-Changelog style already in use, and update this wiki
when you change a flag, a config key, an exit code, or the server contract.

Genuinely useful additions, in rough order: wiring up the three parsed-but-unused
settings (`validate_key`, `skip_users`, `post_run_command`), honouring
`server.timeout_seconds` and `server.retry_attempts`, and honouring
`escrow.secret_type`.

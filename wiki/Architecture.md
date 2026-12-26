# Architecture

## Shape of the thing

One single-file, self-contained .NET 10 executable (`net10.0-windows`, published
trimmed with `TrimMode=partial` for `win-x64` and `win-arm64`). No service, no
daemon, no agent process: it is a short-lived command that the Task Scheduler or a
management system invokes, does one job, and exits with a meaningful code.

The code is in three projects: the CLI (`CryptEscrow`), a shared library
(`CryptEscrow.Core`) and the [Managed Encryption Escrow](Configuration#managed-encryption-escrow-app)
app (`CryptEscrow.App`), which is installed beside `checkin.exe`. Five commands
orchestrate these components.

| Component | Responsibility |
|---|---|
| `Program` | Logger setup, command-line parsing, dispatch, exit code |
| `ConfigService` | Resolve every setting across CLI → policy → machine settings → environment → YAML; own the state files (Core) |
| `SecretStore` | Keep the API key in the protected registry key and migrate readable copies into it (Core) |
| `TrustedFile` | Decide whether a file under `ProgramData` may be trusted (Core) |
| `LogLayout` | Where the log lives, shared with the app (Core) |
| `DataDirectoryGuard` | Lock down the data folder on every `SYSTEM` run |
| `BitLockerService` | Talk to BitLocker; enumerate, create and remove RecoveryPassword protectors; elevation check |
| `DeviceInfoService` | Serial number, logged-in user, machine name |
| `CryptServerClient` | HTTP to Crypt Server; auth; retries; response models |
| `CredentialManager` | Read a generic Credential Manager secret (`advapi32!CredReadW`) |
| `LevelNameEnricher` | Supply the padded level names used in the file log format |
| `EventJsonFormatter` | Render each event as one JSON line for `events.jsonl` |

Both `BitLockerService` and `DeviceInfoService` shell out to `powershell.exe`
rather than using `System.Management` in-process. That is deliberate: the trimmed
single-file publish cannot carry the WMI managed stack reliably, so WMI/CIM access
goes through a child PowerShell process that emits compact JSON, which is then
parsed with `System.Text.Json`.

## Run order for `escrow`

```mermaid
flowchart TD
    A[Start] --> B{Elevated?}
    B -- no --> B1[exit 6]
    B -- yes --> C{Server URL resolved?}
    C -- no --> C1[exit 4]
    C -- yes --> D[DeviceInfoService: serial, user, machine]
    D --> E[BitLockerService: Get-BitLockerVolume]
    E -- no volume / FullyDecrypted --> E1[exit 1]
    E -- no RecoveryPassword protector --> E2[exit 2]
    E --> F{--force?}
    F -- no --> G{Escrow interval elapsed?}
    G -- no --> G1[exit 10]
    G -- yes --> H{Marker GUID == current GUID?}
    F -- yes --> J
    H -- no --> J[POST /checkin/]
    H -- yes --> I[GET /verify/serial/type/]
    I -- escrowed --> I1[exit 10]
    I -- 401/403 --> I2[exit 7]
    I -- other error --> J
    I -- not escrowed --> J
    J -- 401/403 --> J1[exit 7]
    J -- all retries failed --> J2[exit 3]
    J -- ok --> K[Write escrow.marker + last_escrow.txt]
    K --> L{rotation_required and auto_rotate?}
    L -- no --> L1[exit 0]
    L -- yes --> M[rotate]
```

## Run order for `rotate`

```mermaid
flowchart TD
    A[Start] --> B{Elevated?}
    B -- no --> B1[exit 6]
    B -- yes --> C{Server URL resolved?}
    C -- no --> C1[exit 4]
    C -- yes --> D[Read volume + current protector]
    D -- not encrypted --> D1[exit 1]
    D -- no protector --> D2[exit 2]
    D --> E[Add-BitLockerKeyProtector -RecoveryPasswordProtector]
    E -- failed --> E1[exit 5]
    E --> F[POST new key to /checkin/]
    F -- 401/403 --> F2[exit 7]
    F -- server error --> F1[exit 3]
    F --> G[Write marker + timestamp]
    G --> H{--cleanup?}
    H -- no --> H1[exit 0]
    H -- yes --> I[Remove every other RecoveryPassword protector]
    I --> I1[exit 0]
```

The ordering guarantee is the important part: the new key reaches the server before
any old protector is deleted. Interrupt a rotation anywhere and the machine still
has at least one recovery key that the server knows about.

## Where state lives

Everything the tool owns is under `C:\ProgramData\ManagedEncryption\`.

| Path | Written by | Contents |
|---|---|---|
| `config.yaml` | you | Optional, lowest-priority settings. Nothing creates it; absence is not an error. |
| `escrow.marker` | `escrow`, `rotate` | The GUID of the last successfully escrowed protector. Plain text, one line. **No key material.** |
| `last_escrow.txt` | `escrow`, `rotate` | UTC timestamp of the last successful escrow, ISO 8601 round-trip format. |
| `logs\<yyyy-MM-dd>\crypt-escrow.log` | every run | The day's rendered log. Every run that day appends to it. |
| `logs\<yyyy-MM-dd>\events.jsonl` | every run | The day's structured event stream, one JSON object per line. |
| `quarantine\<timestamp>\` | first lockdown | Entries set aside because their owner could not be resolved as an administrator. |

Retention deletes whole day directories older than 30 days by default, and sweeps
any loose `*.log` left in `logs\` by the previous flat layout. See
[Logging](Logging).

The marker and the timestamp are what make the interval gate cheap: a run inside
the window costs a file read and nothing else.

Neither the recovery password nor any certificate passphrase is ever written to any
of these files. See [Security Model](Security-Model).

## How BitLocker is read

`GetVolumeAsync` runs a small PowerShell script per invocation with
`-NoProfile -NonInteractive -ExecutionPolicy Bypass`, silencing warning and progress
streams so only JSON reaches stdout:

```powershell
$vol = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop
$protectors = $vol.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' }
```

Only `RecoveryPassword` protectors are collected — TPM, TPM+PIN, startup-key,
password and AD-backup protectors are all ignored, because only the numerical
recovery password is a thing Crypt Server can store and a helpdesk can read back to
a user. The **first** RecoveryPassword protector in that list is the one escrowed.

Output is parsed defensively: the parser looks for the first `{` or `[` and the last
matching close character, so a stray warning line that slipped past the preference
variables does not break JSON parsing. Any stderr containing `Access denied`,
`Access is denied` or `0x80041003` is translated into an `UnauthorizedAccessException`
and surfaces as exit `6`.

Creating a protector re-reads the volume afterwards and takes the last
RecoveryPassword protector as the new one. Removal is `Remove-BitLockerKeyProtector
-KeyProtectorId`.

## How the serial is determined

The serial is the device identity Crypt Server keys on, so it is resolved with
fallbacks:

1. `(Get-CimInstance Win32_ComputerSystemProduct).IdentifyingNumber`
2. `(Get-CimInstance Win32_BIOS).SerialNumber`
3. `VM-<MachineGuid>` from `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
4. `Environment.MachineName`

Values 1 and 2 are rejected as invalid if they are blank or one of the classic
placeholder strings `System Serial Number`, `To Be Filled By O.E.M.` or
`Default string` — which is exactly what most hypervisors and some whitebox
hardware report, hence the `VM-` fallback.

The username is the owner of the running
`explorer.exe` (`DOMAIN\user` where a domain is present), falling back to the
identity of the current process — which for a `SYSTEM` scheduled task with no
interactive session means the escrowed username will be `NT AUTHORITY\SYSTEM`.

## The HTTP client

One `CryptServerClient` per command run, disposed at the end along with any loaded
client certificate. The base URL has its trailing slash trimmed; endpoints are
appended. `Accept: application/json` on every request. Timeout is 30 seconds.

Auth is applied at construction: an API key becomes a default request header, and
mTLS resolves a certificate through the three strategies and adds it to the handler's
client certificate collection. If `use_mtls` is on but no certificate resolves, the
client logs a warning and continues **without** one — the request will then fail at
the server, not locally.

Full endpoint and payload detail is in [Server API](Server-API).

## Logging pipeline

Serilog, configured in two phases. Phase one is console-only, before the config file
has been read, so a failure to load config is still visible. Phase two resolves the
day directory, runs retention over the log root, and adds two file sinks at the
resolved level: the rendered `crypt-escrow.log` and the `events.jsonl` stream
written by `EventJsonFormatter`. Serilog's own rolling is off on both — the day is
the directory. See [Logging](Logging).

## Test seams

The production code carries deliberate seams, all defaulting to null/no-op, used by
the xUnit suite:

| Seam | Purpose |
|---|---|
| `ConfigService.ConfigPathOverride` | Point config and marker files at a temp directory |
| `ConfigService.PolicyReaderOverride`, `SettingsReaderOverride`, `SettingsWriterOverride`, `SettingsRemoverOverride` | Redirect policy and machine settings access so tests need no admin |
| `ConfigService.FileTrustOverride` | Replace the file permission check |
| `SecretStore.LocationsOverride`, `MachineEnvironmentReader`, `MachineEnvironmentClearer` | Redirect the protected store and the machine environment |
| `CryptServerClient(string, HttpMessageHandler, AuthConfig?)` | Inject a mock handler, bypassing the TLS stack |

`GetClientCertificate` is `internal` rather than `private` for the same reason.
`CryptEscrow.Core` grants internal access to the tests, the CLI and the app.

# Installation

## Requirements

| | |
|---|---|
| OS | Windows 10, Windows 11, Windows Server 2016 or later |
| Architecture | x64 and ARM64 (native binaries for both) |
| .NET runtime | None. The binary is published `--self-contained` with `PublishSingleFile` |
| Privilege | Administrator / `SYSTEM` for `escrow`, `rotate` and `register-task` |
| Drive state | BitLocker enabled on the target volume with a **RecoveryPassword** protector |
| Network | HTTPS to the Crypt Server |

`config show` does not require elevation, and neither does `verify` when the server
requires no API key and no restricted client key file; every other command does. See
[Security Model](Security-Model) for why.

## What the release contains

Each tag build (`v*`) publishes:

| Artifact | Contents |
|---|---|
| `Crypt-x64-<version>.msi`, `Crypt-arm64-<version>.msi` | Machine-wide installer |
| `Crypt-x64-<version>.nupkg`, `Crypt-arm64-<version>.nupkg` | NuGet-format package of the same payload |
| `checkin-x64.zip`, `checkin-arm64.zip` | The whole install folder: `checkin.exe`, `Managed Encryption Escrow.exe`, `resources.pri` and the Windows App SDK runtime |
| `Crypt-PolicyTemplates.zip` | The ADMX/ADML policy template (one for both architectures) |

**Release artifacts are unsigned.** The GitHub Actions release job builds on a
hosted runner with no code-signing certificate, and the release notes say so
explicitly. Sign them with your own certificate before fleet distribution — see
[Development](Development#signing) for the `signtool` invocation the release notes
embed, and note that binaries must be signed *before* they are packaged into the
MSI if you want both signed.

There is no winget manifest and no Chocolatey listing in this repo.

## Install: MSI

The MSI installs per-machine into `C:\Program Files\Crypt\`. It is built by
`cimipkg` and runs the package's preinstall and postinstall scripts on every install
and upgrade. The postinstall appends the folder to the system `PATH`, adds the Start
menu shortcut and registers the hourly task; see
[below](#install-management-system-package) for the full list. Every install or
upgrade re-registers that task, replacing any other frequency you set.

```powershell
msiexec /i Crypt-x64-<version>.msi /qn /norestart
```

Installing any version, older or newer, replaces the installed one.

## Install: zip

Unpack `checkin-<arch>.zip` into a folder only administrators can write, such as
`C:\Program Files\Crypt`, and keep the files together. Nothing else is needed to run
it, but you then own the pieces the installer would have done for you:

- adding the directory to `PATH`
- creating a Start menu shortcut for the app
- registering the scheduled task — see [Scheduling](Scheduling)

The first run as `SYSTEM` locks down `C:\ProgramData\ManagedEncryption\`. Until that
folder is locked, a `config.yaml`, escrow marker or timestamp in it is ignored.

## Install: management system package

The repo ships packaging inputs for a Cimian-style `.pkg` under `build/pkg/`
(`build-info.yaml`, `preinstall.ps1`, `postinstall.ps1`) plus example package
manifests under `deploy/`. The install location is `C:\Program Files\Crypt`.

The bundled `preinstall.ps1` checks for a TPM (informational only — it does not
block install), unregisters any existing scheduled task whose name matches `Crypt*`
and closes the app.

The bundled `postinstall.ps1`:

- appends `C:\Program Files\Crypt` to the machine `PATH`
- creates and locks `C:\ProgramData\ManagedEncryption\` and `...\logs\`
- copies the machine environment variable `CRYPT_ESCROW_SERVER_URL`, if set, into the
  machine settings key unless a URL is already there
- creates the protected `Secrets` registry key, and fails the install if it cannot
- adds the Start menu shortcut for Managed Encryption Escrow
- registers the hourly scheduled task
- moves any readable API key into the protected store

## Verify the install

```powershell
checkin --help
```

```powershell
checkin config show
```

`config show` prints every setting with its effective value and source, the API key
only as `(set)` or `(not set)`, any ignored files, and the last escrowed protector
GUID if one has been recorded.

To confirm the scheduled task exists:

```powershell
Get-ScheduledTask -TaskName "CryptEscrow - BitLocker Key Sync"
```

To confirm the volume actually has something to escrow:

```powershell
(Get-BitLockerVolume -MountPoint C:).KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword'
```

If that returns nothing, `checkin escrow` will exit `2`.

## Uninstall

```powershell
msiexec /x Crypt-x64-<version>.msi /qn /norestart
```

Uninstall removes the installed files and the Start menu shortcut. It does **not**
remove:

- the `PATH` entry
- `HKLM\SOFTWARE\Crypt` — machine settings and the stored API key
- the scheduled task `CryptEscrow - BitLocker Key Sync`
- `C:\ProgramData\ManagedEncryption\` — config, escrow marker, timestamp, logs

Remove those yourself if you want a clean machine:

```powershell
Unregister-ScheduledTask -TaskName "CryptEscrow - BitLocker Key Sync" -Confirm:$false
```

```powershell
Remove-Item -Recurse -Force 'C:\ProgramData\ManagedEncryption'
```

```powershell
Remove-Item -Recurse -Force 'HKLM:\SOFTWARE\Crypt\ManagedEncryption'
```

Uninstalling does not touch BitLocker. Recovery protectors created by `rotate` stay
on the volume, and keys already escrowed stay on the server.

## Build from source

See [Development](Development). Short version, with the .NET 10 SDK installed:

```powershell
.\build.ps1 -NoSign -Runtime win-x64
```

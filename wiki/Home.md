# Crypt for Windows (crypt-escrow)

`crypt-escrow` escrows **BitLocker recovery keys** to a [Crypt Server](https://github.com/grahamgilbert/Crypt-Server)
and rotates them when the server says a key has been used. It is the Windows
counterpart of the macOS **Crypt2** client
([grahamgilbert/crypt](https://github.com/grahamgilbert/crypt)), speaking the same
`/checkin/` and `/verify/` endpoints against the same server, so a mixed Mac and
Windows fleet escrows into one place.

The shipped binary is called `checkin.exe` — the same name the Mac client uses for
its escrow run — installed to `C:\Program Files\Crypt\` and put on the machine
`PATH`. It is a single-file, self-contained .NET 10 executable: no runtime to
install, x64 and ARM64 native builds.

## What it actually does

A single `checkin escrow` run:

1. Confirms it is elevated. BitLocker key material is not readable otherwise.
2. Resolves the server URL from CLI → registry policy → machine settings →
   environment → `config.yaml`.
3. Reads the device serial, the logged-in user and the machine name.
4. Asks BitLocker for the volume's **RecoveryPassword** protectors and takes the
   first one — its GUID and its 48-digit numerical recovery password.
5. Skips the run if the escrow interval has not elapsed, or if the same protector
   is already recorded as escrowed *and* the server confirms it.
6. `POST`s the key to `<server>/checkin/` as a form body.
7. Writes a local marker (protector GUID + timestamp) so the next run can be cheap.
8. If the server replies `rotation_required: true` and auto-rotation is on, creates
   a **new** recovery protector, escrows that, and only then removes the old ones.

`checkin verify` asks the server whether a key is on file for this serial and exits
0 / non-zero, which makes it usable directly as an Intune proactive-remediation
detection script.

## Quick start

Install the MSI for the machine's architecture from
[Releases](https://github.com/windowsadmins/crypt-escrow/releases), then point it at
a server and escrow. From an elevated PowerShell:

```powershell
checkin config set server.url https://crypt.example.com
```

```powershell
checkin escrow
```

```powershell
checkin verify
```

The MSI already registers an hourly scheduled task running as `SYSTEM`, so on a
managed device those first two steps are usually done by policy instead — see
[Configuration](Configuration) and [Scheduling](Scheduling).

The install also includes [Managed Encryption Escrow](Configuration#managed-encryption-escrow-app),
a Start menu app for settings, on-demand runs and logs.

## Contents

| Page | What's in it |
|---|---|
| [Installation](Installation) | Supported platforms, MSI / nupkg / zip / build-from-source, verification, uninstall |
| [CLI Reference](CLI-Reference) | Every command, option, argument and exit code |
| [Configuration](Configuration) | Setting precedence, every key, type and default, the settings app, worked examples |
| [Scheduling](Scheduling) | `register-task`, the task it creates, privilege level, management-system alternatives |
| [Architecture](Architecture) | Components, run order, state on disk, what talks to what |
| [Server API](Server-API) | The exact Crypt Server contract: endpoints, fields, auth, TLS, retries |
| [Security Model](Security-Model) | What leaves the machine, what is stored where, privilege, protecting the server |
| [Logging](Logging) | Day directories, the `events.jsonl` stream, levels, retention, what success and failure look like |
| [Coming From Crypt2](Coming-From-Crypt2) | FileVault → BitLocker concept mapping for Mac admins |
| [Troubleshooting](Troubleshooting) | Symptom → cause → fix, grounded in the failure paths in the code |
| [Development](Development) | Repo layout, build, tests, how a release is cut |
| [FAQ](FAQ) | Short answers to the questions Mac Crypt admins ask first |

## Relationship to the macOS tooling

| macOS | Windows |
|---|---|
| Crypt2 client (`grahamgilbert/crypt`) | this project |
| FileVault 2 | BitLocker |
| Personal recovery key | Numerical recovery password (48 digits) |
| `checkin` run at login via LaunchDaemon | `checkin escrow` run by a scheduled task as `SYSTEM` |
| Crypt Server | Crypt Server (unchanged — same server, same endpoints) |

The full mapping, including where the settings live on each platform, is in
[Coming From Crypt2](Coming-From-Crypt2).

## Credits

Inspired by [Crypt](https://github.com/grahamgilbert/Crypt) and
[Crypt-Server](https://github.com/grahamgilbert/Crypt-Server) by Graham Gilbert,
[crypt-bde](https://github.com/bdemetris/crypt-bde) by Bryan Demetris, and
[bitlocker2crypt](https://github.com/johnnyramos/bitlocker2crypt) by Johnny Ramos.

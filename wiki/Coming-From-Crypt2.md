# Coming From Crypt2

If you already run Crypt2 and Crypt Server for your Macs, this page is the
translation layer. **The server does not change.** Same instance, same endpoints,
same key store; Windows devices just start appearing in it alongside Macs.

## Concept mapping

| macOS / Crypt2 | Windows / crypt-escrow | Notes |
|---|---|---|
| FileVault 2 | BitLocker | Full-volume encryption |
| Personal recovery key | Numerical recovery password | 48 digits on Windows; a 24-character alphanumeric string on macOS |
| Institutional recovery key (FileVaultMaster) | No equivalent here | Windows' rough analogue is an AD/Entra-backed data recovery agent, which this tool does not manage |
| Enabling a user for FileVault | Adding a key protector | See the protector section below |
| `checkin` binary | `checkin.exe` | Same name, same job |
| LaunchDaemon triggering checkin | Scheduled task running as `SYSTEM` | See [Scheduling](Scheduling) |
| `Crypt.app` login-window enforcement | Nothing equivalent | This tool escrows; it does not force encryption to be enabled |
| `/private/var/root/crypt_output.plist` | `C:\ProgramData\ManagedEncryption\escrow.marker` | The local "we escrowed this one" record |
| macOS unified log / `/var/log/` | `C:\ProgramData\ManagedEncryption\logs\<yyyy-MM-dd>\crypt-escrow.log` plus `events.jsonl` | See [Logging](Logging) |
| Configuration profile / `defaults` domain | Registry policy, machine settings, environment variables, YAML | See below |
| `CommonNameForEscrow` | `certificate_subject` / `certificate_thumbprint` | Client certificate for mTLS, resolved from the Windows certificate store |
| Rotation on key use | Identical | The server sets `rotation_required`; the client acts on it |

## The big conceptual difference: protectors, not users

On macOS, FileVault is *user-centric*. Enabling a user for FileVault gives that
user's password the ability to unlock the volume, and Crypt2 spends real effort on
which users are enabled, which are skipped, and enforcing enablement at the login
window.

On Windows, BitLocker is *volume-centric*. A volume has a set of **key protectors**,
each of which is an independent way to release the volume key. Users do not have
individual FileVault-style unlock rights. There is nothing to "enable a user for".

| Protector type | What it is | Relevant here? |
|---|---|---|
| `Tpm` | Sealed to the TPM; unlocks silently at boot | No |
| `TpmPin`, `TpmStartupKey`, `TpmPinStartupKey` | TPM plus a PIN and/or USB key | No |
| `RecoveryPassword` | A 48-digit numerical password a human can type | **Yes — the only thing escrowed** |
| `ExternalKey` | A `.bek` file on removable media | No |
| `Password` | A passphrase (data volumes) | No |
| `RecoveryKey` | A recovery key file | No |
| `Sid` | An AD/Entra identity protector | No |

The tool filters `Get-BitLockerVolume`'s protector list down to
`KeyProtectorType -eq 'RecoveryPassword'` and escrows the **first** one. Everything
else is invisible to it.

Practical translations of Crypt2 habits:

- "Which users are FileVault-enabled?" becomes "does this volume have a
  RecoveryPassword protector?" If it does not, `escrow` exits `2` — the volume can
  be perfectly well encrypted and still have nothing escrowable, because it is
  protected only by the TPM.
- "Skip these users" has no direct meaning. `skip_users` exists as a config key for
  parity but nothing consumes it in this version, and there is no per-user escrow
  concept to skip anyway.
- Escrow is not a login-time event by necessity. It runs as `SYSTEM` on a schedule,
  because reading the protector needs privilege, not a user session.

## Settings: profile keys versus Windows configuration

Crypt2 is configured through a configuration profile or `defaults` in a preference
domain. There is no equivalent single mechanism on Windows, so this tool reads
several sources in priority order — CLI, registry policy, machine settings,
environment variable, YAML file.
Registry policy delivered by MDM is the closest analogue to a configuration profile.

| Crypt2 preference | Here | Delivery |
|---|---|---|
| `ServerURL` | `server.url` / `CRYPT_ESCROW_SERVER_URL` / `ServerUrl` | Policy value, env var, or YAML |
| `KeyEscrowInterval` | `escrow.key_escrow_interval_hours` / `CRYPT_KEY_ESCROW_INTERVAL` / `KeyEscrowIntervalHours` | Hours, default 1 |
| `RotateUsedKey` | `escrow.auto_rotate` / `CRYPT_ESCROW_AUTO_ROTATE` / `AutoRotate` | Default true |
| `RemovePlist` / local artefact cleanup | `escrow.cleanup_old_protectors` | Removes superseded protectors after rotation, not a local file |
| `ValidateKey` | `escrow.validate_key` | Present as a config key; **no code path consumes it yet** |
| `SkipUsers` | `escrow.skip_users` | Present as a config key; **no code path consumes it yet** |
| `PostRunCommand` | `escrow.post_run_command` | Present as a config key; **no code path consumes it yet** |
| `CommonNameForEscrow` | `server.auth.certificate_subject` | Windows certificate store lookup |
| `FVEnabled` / login-window enforcement | none | Out of scope; use BitLocker policy or your MDM to enforce encryption |

The full tables, including every registry value name and OMA-URI form, are in
[Configuration](Configuration).

Be explicit with your team about those three "present but not consumed" keys. They
parse, they round-trip, and they do nothing. Do not build a control around them.

## Workflow comparison

| Step | Crypt2 | Here |
|---|---|---|
| Trigger | LaunchDaemon, login | Scheduled task as `SYSTEM`, hourly or daily |
| Precondition | FileVault on, user enabled | Volume encrypted, RecoveryPassword protector present, process elevated |
| Payload | Personal recovery key + serial + user | Recovery password + serial + user + machine name |
| Endpoint | `POST /checkin/` | `POST /checkin/` — identical |
| Rotation trigger | Server flags key as used | Server flags key as used — identical |
| Rotation action | Regenerate PRK, escrow new one | Add a new RecoveryPassword protector, escrow it, remove the old ones |
| Verification | `GET /verify/…` | `GET /verify/{serial}/{secret_type}/` — identical |

Rotation is the piece most worth appreciating: the sequencing on Windows escrows the
new key *before* deleting any old protector, so a device interrupted mid-rotation
ends up with a surplus of valid recovery keys rather than none.

## Things that will trip you up

**Elevation, not a user session.** The commonest Mac-admin mistake is testing
`checkin escrow` from a normal PowerShell window and getting exit `6`. Open an
elevated shell.

**Serial numbers are less reliable.** Macs always have a good serial. Windows
hardware frequently reports `System Serial Number`, `To Be Filled By O.E.M.` or
`Default string`, and VMs often report nothing useful. The tool falls back to
`VM-<MachineGuid>` and finally to the machine name. Expect some devices in Crypt
Server to be keyed by a `VM-` identifier — and expect that identifier to change if
the machine is re-imaged in a way that regenerates `MachineGuid`.

**The `macname` field.** The form field carrying the Windows computer name is
literally called `macname`, because that is what the Crypt Server schema calls it.
It is not a bug and it is not Mac-only.

**Encrypted does not mean escrowable.** A TPM-only BitLocker volume has no
RecoveryPassword protector. Add one before expecting escrow to work:

```powershell
Add-BitLockerKeyProtector -MountPoint C: -RecoveryPasswordProtector
```

**No enforcement.** Crypt2 can stand between a user and their desktop until FileVault
is on. This tool does nothing of the sort; it assumes BitLocker is already enforced
by policy and only handles escrow.

**One volume per run.** `--drive` takes a single mount point, default `C:`. To cover
a data volume as well, schedule a second invocation with `--drive D:`.

**Two artefacts named `checkin`.** The file on disk is `checkin.exe`; the internal
command name in help output is `crypt`. Same program.

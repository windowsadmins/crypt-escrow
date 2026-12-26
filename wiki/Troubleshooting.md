# Troubleshooting

Start here every time:

```powershell
checkin config show
```

```powershell
checkin escrow --verbose
```

```powershell
Get-Content "C:\ProgramData\ManagedEncryption\logs\$(Get-Date -Format 'yyyy-MM-dd')\crypt-escrow.log" -Tail 50
```

Exit code first, log second. The exit code tells you which branch was taken; the log
tells you why. Full code table in [CLI Reference](CLI-Reference#exit-codes).

## Quick triage by exit code

| Code | First thing to check |
|---|---|
| `1` | Is the volume actually encrypted? |
| `2` | Does it have a RecoveryPassword protector? (or, from `verify`, does the server have a record?) |
| `3` | Can the machine reach the server over 443, and does the chain validate? |
| `4` | Is a server URL resolvable from any source? |
| `5` | Can BitLocker add a protector on this volume right now? |
| `6` | Is the process elevated? |
| `7` | Is the API key or client certificate right? |
| `10` | Nothing. This is a healthy no-op. |

## Elevation

### `Administrator privileges required to access BitLocker` — exit 6

The process is not in the Administrators role. `escrow` and `rotate` check before
doing anything.

- Interactive testing: open PowerShell with "Run as administrator".
- Scheduled task: confirm it is `SYSTEM` with highest run level.

```powershell
(Get-ScheduledTask -TaskName "CryptEscrow - BitLocker Key Sync").Principal
```

- Intune remediation: "Run this script using the logged-on credentials" must be
  **No**.
- A management system running scripts in user context will always produce `6`.

### `Access denied` from BitLocker despite being admin

The tool translates stderr containing `Access denied`, `Access is denied` or
`0x80041003` from the PowerShell child process into exit `6`. If you are certain the
parent is elevated, the child may be losing the token — check for a Windows
Defender Application Control or AppLocker rule blocking `powershell.exe`, or an
`ExecutionPolicy` enforcement that prevents `-Command` from running. The tool
invokes PowerShell with `-NoProfile -NonInteractive -ExecutionPolicy Bypass`; a
machine-wide policy set through Group Policy overrides `Bypass`.

Confirm the underlying call works standalone:

```powershell
Get-BitLockerVolume -MountPoint C:
```

## BitLocker state

### `BitLocker is not enabled on C:` — exit 1

Either `Get-BitLockerVolume` returned nothing usable, or `VolumeStatus` is
`FullyDecrypted`.

```powershell
Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus, ProtectionStatus, EncryptionPercentage
```

- `FullyDecrypted` — the drive is not encrypted. Enable BitLocker first; this tool
  does not enable encryption.
- `EncryptionInProgress` — this is *not* `FullyDecrypted`, so the tool proceeds.
  That is fine: the recovery password exists from the moment the protector is added.
- Nothing returned, or the cmdlet is missing — the BitLocker feature is absent. On
  Server SKUs it is an optional feature:

```powershell
Get-WindowsFeature BitLocker
```

- Wrong drive letter. `--drive` defaults to `C:`. Pass the actual mount point.

### `No recovery password protector found on C:` — exit 2

The volume is encrypted, but only by protectors the tool ignores — most often
TPM-only, which is the default on a lot of OEM and Autopilot-provisioned devices.
An encrypted disk with no recovery password is a disk nobody can rescue by hand.

```powershell
(Get-BitLockerVolume -MountPoint C:).KeyProtector | Select-Object KeyProtectorId, KeyProtectorType
```

If there is no `RecoveryPassword` row, add one:

```powershell
Add-BitLockerKeyProtector -MountPoint C: -RecoveryPasswordProtector
```

In a managed fleet, do this through BitLocker policy rather than by hand so it
applies at provisioning time.

### No TPM

The packaging preinstall script reports TPM presence but does not require it, and
the escrow path never touches the TPM. A machine with no TPM can still be BitLocker
encrypted with a password or startup-key protector and can still hold a
RecoveryPassword protector — which is all this tool needs.

What a missing TPM actually causes is upstream: BitLocker policy that requires a TPM
will not enable encryption at all, so you land on exit `1`.

```powershell
Get-Tpm
```

## Configuration

### `No server URL configured` — exit 4

Nothing supplied a URL. Check the sources:

```powershell
checkin config show
```

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Crypt\ManagedEncryption' -ErrorAction SilentlyContinue
```

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Crypt\ManagedEncryption\Settings' -ErrorAction SilentlyContinue
```

```powershell
[Environment]::GetEnvironmentVariable('CRYPT_ESCROW_SERVER_URL', 'Machine')
```

```powershell
Get-Content 'C:\ProgramData\ManagedEncryption\config.yaml' -ErrorAction SilentlyContinue
```

A common `SYSTEM`-task-specific cause: the variable was set with `setx` without
`/M`, so it exists for your user and not for the machine. Use `setx … /M`, and
remember a service or task picks up a new machine variable only after the
environment is refreshed — a reboot is the reliable way.

### A policy value seems to be ignored

Run with `--verbose` and look for the source line:

```text
DEBUG Found ServerUrl in policy
```

No such line means the value was not found or its type is unsupported. `REG_SZ`,
`REG_EXPAND_SZ`, `REG_DWORD` and `REG_QWORD` are read; `REG_BINARY` and
`REG_MULTI_SZ` are ignored, and an empty string counts as unset.

The line reads `in policy`, `in MDM policy` or `in machine settings`. If it says
`in policy` when you expected `in MDM policy`, a stale Group Policy value is winning —
the Group Policy path is checked first.

`config show` names the source of every setting. The order is command line, policy,
machine settings, environment, `config.yaml`; see
[Configuration](Configuration#where-settings-come-from).

### `Unknown configuration key`

`config set` accepts the keys listed in
[Configuration](Configuration#checkin-config-set). `server.timeout_seconds` is not one
of them. Note the process still exits `0` after printing the error, so a deployment
script cannot detect this by exit code.

### Config file edits have no effect

- Wrong path. `config show` prints the file the tool actually reads.
- Malformed YAML. Loading failures log a warning at startup and the tool continues
  with defaults; because that happens before the file sink is attached, you may only
  see it on the console. Run interactively to catch it.
- Wrong key name. Unknown properties are ignored silently. `skip_cert_check` is not
  a YAML key — the YAML key is `verify_ssl`.
- A higher-priority source is winning.

### `Ignoring config file` or `Ignoring escrow marker`

The data folder or the file could be changed by a non-administrator, or is a link, so
the tool does not use it. The log line gives the reason. Install or repair with the
package, or let the scheduled task run once as `SYSTEM`, to lock the folder down. See
[Security Model](Security-Model#data-folder).

### Files moved to `quarantine`

On the first lockdown of a folder that was open to every user, entries whose owner
could not be resolved as an administrator are moved to
`C:\ProgramData\ManagedEncryption\quarantine\<timestamp>`. Nothing is deleted. Review
a quarantined `config.yaml` before putting any of its settings back.

## Network and TLS

### All checkin attempts failed — exit 3

Three attempts with 5 s and 10 s backoff, then exit `3`. The warning lines carry the
underlying exception message, which is usually enough to classify it.

Basic reachability:

```powershell
Test-NetConnection crypt.example.com -Port 443
```

Full request path, including proxy and trust:

```powershell
Invoke-WebRequest -Uri 'https://crypt.example.com/' -UseBasicParsing
```

| Message pattern | Cause |
|---|---|
| `No such host is known` | DNS. Split-horizon DNS off-VPN is the usual culprit |
| `A connection attempt failed` / timeout | Firewall or the server is down |
| `The SSL connection could not be established` | Trust or protocol failure — see below |
| `The remote certificate is invalid` | Chain does not validate |

### Certificate chain failures

The client validates against the machine trust store. For an internal CA, the root
(and any intermediates) must be in `LocalMachine\Root` and
`LocalMachine\CertificateAuthority`.

```powershell
Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like '*Your Internal CA*'
```

Also check the server certificate has not expired and that its subject or SAN
matches the hostname in your configured URL — a URL using an IP address or an alias
that is not in the SAN fails validation.

Do **not** reach for `--skip-cert-check` as the fix. It makes the symptom disappear
by removing the protection that was working correctly, and it tends to become
permanent. If you use it to prove the diagnosis, remove it immediately and fix the
trust chain. See [Security Model](Security-Model#transport-security).

### Proxy environments

The client uses the default .NET proxy resolution, which for a `SYSTEM` task means
the machine-level WinHTTP proxy, not a user's Internet Options settings.

```powershell
netsh winhttp show proxy
```

If your users get through a proxy but the scheduled task does not, this is why.

## Server rejection

### Exit 7 with `401`

No API key was sent, or the server requires one and did not accept what it got.
Confirm the key is reaching the client, from an elevated prompt:

```powershell
checkin escrow --verbose
```

Look for `API key authentication configured with header: X-API-Key`. If that line is
missing, no key resolved — check `ApiKey` in `config show`, then the `ApiKey` policy
value, `CRYPT_API_KEY` and `server.auth.api_key` in YAML. An elevated run moves any of
these into the protected store.

If your server expects a different header, set `api_key_header` / `CRYPT_API_KEY_HEADER`.

### Exit 7 with `403`

A key was sent and rejected. Wrong key, revoked key, or the server does not
recognise this device. Auth errors are deliberately not retried.

### Server accepts but nothing appears

Check you are looking at the right serial. The client's idea of the serial may not
match your inventory's:

```powershell
(Get-CimInstance Win32_ComputerSystemProduct).IdentifyingNumber
```

If that returns a placeholder like `System Serial Number` or `Default string`, the
client falls back to the BIOS serial, then to `VM-<MachineGuid>`, then to the machine
name. Run with `--verbose` and read the `Device serial (...)` line to see which
source won.

## mTLS and certificates

### `mTLS enabled but no valid certificate found`

`use_mtls` is on but all three strategies came up empty. The request proceeds
*without* a certificate, so the visible failure is usually a later 401/403.

Strategy 1, certificate store: it is skipped entirely unless a thumbprint or subject
is configured. When matching by subject, only certificates **with a private key** are
considered and the latest expiry wins.

```powershell
Get-ChildItem Cert:\LocalMachine\My | Select-Object Thumbprint, Subject, NotAfter, HasPrivateKey
```

Check the store location matches `certificate_store_location` — a certificate in
`CurrentUser\My` for your admin account is invisible to a `SYSTEM` task, which is
the single most common cause here. Put fleet client certificates in `LocalMachine`.

Strategy 2, PFX: the log names the specific failure — file not found, or passphrase
not found in Credential Manager. Credential Manager entries are **per-account**: an
entry created in your interactive session does not exist for `SYSTEM`. Provision it
in the context the task runs in.

Strategy 3, PEM: both `client_cert_path` and `client_key_path` must be set and both
files must exist; a missing one is logged by path. The account running the tool must
be able to read both files.

### Certificate found but the handshake still fails

The server must trust the *issuer* of your client certificate, and the certificate
needs a client-authentication EKU. Check its expiry too — thumbprint matching does
not filter on validity, so an expired certificate is happily selected and then
rejected by the server.

## Rotation

### `Failed to create new recovery protector` — exit 5

`Add-BitLockerKeyProtector -RecoveryPasswordProtector` failed. Try it by hand for
the real error:

```powershell
Add-BitLockerKeyProtector -MountPoint C: -RecoveryPasswordProtector
```

Common causes: the volume is locked or suspended, encryption is mid-conversion in a
state that rejects changes, a Group Policy restricts recovery password creation
(`Configure user storage of BitLocker recovery information` set to disallow), or the
process lost elevation.

### Rotation ran but old protectors are still there

Either `cleanup_old_protectors` is false, or individual removals failed. A failed
removal is logged per protector and does not fail the command; the summary line
`Removed N old protector(s)` tells you how many actually went.

Extra recovery protectors are not dangerous, but each one is another valid key. Clean
up manually once you know why:

```powershell
(Get-BitLockerVolume -MountPoint C:).KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword'
```

### The server keeps asking for rotation

Every check-in returns `rotation_required: true` and the device rotates every time.
That means the server is still flagging the *new* key as needing rotation — a
server-side state question, not a client one. Check the device's record on the
server. Meanwhile each cycle adds and removes protectors, so watch for churn in the
log.

### Rotation never happens

`auto_rotate` may be off. Confirm:

```powershell
checkin config show
```

Also note that rotation only triggers off a **successful** check-in response. If
escrow is exiting `10` on the interval gate every run, the server never gets a chance
to ask. Lower `key_escrow_interval_hours`, or force one:

```powershell
checkin escrow --force
```

## Scheduling

### The task exists but nothing is escrowed

```powershell
Get-ScheduledTaskInfo -TaskName "CryptEscrow - BitLocker Key Sync"
```

`LastTaskResult` is the exit code. `0` and `10` are healthy; anything else maps to
the table at the top of this page. `267011` means it has never run.

The task name is `CryptEscrow - BitLocker Key Sync`. An older deployment note in the
repo refers to "Crypt BitLocker Key Rotation", which does not exist.

### `register-task` exits 4

Either not elevated — this command reports missing privilege as `4`, not `6` — or
the frequency is not one of `hourly`, `daily`, `weekly`, `login`.

### Two tasks after an upgrade

The packaging preinstall unregisters tasks matching `Crypt*` and `register-task`
deletes its own name before recreating it, so duplicates should not survive. If you
registered a task under a custom name yourself, nothing will clean it up.

## Logging

### The log file does not exist

The log is not in `logs\` itself any more — it is in a day directory under it, so
look in `logs\<yyyy-MM-dd>\`. A `logs\` folder with no day directory at all means
the process never got that far: check that the binary runs, and look at console
output. If the log path setting (`logging.file_path`) is set to a path the account cannot write, logging
fails while the command still runs.

### A script or collector suddenly finds no logs

A glob written against the log root, such as
`C:\ProgramData\ManagedEncryption\logs\*.log`, now matches nothing. Add the day
segment: `C:\ProgramData\ManagedEncryption\logs\*\crypt-escrow.log`.

### Too many log files

Retention deletes day directories older than `retained_days`, default 30, and also
sweeps loose `*.log` files left in the log root by the previous flat layout. If a
machine still has far more than the window allows, check whether `file_path` points
somewhere the account cannot delete from — retention is best-effort and swallows
every failure so that it can never stop an escrow. A directory whose name does not
parse as `yyyy-MM-dd` is skipped by design and will accumulate.

### Nothing at Debug level

`--verbose` only lowers the level. Verify with a run that prints the source lines:

```powershell
checkin config show
```

```powershell
checkin verify --verbose
```

## Things that look broken but are not

| Observation | Explanation |
|---|---|
| Exit `10` on nearly every run | The interval gate. Expected with an hourly task and a longer interval. |
| `Server requested key rotation` at WARN | Informational; rotation is a normal lifecycle event. |
| Escrowed username is `NT AUTHORITY\SYSTEM` | A `SYSTEM` run with no interactive session has no `explorer.exe` to attribute. |
| Serial starts with `VM-` | Hardware reported a placeholder serial; `MachineGuid` fallback. |
| Form field named `macname` carries a Windows name | The Crypt Server schema's field name. Not a bug. |
| `validate_key` / `skip_users` / `post_run_command` do nothing | They parse but no code path consumes them in this version. |
| `timeout_seconds` / `retry_attempts` ignored | Hard-coded to 30 s and 3 attempts in this version. |

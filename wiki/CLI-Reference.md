# CLI Reference

The executable is `checkin.exe`, installed at `C:\Program Files\Crypt\checkin.exe`
and on the machine `PATH`. Its internal command name is `crypt`, so help output
reads `crypt <command>` while the file on disk is `checkin.exe`. Both refer to the
same program.

```text
checkin <command> [options]
```

## Global options

These are defined on the root command and accepted by every subcommand.

| Option | Alias | Type | Default | Meaning |
|---|---|---|---|---|
| `--server` | `-s` | string | from config | Crypt Server URL. Highest-priority source for that setting. |
| `--drive` | `-d` | string | `C:` | Mount point to operate on. Passed straight to `Get-BitLockerVolume -MountPoint`. |
| `--skip-cert-check` | — | flag | off | Disable TLS certificate validation for this run. |
| `--verbose` | `-v` | flag | off | Lower the log level to Debug for both console and file. |

`--verbose` is detected by scanning the raw arguments before the parser runs, so it
takes effect even for output emitted during startup. It only ever *lowers* the
threshold: a config level already at Debug or Verbose is left alone.

`--drive` and `--skip-cert-check` are accepted by `config` and `register-task` too,
because they are global, but those commands ignore them.

## Commands

### `escrow`

Escrow the current BitLocker recovery password for the drive.

| Option | Alias | Type | Default | Meaning |
|---|---|---|---|---|
| `--force` | `-f` | flag | off | Escrow even if the interval has not elapsed and the marker says this protector is already escrowed. |

```powershell
checkin escrow
```

```powershell
checkin escrow --server https://crypt.example.com --drive D: --force --verbose
```

Order of operations:

1. **Elevation check.** Not an administrator → exit `6`, nothing else runs.
2. **Server URL.** Unresolvable → exit `4`.
3. **Device facts.** Serial, logged-in user, machine name.
4. **Volume lookup.** No volume info → exit `1`. `VolumeStatus` is `FullyDecrypted`
   → exit `1`. No RecoveryPassword protector → exit `2`.
5. **Interval gate**, skipped by `--force`. If the last escrow timestamp plus
   `key_escrow_interval_hours` is still in the future, log the last and next times
   and exit `10` without touching the network.
6. **Marker gate**, skipped by `--force`. If the recorded protector GUID equals the
   current one, ask the server. Server says escrowed → exit `10`. Server says no →
   fall through and re-escrow. Server returns an auth error → exit `7`. Any other
   error contacting the server → log a warning and send the key; if the server is
   still unavailable, exit `3`.
7. **POST** the key to `/checkin/`.
8. **Persist** the protector GUID and a UTC timestamp.
9. **Rotation.** If the response carries `rotation_required` and `auto_rotate` is
   on, hand off to `rotate` and return *its* exit code.

Step 6 is the one that surprises people: a transient network failure during the
"is it still escrowed?" check is deliberately non-fatal and reports `10`, not `3`.

### `rotate`

Create a new recovery password protector, escrow it, then optionally remove the old
ones.

| Option | Alias | Type | Default | Meaning |
|---|---|---|---|---|
| `--cleanup` | `-c` | bool | `true` | Remove every other RecoveryPassword protector after the new key is safely escrowed. |

```powershell
checkin rotate
```

```powershell
checkin rotate --drive C: --cleanup false
```

Order of operations:

1. Elevation check → exit `6` if not elevated.
2. Server URL → exit `4` if missing.
3. Volume lookup — missing or decrypted → exit `1`; no existing protector → exit `2`.
4. `Add-BitLockerKeyProtector -RecoveryPasswordProtector`, then re-read the volume
   and take the newest RecoveryPassword protector. Failure → exit `5`.
5. Escrow the **new** key to `/checkin/`.
6. Write the marker and timestamp.
7. If `--cleanup`, re-read the volume and remove every RecoveryPassword protector
   whose GUID differs from the new one, logging how many were removed.

The new key is escrowed *before* any old protector is removed, so an interrupted
rotation leaves the machine with more recovery keys than it needs, never fewer.
A failed individual removal is logged and counted as not-removed; it does not fail
the command.

Rotation normally happens automatically: Crypt Server marks a device as needing
rotation once its key has been viewed, and answers the next check-in with
`rotation_required: true`. Running `rotate` by hand is for the case where you know
a key was disclosed out of band.

### `verify`

Ask the server whether it holds a key for this device's serial.

```powershell
checkin verify
```

```powershell
checkin verify --server https://crypt.example.com
```

It never touches BitLocker, only the serial number and the server. No elevation is
needed unless the server requires an API key or a client key file that a standard user
cannot read, such as one in the data folder. Exit `0` when the server reports the key
escrowed (logging the escrow date if the server supplied one), exit `2` when the server
says the key is not escrowed or has no record of the device, exit `3` when it cannot be
reached or returns an error or an unreadable answer, exit `7` when it rejects
authentication, exit `4` with no server URL.

Note the overloaded meaning of `2` here: for `escrow` it means "no protector on the
volume", for `verify` it means "the server has no key".

### `config show`

Print the effective configuration. No elevation required, no network calls.

```powershell
checkin config show
```

Prints the precedence order, the two policy paths, the machine settings path, the
config file path and whether it exists, then every setting with its effective value
and the source it came from. The API key shows only as `(set)` or `(not set)`; an
unelevated run cannot read the protected store. It also lists any file that was
ignored as untrusted, and the last escrowed protector GUID if one has been recorded.

### `config set`

Write a machine setting to
`HKLM\SOFTWARE\Crypt\ManagedEncryption\Settings`. The API key goes to the protected
store. Needs an elevated prompt.

```text
checkin config set <key> <value>
```

```powershell
checkin config set server.url https://crypt.example.com
```

```powershell
checkin config set escrow.auto_rotate true
```

Every setting is accepted, as a `section.key` name or as its registry value name; the
list is in [Configuration](Configuration#checkin-config-set). An unknown key or a bad
value prints `Error: ...`. The process exits `0` either way, so do not use
`config set` as a gate in a deployment script — check `config show` afterwards
instead.

### `register-task`

Create the Windows scheduled task that runs `escrow` unattended.

| Option | Alias | Type | Default | Meaning |
|---|---|---|---|---|
| `--frequency` | `-f` | string | `daily` | One of `hourly`, `daily`, `weekly`, `login`. |

```powershell
checkin register-task --frequency hourly
```

```powershell
checkin register-task --server https://crypt.example.com --frequency daily
```

Requires administrator; otherwise exit `4` (not `6` — this command reports a
missing privilege as a configuration error). Deletes any existing task of the same
name first, then creates it via `schtasks`. An unrecognised frequency is rejected
and also exits `4`.

Note the alias collision: `-f` means `--force` on `escrow` and `--frequency` on
`register-task`.

Full details of the task it creates in [Scheduling](Scheduling).

### `migrate-secrets`

Hidden from `--help`; the installer runs it. It moves any readable copy of the API
key into the protected store, as every elevated run does at startup, and exits `0`,
or `4` if it is not elevated or a move failed.

## Exit codes

| Code | Constant | Meaning |
|---|---|---|
| `0` | `Success` | Key escrowed, rotation completed, or `verify` found a key on file |
| `1` | `BitLockerNotEnabled` | Volume info unavailable, or the volume is fully decrypted |
| `2` | `NoRecoveryProtector` | No RecoveryPassword protector on the volume; from `verify`, no key on the server |
| `3` | `NetworkError` | Server unreachable or returned an error, or all checkin attempts exhausted |
| `4` | `ConfigurationError` | No server URL, bad `register-task` frequency, insufficient rights for `register-task`, or an unhandled fatal exception |
| `5` | `RotationFailed` | Could not create a new recovery protector |
| `6` | `PermissionDenied` | Not running elevated, or BitLocker returned access denied |
| `7` | `AuthenticationError` | `escrow`, `rotate` or `verify` got 401 or 403 from the server |
| `10` | `AlreadyEscrowed` | Interval not elapsed, or this protector is already escrowed |

`3` is the retry-able one. `10` is a success in remediation terms — the machine is
in the desired state.

## Using the exit codes in Intune

Detection script — non-zero means "needs remediation":

```powershell
& "C:\Program Files\Crypt\checkin.exe" verify
exit $LASTEXITCODE
```

Remediation script:

```powershell
& "C:\Program Files\Crypt\checkin.exe" escrow
exit $LASTEXITCODE
```

Both must run in the 64-bit system context. `escrow` fails with `6` in a user
context.

If you want `10` (already escrowed) to count as a pass in a stricter wrapper:

```powershell
& "C:\Program Files\Crypt\checkin.exe" escrow
if ($LASTEXITCODE -in @(0, 10)) { exit 0 } else { exit $LASTEXITCODE }
```

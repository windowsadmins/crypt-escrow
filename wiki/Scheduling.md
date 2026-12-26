# Scheduling

`checkin escrow` is a one-shot command. Something has to run it repeatedly. There
are three ways that happens in practice, and they are not mutually exclusive —
though running two of them at once just means one of them keeps hitting the
interval gate and exiting `10`.

## Required privilege

Whatever runs it must be **Administrator or `SYSTEM`**. Reading a BitLocker recovery
password is a privileged operation; an unelevated run exits `6` before doing
anything else. A per-user scheduled task, a logon script in the user context, or a
management system's user-context script will never work.

`verify` is the exception: it can run as any user when the server does not require an
API key or a client key file that user cannot read.

## Built in: `register-task`

The tool registers its own task. The package's postinstall script, which the MSI
runs, calls it with `--frequency hourly`. Every install or upgrade re-registers the
hourly task, replacing any other frequency you set.

```powershell
checkin register-task --frequency hourly
```

```powershell
checkin register-task --server https://crypt.example.com --frequency daily
```

### The task it creates

| Property | Value |
|---|---|
| Task name | `CryptEscrow - BitLocker Key Sync` |
| Action | The full path of the running `checkin.exe`, with argument `escrow` |
| Extra argument | ` --server "<url>"` appended only when `--server` was passed to `register-task` |
| Run as | `SYSTEM` (`/RU SYSTEM`) |
| Run level | Highest (`/RL HIGHEST`) |
| Created with | `schtasks.exe /Create … /F` |

Any existing task with that exact name is deleted first (`/Delete /TN … /F`), so
re-running `register-task` is idempotent and changing the frequency is just running
it again.

Note the task name: it is `CryptEscrow - BitLocker Key Sync`, not "Crypt BitLocker
Key Rotation" as an older deployment note in the repo suggests.

### Frequencies

| `--frequency` | `schtasks` trigger | When it runs |
|---|---|---|
| `hourly` | `/SC HOURLY` | Every hour from registration time |
| `daily` | `/SC DAILY /ST 08:00` | 08:00 local, every day |
| `weekly` | `/SC WEEKLY /D MON /ST 08:00` | 08:00 local, Mondays |
| `login` | `/SC ONLOGON` | At any user logon |

Anything else exits `4` with `Invalid frequency`.

`daily` is the CLI default; the installer chooses `hourly` instead.

### Frequency versus interval

The task frequency and `escrow.key_escrow_interval_hours` are two different knobs
and they interact. The task decides how often the program *runs*; the interval
decides how often a run is allowed to *do anything*.

| Task frequency | Interval | Effect |
|---|---|---|
| hourly | 1 (default) | Roughly one real escrow attempt an hour |
| hourly | 24 | Runs 24 times a day, does real work once; the other 23 exit `10` in milliseconds |
| daily | 1 | One attempt a day; the interval never bites |
| login | 1 | An attempt at each logon, at most one an hour |

Running frequently with a longer interval is the cheap, resilient pattern: the
machine gets many chances to catch a window where the server is reachable, without
generating traffic or churning the marker. Each skipped run costs a file read.

Use `hourly` with a modest interval when you want tight coverage. Use `login` if you
want to mirror the Mac Crypt2 model, where escrow is a login-time event — but note
that on Windows a `SYSTEM` `ONLOGON` task fires for any user's logon, and the
username escrowed will still be resolved from `explorer.exe`.

### Inspecting and running the task

```powershell
Get-ScheduledTask -TaskName "CryptEscrow - BitLocker Key Sync"
```

```powershell
Get-ScheduledTaskInfo -TaskName "CryptEscrow - BitLocker Key Sync"
```

`Get-ScheduledTaskInfo` gives `LastRunTime`, `LastTaskResult` and `NextRunTime`.
`LastTaskResult` is the process exit code, so `0` and `10` are both healthy and `6`
means the task is somehow not running elevated.

Force a run now:

```powershell
Start-ScheduledTask -TaskName "CryptEscrow - BitLocker Key Sync"
```

Remove it:

```powershell
Unregister-ScheduledTask -TaskName "CryptEscrow - BitLocker Key Sync" -Confirm:$false
```

## Management-system recurring item

If you deploy through a management system with its own recurring-check model, you
can skip `register-task` entirely and let the management system invoke
`checkin escrow` on its own schedule, in system context. The exit codes are designed
for this: `0` and `10` are success, `3` is retry-able, everything else is a real
fault worth surfacing.

The repo's example package manifests take this approach in part — the package's
postinstall script registers the task, and the package's preinstall unregisters any
task matching `Crypt*` first so an upgrade does not leave two.

If your management system evaluates an "installs" check, note that the binary is
`C:\Program Files\Crypt\checkin.exe`.

## Intune proactive remediation

The third pattern, and the reason the exit codes exist in the shape they do. Detect
with `verify`, remediate with `escrow`, both in 64-bit system context.

Detection:

```powershell
& "C:\Program Files\Crypt\checkin.exe" verify
exit $LASTEXITCODE
```

Remediation:

```powershell
& "C:\Program Files\Crypt\checkin.exe" escrow
exit $LASTEXITCODE
```

Remediation-script settings that matter:

| Setting | Value |
|---|---|
| Run this script using the logged-on credentials | **No** |
| Enforce script signature check | Your call; the scripts above are trivial |
| Run script in 64-bit PowerShell | **Yes** |

With this pattern you do not need the scheduled task at all, and Intune's own
schedule becomes the frequency. Keep `key_escrow_interval_hours` low (1 is the
default) so a remediation run is not immediately short-circuited to `10`.

One wrinkle: a remediation run that exits `10` is reported as a failure by Intune's
default "0 = success" interpretation. If that noise matters, wrap it:

```powershell
& "C:\Program Files\Crypt\checkin.exe" escrow
if ($LASTEXITCODE -in @(0, 10)) { exit 0 } else { exit $LASTEXITCODE }
```

## What to monitor

| Signal | Where | Healthy |
|---|---|---|
| Task last result | `Get-ScheduledTaskInfo` | `0` or `10` |
| Last escrow time | `C:\ProgramData\ManagedEncryption\last_escrow.txt` | Within a small multiple of your interval |
| Escrow success line | `logs\<yyyy-MM-dd>\crypt-escrow.log` | `Key escrowed successfully` |
| Fleet coverage | Crypt Server | A record per active serial |

The most useful fleet-level check is not on the client at all: compare the set of
serials the server holds keys for against the set of devices your inventory says
should be escrowing. A device whose task silently exits `6` every hour looks
perfectly healthy from the outside.

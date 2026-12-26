# Logging

## Location

Each run writes into a directory named for the day, under a log root:

```text
C:\ProgramData\ManagedEncryption\logs\2026-04-11\crypt-escrow.log
C:\ProgramData\ManagedEncryption\logs\2026-04-11\events.jsonl
```

The day directory is the unit of a session. This tool runs at boot and on every
escrow, far too often to justify a directory per run, so every run on a given day
appends to that day's pair of files. Runs are told apart by the `pid` and
`invocation_id` fields of the event stream.

| Item | Value |
|---|---|
| Log root (default) | `C:\ProgramData\ManagedEncryption\logs` |
| Day directory | The run's local start date, `yyyy-MM-dd` |
| Human-readable log | `crypt-escrow.log` |
| Structured event stream | `events.jsonl` |

The `logging.file_path` setting (`LogFilePath`, `CRYPT_LOG_FILE_PATH`, or YAML) overrides this. It is still given as a full
path to a file, but only its directory and its file name are used: the directory
becomes the log root and the file name is placed inside the day directory. So
`D:\logs\crypt.log` produces `D:\logs\2026-04-11\crypt.log`, with
`events.jsonl` beside it. The day directory is created at startup if it does not exist.

Do not put a date in `file_path`. The day already lives in the directory name, and
an earlier version that dated the file name is exactly what broke retention: Serilog
appended *its own* date on top, producing names like
`CryptEscrow_2026030220260302.log`, and because every day produced a different base
name the retention limit only ever saw a set of one file and deleted nothing. One
machine accumulated 179 daily files against a limit of 30.

## Retention

Serilog's own rolling is switched off — `RollingInterval.Infinite` on both sinks —
because the day is the directory, not a suffix on a name. Retention is instead a
sweep of the log root, run once at startup before the file sinks are attached.

| Property | Value |
|---|---|
| Rolling | Off. One `crypt-escrow.log` and one `events.jsonl` per day directory. |
| Kept | Day directories dated within `logging.retained_days`, default `30` |
| Cutoff | Today's local date minus `retained_days` |
| Also swept | Any `*.log` file sitting loose in the log root whose last-write time is older than the same cutoff |
| Failure behaviour | Best-effort. A directory that cannot be deleted is skipped and never fails a run. |
| Sharing | `shared: true` on both sinks, so concurrent runs can write the same files |

A directory in the log root whose name does not parse as `yyyy-MM-dd` is left
alone. The loose-file sweep exists to clean up the flat layout the previous scheme
left behind — after one run past the retention window, a machine upgraded from the
old scheme has no stray root-level logs remaining.

The old flat path `C:\ProgramData\ManagedEncryption\logs\crypt-escrow.log` is
**not** a supported fallback. Nothing writes there any more, and anything already
there is deleted once it ages past the window.

## Levels

The `logging.level` setting (`LogLevel`, `CRYPT_LOG_LEVEL`, or YAML), case-insensitive,
whitespace trimmed:

| Configured value | Effective level |
|---|---|
| `VERBOSE` | Verbose |
| `DEBUG` | Debug |
| `INFO`, `INFORMATION` | Information |
| `WARN`, `WARNING` | Warning |
| `ERROR` | Error |
| `FATAL` | Fatal |
| anything else, or unset | Information |

An unrecognised value falls back to Information rather than silencing the log. That
is deliberate: a typo in the level should not make a machine stop reporting.

`-v` / `--verbose` on any command lowers the level to Debug for that run, for both
the console and the file. It never *raises* it — a config already at Debug or
Verbose is left where it is. The flag is detected by scanning raw arguments before
the parser runs, so it applies to startup output too.

```powershell
checkin escrow --verbose
```

## Format

Three sinks. The console and the day log carry rendered text; `events.jsonl` carries
one JSON object per line.

Console:

```text
[HH:mm:ss] [INF] message
```

`crypt-escrow.log`:

```text
[yyyy-MM-dd HH:mm:ss] LEVEL message
```

Timestamps are local time. File level names come from a small enricher that pads
them to a fixed width, giving `DEBUG`, `INFO `, `WARN `, `ERROR`.

## The event stream

`events.jsonl` is the machine-readable half of the same log: one JSON object per
line, in the field names every managed tool's event stream uses, so a fleet sweep
reads this tool the same way it reads the rest. It is written by hand rather than by
Serilog's compact formatter, which emits its own `@t`/`@m`/`@l` names — a different
contract.

One record, wrapped here for reading but emitted on a single line:

```json
{"timestamp":"2026-04-11T08:00:04.912-07:00","level":"INFO","event_type":"message","tool":"crypt-escrow","pid":"7412","invocation_id":"6d1f0b1c-2c84-4a0a-9d0e-8f2b4d5c7a31","message":"Key escrowed successfully"}
```

| Field | Always present | Value |
|---|---|---|
| `timestamp` | yes | Local time, `yyyy-MM-ddTHH:mm:ss.fffzzz`, with the UTC offset |
| `level` | yes | `DEBUG`, `INFO`, `WARN` or `ERROR`. Unpadded, unlike the text log. |
| `event_type` | yes | `error` when `level` is `ERROR`, otherwise `message` |
| `tool` | yes | Always `crypt-escrow` |
| `pid` | yes | Process id of the run |
| `invocation_id` | yes | A GUID generated once per process |
| `message` | yes | The rendered message, same text as the day log |
| `error` | only on an exception | The full exception `ToString()`, newlines escaped |

Every value is a JSON string, including `pid`. There are no nested objects and no
structured properties beyond these — the message is rendered before it is written.
Control characters, quotes and backslashes are escaped, so a record is always one
physical line.

`invocation_id` is the way to pull a single run out of a day that holds many:

```powershell
Get-Content 'C:\ProgramData\ManagedEncryption\logs\2026-04-11\events.jsonl' |
  ConvertFrom-Json | Group-Object invocation_id | Sort-Object Name
```

Every error a day produced, across all runs:

```powershell
Get-Content 'C:\ProgramData\ManagedEncryption\logs\2026-04-11\events.jsonl' |
  ConvertFrom-Json | Where-Object event_type -eq 'error'
```

## Startup sequence

The logger is built twice. First, console-only at Information (or Debug with `-v`),
before the config file is read — so a failure to load or parse `config.yaml` is
still visible. Then the logging settings are applied, retention runs, and the day log and
event stream sinks are added.

Consequence: the very first moments of a run, including a "failed to load config"
warning, appear on the console but may not reach the file.

## What a successful escrow looks like

At the default Information level, a first escrow on a machine:

```text
[2026-04-11 08:00:01] INFO  Starting BitLocker key escrow to https://crypt.example.com
[2026-04-11 08:00:03] INFO  Device: EXAMPLE0001 (WKS-EXAMPLE-01), User: CONTOSO\jdoe
[2026-04-11 08:00:03] INFO  Sending key to Crypt Server: https://crypt.example.com/checkin/
[2026-04-11 08:00:04] INFO  Key escrowed successfully
```

Exit code `0`. Note there is no line containing the recovery password — it is never
logged at any level.

A subsequent run inside the interval window:

```text
[2026-04-11 08:30:00] INFO  Starting BitLocker key escrow to https://crypt.example.com
[2026-04-11 08:30:01] INFO  Escrow interval not elapsed. Last escrow: 04/11/2026 08:00:04 +00:00, Next escrow: 04/11/2026 09:00:04 +00:00
```

Exit code `10`. Healthy.

A run where the marker matches and the server confirms:

```text
[2026-04-11 09:00:00] INFO  Starting BitLocker key escrow to https://crypt.example.com
[2026-04-11 09:00:02] INFO  Key already escrowed and verified on server (protector: {00000000-0000-0000-0000-000000000000})
```

Exit code `10`. Also healthy.

## What a rotation looks like

Triggered by the server, with auto-rotate and cleanup on:

```text
[2026-04-11 10:00:04] INFO  Key escrowed successfully
[2026-04-11 10:00:04] WARN  Server requested key rotation
[2026-04-11 10:00:04] INFO  Auto-rotating key...
[2026-04-11 10:00:05] INFO  Starting key rotation on C:
[2026-04-11 10:00:06] INFO  Current protector: {00000000-0000-0000-0000-000000000000}
[2026-04-11 10:00:06] INFO  Creating new recovery password protector on C:
[2026-04-11 10:00:09] INFO  Created protector: {11111111-1111-1111-1111-111111111111}
[2026-04-11 10:00:09] INFO  Created new protector: {11111111-1111-1111-1111-111111111111}
[2026-04-11 10:00:10] INFO  Sending key to Crypt Server: https://crypt.example.com/checkin/
[2026-04-11 10:00:11] INFO  New key escrowed successfully
[2026-04-11 10:00:12] INFO  Removing protector {00000000-0000-0000-0000-000000000000} from C:
[2026-04-11 10:00:13] INFO  Removed protector {00000000-0000-0000-0000-000000000000}
[2026-04-11 10:00:13] INFO  Removed 1 old protector(s)
[2026-04-11 10:00:13] INFO  Key rotation completed successfully
```

`Server requested key rotation` is logged at Warning rather than Information, so it
stands out even in a Warning-level log. It is not an error.

## What failures look like

Not elevated — exit `6`:

```text
[2026-04-11 08:00:01] ERROR Administrator privileges required to access BitLocker. Please run as administrator.
```

No server URL — exit `4`:

```text
[2026-04-11 08:00:01] ERROR No server URL configured. Use --server, config file, or CRYPT_ESCROW_SERVER_URL environment variable.
```

BitLocker not enabled — exit `1`:

```text
[2026-04-11 08:00:03] WARN  BitLocker is not enabled on C:
```

Encrypted, but no recovery password protector — exit `2`:

```text
[2026-04-11 08:00:03] ERROR No recovery password protector found on C:
```

Server unreachable — three attempts, then exit `3`:

```text
[2026-04-11 08:00:35] WARN  Checkin attempt 1 failed: No such host is known. (crypt.example.com:443)
[2026-04-11 08:01:10] WARN  Checkin attempt 2 failed: No such host is known. (crypt.example.com:443)
[2026-04-11 08:01:50] WARN  Checkin attempt 3 failed: No such host is known. (crypt.example.com:443)
[2026-04-11 08:01:50] ERROR All checkin attempts failed
[2026-04-11 08:01:50] ERROR Failed to escrow key to Crypt Server
```

Rejected by the server — exit `7`, no retries:

```text
[2026-04-11 08:00:04] ERROR Authentication failed (401): <server response body>
[2026-04-11 08:00:04] ERROR Authentication error: API key required. Add 'auth.api_key' to config.yaml or set CRYPT_API_KEY environment variable.
```

Certificate validation switched off — worth alerting on:

```text
[2026-04-11 08:00:01] WARN  TLS certificate validation disabled
```

mTLS on but no usable certificate:

```text
[2026-04-11 08:00:01] WARN  mTLS enabled but no valid certificate found
```

Rotation could not create a protector — exit `5`:

```text
[2026-04-11 10:00:09] ERROR Failed to create new recovery protector
```

## Useful Debug lines

At Debug you additionally get the config source of each policy value, the BitLocker
volume summary, the verify URL, the resolved serial and its source, retry delays,
and the server response body, redacted:

```text
[2026-04-11 08:00:02] DEBUG Found ServerUrl in policy
[2026-04-11 08:00:03] DEBUG Device serial (ComputerSystemProduct): EXAMPLE0001
[2026-04-11 08:00:03] DEBUG BitLocker status: FullyEncrypted, Protectors: 1
[2026-04-11 08:00:03] DEBUG API key authentication configured with header: X-API-Key
[2026-04-11 08:00:04] DEBUG Server response: {"serial":"EXAMPLE0001","rotation_required":false}
```

`Found <name> in policy` / `in MDM policy` / `in machine settings` is the fastest way to
prove where a setting actually came from.

The server response body is logged with anything shaped like a recovery password
redacted. The request
body is never logged.

## Reading the log

Tail today's live file:

```powershell
Get-Content "C:\ProgramData\ManagedEncryption\logs\$(Get-Date -Format 'yyyy-MM-dd')\crypt-escrow.log" -Tail 50 -Wait
```

Find every escrow success in the retained set:

```powershell
Select-String -Path 'C:\ProgramData\ManagedEncryption\logs\*\crypt-escrow.log' -Pattern 'Key escrowed successfully'
```

Find machines that have TLS validation disabled:

```powershell
Select-String -Path 'C:\ProgramData\ManagedEncryption\logs\*\crypt-escrow.log' -Pattern 'TLS certificate validation disabled'
```

The same question against the structured stream, which is what to reach for when the
answer has to be counted or joined rather than eyeballed:

```powershell
Get-ChildItem 'C:\ProgramData\ManagedEncryption\logs\*\events.jsonl' |
  Get-Content | ConvertFrom-Json |
  Where-Object message -match 'TLS certificate validation disabled'
```

Note the extra path segment: a glob written against the log root alone now matches
nothing, because no log sits directly in it.

# Configuration

## Where settings come from

Every setting is resolved independently, highest source wins:

1. **Command-line option** — only for the handful of settings that have one
   (`--server`, `--drive`, `--skip-cert-check`, `--force`, `--cleanup`, `--verbose`).
2. **Registry policy** — the Group Policy path first, then the MDM PolicyManager
   path.
3. **Machine settings** — `HKLM\SOFTWARE\Crypt\ManagedEncryption\Settings`, written
   by `checkin config set` and by the settings app.
4. **Environment variable** — the `CRYPT_*` variable for the setting.
5. **YAML file** — `C:\ProgramData\ManagedEncryption\config.yaml`, only if it is
   trusted.

If none of them supply a value, the built-in default applies.

Environment variables never override policy or machine settings. A `config.yaml`
that a non-administrator could write is ignored and the reason is logged; see
[Security Model](Security-Model#data-folder).

The API key has one more place: a protected registry key, described under
[API key storage](#api-key-storage).

## Config file

Location: `C:\ProgramData\ManagedEncryption\config.yaml`. It is optional and is the
lowest-priority source: neither the installer nor `checkin config set` creates it.
Keys use snake_case. Unknown keys are ignored rather than rejected, so a typo is
silent.

### `server`

| Key | Type | Default | Notes |
|---|---|---|---|
| `url` | string | none | Crypt Server base URL. Trailing `/` is trimmed. Required. |
| `verify_ssl` | bool | `true` | Set `false` to disable TLS validation. This is the YAML key that feeds `skip_cert_check`. |
| `timeout_seconds` | int | `30` | Parsed into the model but **not currently applied** — the HTTP client hard-codes a 30 s timeout. |
| `retry_attempts` | int | `3` | Parsed into the model but **not currently applied** — the checkin retry count is hard-coded to 3. |
| `auth` | map | — | See below. |

### `server.auth`

| Key | Type | Default | Notes |
|---|---|---|---|
| `api_key` | string | none | Sent as a request header on every call. |
| `api_key_header` | string | `X-API-Key` | Header name for `api_key`. |
| `use_mtls` | bool | `false` | Master switch for client-certificate auth. With this `false`, no certificate is loaded regardless of the other keys. |
| `certificate_subject` | string | none | Subject (CN) to find in the Windows certificate store. |
| `certificate_thumbprint` | string | none | Thumbprint to find in the store. Tried before subject. Spaces are stripped, case-insensitive. |
| `certificate_store_location` | string | `LocalMachine` | `LocalMachine` or `CurrentUser`. Anything else falls back to `LocalMachine`. |
| `certificate_store_name` | string | `My` | `My`, `Root`, `TrustedPeople`, `TrustedPublisher`. Anything else falls back to `My`. |
| `pfx_path` | string | none | Path to a PKCS#12 file. |
| `pfx_password_credential` | string | none | Name of a **generic Windows Credential Manager** entry whose password is the PFX passphrase. Omit for a passphrase-less PFX. |
| `client_cert_path` | string | none | Path to a PEM certificate. Must be paired with `client_key_path`. |
| `client_key_path` | string | none | Path to the matching unencrypted PEM private key. |

### `escrow`

| Key | Type | Default | Notes |
|---|---|---|---|
| `secret_type` | string | `recovery_key` | Parsed into the model but **not currently applied** — the value sent to the server is always `recovery_key`. |
| `auto_rotate` | bool | `true` | When the server answers `rotation_required: true`, immediately run a rotation. |
| `cleanup_old_protectors` | bool | `true` | After a rotation, remove every other RecoveryPassword protector on the volume. |
| `key_escrow_interval_hours` | int | `1` | Minimum hours between escrow runs. A run inside the window exits `10` without contacting the server. `--force` bypasses it. |
| `validate_key` | bool | `true` | Read by the config layer but **no code path consumes it yet**. |
| `skip_users` | list of strings | none | Read by the config layer but **no code path consumes it yet**. |
| `post_run_command` | string | none | Read by the config layer but **no code path consumes it yet**. |

The three "not consumed yet" settings exist to mirror the Mac Crypt client's
`ValidateKey`, `SkipUsers` and `PostRunCommand` preferences. They parse and they
round-trip through every source, but nothing acts on them in this version. Do not
rely on them for enforcement.

### `logging`

| Key | Type | Default | Notes |
|---|---|---|---|
| `level` | string | `INFO` | `VERBOSE`, `DEBUG`, `INFO`/`INFORMATION`, `WARN`/`WARNING`, `ERROR`, `FATAL`. Case-insensitive. An unrecognised value silently becomes `INFO`. |
| `file_path` | string | `C:\ProgramData\ManagedEncryption\logs\crypt-escrow.log` | Full path to a log file. Only its directory and file name are used: the directory becomes the log root, and the file name is written inside a `yyyy-MM-dd` day directory under it. |
| `retained_days` | int | `30` | Days of day directories kept. Older ones are deleted whole. |

`file_path` keeps its old spelling for compatibility with existing configs, but the file no longer sits where the value literally points.
`C:\ProgramData\ManagedEncryption\logs\crypt-escrow.log` resolves to
`C:\ProgramData\ManagedEncryption\logs\2026-04-11\crypt-escrow.log`, with
`events.jsonl` beside it. Do not put a date in the value — the day directory already
supplies one. See [Logging](Logging).

## Worked example

A complete file using API-key auth, a two-hour escrow interval and debug logging.
The first elevated run moves `api_key` out of the file into the protected store:

```yaml
server:
  url: https://crypt.example.com
  verify_ssl: true
  timeout_seconds: 30
  retry_attempts: 3
  auth:
    api_key: REPLACE_WITH_YOUR_API_KEY
    api_key_header: X-API-Key
    use_mtls: false

escrow:
  secret_type: recovery_key
  auto_rotate: true
  cleanup_old_protectors: true
  key_escrow_interval_hours: 2
  validate_key: true
  skip_users:
    - CONTOSO\svc-imaging
  post_run_command: null

logging:
  level: DEBUG
  file_path: C:\ProgramData\ManagedEncryption\logs\crypt-escrow.log
  retained_days: 30
```

The same file with mutual TLS from the Windows certificate store instead of an API
key:

```yaml
server:
  url: https://crypt.example.com
  verify_ssl: true
  auth:
    use_mtls: true
    certificate_thumbprint: REPLACE_WITH_YOUR_THUMBPRINT
    certificate_store_location: LocalMachine
    certificate_store_name: My

escrow:
  auto_rotate: true
  cleanup_old_protectors: true
  key_escrow_interval_hours: 1

logging:
  level: INFO
  retained_days: 30
```

## Environment variables

| Variable | Maps to | Parsing |
|---|---|---|
| `CRYPT_ESCROW_SERVER_URL` | `server.url` | any non-blank string |
| `CRYPT_ESCROW_SKIP_CERT_CHECK` | inverse of `server.verify_ssl` | `true`/`false` or an integer (0 = false); anything else is ignored, not treated as false |
| `CRYPT_ESCROW_AUTO_ROTATE` | `escrow.auto_rotate` | boolean, as above |
| `CRYPT_ESCROW_CLEANUP_OLD_PROTECTORS` | `escrow.cleanup_old_protectors` | boolean, as above |
| `CRYPT_KEY_ESCROW_INTERVAL` | `escrow.key_escrow_interval_hours` | `int.TryParse` |
| `CRYPT_VALIDATE_KEY` | `escrow.validate_key` | boolean, as above |
| `CRYPT_SKIP_USERS` | `escrow.skip_users` | comma-separated, entries trimmed, blanks dropped |
| `CRYPT_POST_RUN_COMMAND` | `escrow.post_run_command` | any non-blank string |
| `CRYPT_API_KEY` | `server.auth.api_key` | any non-blank string |
| `CRYPT_API_KEY_HEADER` | `server.auth.api_key_header` | any non-blank string |
| `CRYPT_USE_MTLS` | `server.auth.use_mtls` | boolean, as above |
| `CRYPT_CERT_SUBJECT` | `server.auth.certificate_subject` | any non-blank string |
| `CRYPT_CERT_THUMBPRINT` | `server.auth.certificate_thumbprint` | any non-blank string |
| `CRYPT_PFX_PATH` | `server.auth.pfx_path` | any non-blank string |
| `CRYPT_PFX_PASSWORD_CRED` | `server.auth.pfx_password_credential` | any non-blank string |
| `CRYPT_CLIENT_CERT_PATH` | `server.auth.client_cert_path` | any non-blank string |
| `CRYPT_CLIENT_KEY_PATH` | `server.auth.client_key_path` | any non-blank string |
| `CRYPT_CERT_STORE_LOCATION` | `server.auth.certificate_store_location` | any non-blank string |
| `CRYPT_CERT_STORE_NAME` | `server.auth.certificate_store_name` | any non-blank string |
| `CRYPT_LOG_LEVEL` | `logging.level` | any non-blank string |
| `CRYPT_LOG_FILE_PATH` | `logging.file_path` | any non-blank string |
| `CRYPT_LOG_RETAINED_DAYS` | `logging.retained_days` | integer |

Setting a machine-scoped variable so a `SYSTEM` scheduled task sees it:

```powershell
setx CRYPT_ESCROW_SERVER_URL "https://crypt.example.com" /M
```

## Registry policy (CSP / OMA-URI)

Two paths are read, in this order — Group Policy first, MDM PolicyManager second:

```text
HKLM\SOFTWARE\Policies\Crypt\ManagedEncryption
HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Crypt~Policy~ManagedEncryption
```

`REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD` and `REG_QWORD` are all understood. An empty
or whitespace-only string counts as unset. `REG_BINARY` and `REG_MULTI_SZ` are
ignored. Booleans accept `true`/`false` as a string or `1`/`0` as a DWORD; integers
accept either form.

| Value name | Type | Maps to |
|---|---|---|
| `ServerUrl` | `REG_SZ` | `server.url` |
| `SkipCertCheck` | `REG_SZ` / `REG_DWORD` | inverse of `server.verify_ssl` |
| `AutoRotate` | `REG_SZ` / `REG_DWORD` | `escrow.auto_rotate` |
| `CleanupOldProtectors` | `REG_SZ` / `REG_DWORD` | `escrow.cleanup_old_protectors` |
| `KeyEscrowIntervalHours` | `REG_SZ` / `REG_DWORD` | `escrow.key_escrow_interval_hours` |
| `ValidateKey` | `REG_SZ` / `REG_DWORD` | `escrow.validate_key` |
| `SkipUsers` | `REG_SZ` | `escrow.skip_users`, comma-separated |
| `PostRunCommand` | `REG_SZ` | `escrow.post_run_command` |
| `ApiKey` | `REG_SZ` | `server.auth.api_key` |
| `ApiKeyHeader` | `REG_SZ` | `server.auth.api_key_header` |
| `UseMtls` | `REG_SZ` / `REG_DWORD` | `server.auth.use_mtls` |
| `CertificateSubject` | `REG_SZ` | `server.auth.certificate_subject` |
| `CertificateThumbprint` | `REG_SZ` | `server.auth.certificate_thumbprint` |
| `PfxPath` | `REG_SZ` | `server.auth.pfx_path` |
| `PfxPasswordCredential` | `REG_SZ` | `server.auth.pfx_password_credential` |
| `ClientCertPath` | `REG_SZ` | `server.auth.client_cert_path` |
| `ClientKeyPath` | `REG_SZ` | `server.auth.client_key_path` |
| `CertificateStoreLocation` | `REG_SZ` | `server.auth.certificate_store_location` |
| `CertificateStoreName` | `REG_SZ` | `server.auth.certificate_store_name` |
| `LogLevel` | `REG_SZ` | `logging.level` |
| `LogFilePath` | `REG_SZ` | `logging.file_path` |
| `LogRetainedDays` | `REG_SZ` / `REG_DWORD` | `logging.retained_days` |

The machine settings key uses the same value names.

An ADMX policy template covering every setting is in `resources/`
(`Crypt.admx` with `en-US\Crypt.adml`), and releases attach it as
`Crypt-PolicyTemplates.zip`. It works with Group Policy, Intune Import ADMX and
ADMX ingestion (app name `Crypt`, setting type `Policy`).

There is deliberately **no** registry value for the PFX passphrase itself. It comes
only from Credential Manager.

An Intune Custom OMA-URI setting for the server URL:

| Field | Value |
|---|---|
| OMA-URI | `./Device/Vendor/MSFT/Registry/HKLM/SOFTWARE/Policies/Crypt/ManagedEncryption/ServerUrl` |
| Data type | String |
| Value | `https://crypt.example.com` |

The same settings via a PowerShell platform script, running in system context:

```powershell
$key = 'HKLM:\SOFTWARE\Policies\Crypt\ManagedEncryption'
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name 'ServerUrl' -Value 'https://crypt.example.com' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'AutoRotate' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $key -Name 'KeyEscrowIntervalHours' -Value 1 -PropertyType DWord -Force | Out-Null
```

Read back what policy is actually in place:

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Crypt\ManagedEncryption'
```

## Authentication

### API key storage

An API key is kept in `HKLM\SOFTWARE\Crypt\ManagedEncryption\Secrets`, which only
SYSTEM and Administrators can read. Every elevated run moves a key it finds in
policy, the machine settings key, the `CRYPT_API_KEY` machine environment variable
or `config.yaml` into it and removes the readable copy. A policy value is blanked
rather than deleted, so the setting still shows as managed, and a lower source never
replaces a key that came from policy. A standard user's process cannot read the
store and treats the key as unset.

`checkin config set server.auth.api_key` writes straight to the store from an
elevated prompt, unless policy sets the key.

### Client certificates

Three client-certificate strategies exist, tried in this order and stopping at the
first that yields a certificate. They only run at all when `use_mtls` is true.

| Order | Strategy | Configured by | Key protection |
|---|---|---|---|
| 1 | Windows certificate store | `certificate_thumbprint`, else `certificate_subject` | DPAPI; can be marked non-exportable at import |
| 2 | PFX file + Credential Manager passphrase | `pfx_path` + `pfx_password_credential` | Encrypted at rest; passphrase DPAPI-protected |
| 3 | PEM cert + PEM key | `client_cert_path` + `client_key_path` | **Plaintext key on disk**, filesystem ACLs only |

Strategy 1 short-circuits when neither thumbprint nor subject is set, so a file-based
deployment does not pay for a store lookup or produce misleading warnings. When
matching by subject, only certificates that have a private key are considered and the
one with the latest expiry wins; when matching by thumbprint, expiry is not checked.

Provision the PFX passphrase into Credential Manager once, as the account the tool
runs under:

```cmd
cmdkey /generic:CryptPfxPassword /user:cryptescrow /pass:<pfx-passphrase>
```

Then reference the target name:

```yaml
server:
  auth:
    use_mtls: true
    pfx_path: C:\CryptCerts\client.pfx
    pfx_password_credential: CryptPfxPassword
```

The supported secure home for a client private key is the Windows certificate store:
import it into `LocalMachine\My`, marked non-exportable, and select it by thumbprint
or subject. The PFX passphrase belongs in Credential Manager, as above. Do not keep a
PEM key or a PFX file in `C:\ProgramData\ManagedEncryption`. If a file is
unavoidable, keep it in a folder of your own that only SYSTEM and Administrators can
access.

Credential Manager entries are per-user. A task running as `SYSTEM` reads
`SYSTEM`'s credential store, so the entry must have been created in that context —
see [Troubleshooting](Troubleshooting#mtls-and-certificates).

## `checkin config set`

`config set` writes one value to
`HKLM\SOFTWARE\Crypt\ManagedEncryption\Settings` and needs an elevated prompt. The
API key goes to the protected store instead.

```powershell
checkin config set escrow.key_escrow_interval_hours 2
```

It accepts these keys, or their registry value names from the table above:

| Section | Keys |
|---|---|
| `server` | `url`, `skip_cert_check`, `verify_ssl` (stored as the inverse `SkipCertCheck`) |
| `server.auth` | `api_key`, `api_key_header`, `use_mtls`, `certificate_subject`, `certificate_thumbprint`, `certificate_store_location`, `certificate_store_name`, `client_cert_path`, `client_key_path`, `pfx_path`, `pfx_password_credential` |
| `escrow` | `auto_rotate`, `cleanup_old_protectors`, `key_escrow_interval_hours`, `validate_key`, `skip_users`, `post_run_command` |
| `logging` | `level`, `file_path`, `retained_days` |

Booleans take `true`/`false` or an integer, and number settings take a whole number.
Anything else, including `server.timeout_seconds`, is reported as an error, and the
process still exits 0. A value that policy also sets is saved with a warning, and
policy keeps precedence.

## Managed Encryption Escrow app

`Managed Encryption Escrow.exe` is installed beside `checkin.exe`, with a Start menu
shortcut for every user.

| Tab | What it does |
|---|---|
| Prefs | Shows and edits the settings. Fields set by policy are gray and read-only. Save asks for administrator approval. Secrets show only whether they are saved, and only to an administrator. A read-only Services card shows the scheduled task. |
| Run | **Escrow now**, **Verify escrow** and **Rotate key**, run as administrator, with the log streamed into the window. |
| Logs | The day logs, newest first, with a filter. |

In release `2026.12.11.1652`, Prefs is read-only until **Unlock** relaunches the app
elevated, and there is no Services card.

## TLS validation key trap

`skip_cert_check` is a CLI flag, an environment variable and a registry value — but
it is **not** a YAML key. In YAML, the setting is `server.verify_ssl`, and the tool
treats "skip the check" as `verify_ssl == false`. To disable validation from YAML,
write `verify_ssl: false`. `--skip-cert-check` can only turn validation off for one
run.

Disabling TLS validation is a lab-only setting. See
[Security Model](Security-Model).

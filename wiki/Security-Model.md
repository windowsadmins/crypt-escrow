# Security Model

This tool moves BitLocker recovery keys off the machine and into a central escrow
service. That is useful and it is also, unavoidably, a system that concentrates the
means of decrypting every disk in the fleet into one server. This page states
plainly what it handles, where that data goes, and what you are responsible for.

Read it before deploying. The same reasoning applies to Crypt2 and FileVault on
macOS; nothing here is new if you already run Crypt Server, but the Windows
specifics differ.

## What leaves the machine

Exactly five fields, in the body of a `POST` to `/checkin/`:

| Field | Sensitivity | Notes |
|---|---|---|
| `recovery_password` | **High** — this is the secret | The 48-digit BitLocker numerical recovery password for the chosen protector |
| `serial` | Low | Device identity; the key the server files it under |
| `username` | Low, but personal data | Owner of `explorer.exe`, or the process identity for an unattended run |
| `macname` | Low | Windows computer name |
| `secret_type` | None | Constant `recovery_key` |

Nothing else is transmitted. No disk contents, no inventory, no BitLocker
configuration, no certificate material, no logs. The `verify` endpoint sends only
the serial and the secret type — no key.

The protector GUID stays local. The server never sees which protector on the volume
a given key belongs to.

## What is stored, and where

### On the machine

The tool's files live in `C:\ProgramData\ManagedEncryption\`.

| File | Contains secrets? | Detail |
|---|---|---|
| `escrow.marker` | No | The GUID of the last escrowed protector. A GUID, not a key. |
| `last_escrow.txt` | No | UTC timestamp of the last successful escrow. |
| `config.yaml` | Only until migrated | An `auth.api_key` written here is moved to the protected store by the next elevated run. |
| `logs\<yyyy-MM-dd>\crypt-escrow.log` | No | Recovery passwords are never logged, at any level. |
| `logs\<yyyy-MM-dd>\events.jsonl` | No | Carries the same rendered messages as the day log, and no more. |

Settings and credentials live in the registry:

| Key | Contents |
|---|---|
| `HKLM\SOFTWARE\Crypt\ManagedEncryption\Settings` | Machine settings. Only administrators can write it. |
| `HKLM\SOFTWARE\Crypt\ManagedEncryption\Secrets` | The API key. Only SYSTEM and Administrators can read or write it. |

**The recovery password itself is never written to disk by this tool.** It is read
from BitLocker into memory, form-encoded, sent, and dropped when the process exits.
It does not appear in the marker, the log, the console output, or a crash dump the
tool produces.

Windows itself, of course, still holds the key — that is what a BitLocker protector
*is*. This tool does not change the machine's own exposure; it adds a copy on the
server.

### Data folder

The installer locks `C:\ProgramData\ManagedEncryption\`: SYSTEM and Administrators
have full control, Users read, and nothing is inherited from `ProgramData`. Key files
(`.pfx`, `.p12`, `.pem`, `.key`) are restricted to SYSTEM and Administrators, and the
installer never widens who can read a file that had its own permissions. Every run
as `SYSTEM` repairs that lock. Links inside the folder are removed, and files owned by
an individual account get Administrators as their owner. On the first lockdown of a
folder that was open to every user, an entry whose owner cannot be resolved as an
administrator is moved to `quarantine\<timestamp>` and logged, never deleted.

`config.yaml`, `escrow.marker` and `last_escrow.txt` are used only when the folder is
locked and no non-administrator can change the file. Links are refused. An untrusted
file is ignored and the reason is logged.

Nothing secret belongs in this folder, including PEM keys and PFX files. A client key
that has been stored as a file here should be reissued.

### On the server

The server holds a recovery key per device, per secret type, along with whatever
metadata Crypt Server records. That store is the crown jewels of the deployment.
Protecting it is a server-side responsibility and is discussed at the bottom of
this page.

### In the log

The log records the protector GUID, the serial, the machine name, the username, the
server URL and the outcome. At Debug level it additionally records the raw JSON
*response* from the server — with anything shaped like a recovery password redacted — and the verify URL,
which contains the serial. It never records the request body.

A log at Debug on a shared machine still discloses which user was logged in when,
and which device serial checked in. Treat the log as operational data, not as
public.

## Credential handling

| Secret | Best home | Why |
|---|---|---|
| API key | The protected `Secrets` key | Readable only by SYSTEM and Administrators. Deliver it by MDM policy or `checkin config set server.auth.api_key`; the tool moves it there |
| Client certificate private key | Windows certificate store | DPAPI-protected, can be marked non-exportable at import, tied to the machine, renewable through your PKI |
| PFX passphrase | Windows Credential Manager | DPAPI-protected; the tool reads it via `CredReadW` and it never touches YAML, environment variables or the registry |
| PEM private key | Last resort only | Unencrypted on disk, protected only by the file ACL |

The three mTLS strategies are tried most-secure-first for exactly this reason: a
deployment that has a store certificate available never falls back to a file. Use the
certificate store. If a key file is unavoidable, keep it in a folder of your own that
only SYSTEM and Administrators can access, not in
`C:\ProgramData\ManagedEncryption`.

Credential Manager entries are per-account. An entry created in an interactive admin
session is not visible to a `SYSTEM` scheduled task. Provision it in the same
security context the task runs in, or the PFX strategy silently fails over to the
next one.

The API key is sent as a plain header value. It is confidential only because the
connection is TLS. That is the whole reason the next section matters.

## Transport security

- All traffic is HTTPS to the configured URL. The client sets no protocol floor of
  its own; the OS negotiates.
- Server certificates are validated against the machine trust store by default. An
  internal CA must be installed in `LocalMachine\Root` for an internal Crypt Server.
- Mutual TLS is available and is the strongest option: the server can then refuse to
  even talk to a device that cannot present an enrolled client certificate.
- **Disabling certificate validation disables the only thing protecting the key in
  transit.** `--skip-cert-check`, `CRYPT_ESCROW_SKIP_CERT_CHECK`, the `SkipCertCheck`
  policy value and `verify_ssl: false` all install a callback that accepts any
  server certificate, and log `TLS certificate validation disabled` at Warning.
  With it on, anything that can answer for the server's name receives real recovery
  keys. Use it to stand up a lab, never in production, and audit for it: grep the
  fleet's logs for that warning line.

There is no offline queue. If the server is unreachable the key is simply not
escrowed this run, and the next scheduled run tries again. No key is buffered to
disk waiting for connectivity.

## Privilege model

| Operation | Required privilege | Why |
|---|---|---|
| `escrow` | Administrator | Reading a recovery password from a protector requires it |
| `rotate` | Administrator | Creating and removing protectors requires it |
| `register-task` | Administrator | Creates a `SYSTEM` task with highest run level |
| `verify` | None, unless the server requires an API key or a restricted key file | Only the serial number and a network call, but a standard user cannot read the stored API key or a locked-down client key |
| `config show` | None | Reads config; prints no secrets |
| `config set` | Administrator | Writes under `HKLM\SOFTWARE\Crypt` |

`escrow` and `rotate` check `WindowsBuiltInRole.Administrator` before doing anything
and exit `6` if it is missing, rather than half-running.

The scheduled task the tool registers runs as `SYSTEM` with `/RL HIGHEST`. That is
the minimum that works — the key cannot be read otherwise — and it is worth being
explicit that a scheduled task capable of reading every recovery password on the
machine now exists on every managed device. Anyone who can modify that task
definition, or replace the binary it points at, can capture keys. Protect
`C:\Program Files\Crypt\` with the default Program Files ACL (administrators write,
users read) and do not relax it.

Code-sign the binary with your own certificate before fleet distribution. Release
artifacts from GitHub Actions are unsigned by design; signing them is how you get
tamper-evidence and how application control policies can allow-list them.

## Protecting the escrow server

The client is the easy half. Operational guidance for the server, in rough order of
importance:

1. **Treat the server as a tier-0 system.** It can decrypt every disk you escrow.
   Give it the same care as a domain controller or a PKI issuing CA: restricted
   admin population, separate credentials, no shared local accounts.
2. **Require authentication on escrow endpoints.** An unauthenticated `/checkin/`
   accepts writes from anything that can reach it. Prefer mutual TLS so device
   identity is cryptographic; an API key is a shared secret and rotates poorly.
3. **Restrict network reachability.** Managed clients need it; the general internet
   does not. Put it behind your VPN, a device-authenticated reverse proxy, or a
   conditional-access-gated gateway.
4. **Separate "escrow a key" from "read a key".** Devices only ever need to write
   and to ask a yes/no verify question. Reading a key back is a helpdesk action and
   should require a distinct, human, MFA-backed login with per-key authorisation.
5. **Make key retrieval auditable and rotating.** Crypt Server's rotation flag exists
   precisely so that a key, once viewed, is treated as burned: the next check-in
   replaces it. Keep `auto_rotate` on so that actually happens, and alert on devices
   that are flagged for rotation but never come back to rotate.
6. **Log and review retrievals.** Every read of a recovery key should produce a
   record naming who read it, for which device, and when. Review those records —
   an unexplained retrieval is an incident.
7. **Back up the escrow database, and encrypt the backups at least as well as the
   live store.** A backup of the escrow database is a backup of every key.
8. **Certificate hygiene.** Use a real certificate from a CA your fleet trusts, keep
   its private key on the server protected, and monitor expiry — an expired server
   certificate turns every device into a silent escrow failure unless someone
   "temporarily" sets `SkipCertCheck`, which is how that setting ends up permanent.
9. **Retention.** Decide how long escrowed keys for retired devices are kept, and
   enforce it. Old keys for machines that no longer exist are pure liability.

## Failure modes that matter for security

| Situation | What happens | Why it is safe (or not) |
|---|---|---|
| Server unreachable | Three attempts, then exit `3`; nothing cached | No key is written to disk waiting for a retry |
| Server returns 401/403 | No retries, exit `7` | Avoids hammering an auth-protected endpoint with a key payload |
| mTLS configured but no certificate found | Warning, request proceeds without a certificate | The *server* must reject it. Do not rely on the client to fail closed — configure the server to require client certificates |
| `SkipCertCheck` enabled | Warning logged, any server certificate accepted | Not safe. Audit for this line in fleet logs |
| Rotation interrupted after new key escrowed | Old protectors remain | Safe: extra valid recovery keys, never zero |
| Rotation interrupted before escrow | The new protector remains on the volume; nothing is removed | Safe: the previously escrowed protectors are untouched |
| Interval gate trips while server has no key | Exit `10` for up to `key_escrow_interval_hours` | The marker/verify handshake corrects this on the next eligible run; a low interval shortens the window |

## Reporting a security issue

Report suspected vulnerabilities privately through the repository's security
reporting channel on GitHub rather than opening a public issue, and please do not
include real recovery keys, serial numbers or server hostnames in the report.

# FAQ

### Do I need a separate Crypt Server for Windows?

No. This client speaks the same `/checkin/` and `/verify/` endpoints as the macOS
Crypt2 client, against the same Crypt Server instance. Windows devices appear
alongside your Macs, keyed by serial number.

### Does it enable BitLocker?

No. It escrows keys for volumes that are already encrypted and already have a
recovery password protector. Enforcing encryption is a job for BitLocker policy or
your MDM. This is a narrower tool than Crypt2, which can stand between a user and
their desktop until FileVault is on.

### The volume is encrypted but escrow exits `2`. Why?

Encrypted is not the same as escrowable. A TPM-only BitLocker volume has no
`RecoveryPassword` protector, and a recovery password is the only thing this tool
sends. Add one:

```powershell
Add-BitLockerKeyProtector -MountPoint C: -RecoveryPasswordProtector
```

In a fleet, do that through BitLocker policy at provisioning time.

### What exactly is sent to the server?

Five form fields: the recovery password, the device serial, the logged-in username,
the machine name, and the constant `recovery_key`. Nothing else. The protector GUID
stays local. Details in [Server API](Server-API); the fuller treatment is in
[Security Model](Security-Model).

### Is the recovery key ever written to disk locally?

Not by this tool. It is read from BitLocker into memory, sent, and dropped. The local
marker file holds only the protector GUID, and the log never contains key material at
any level — including `--verbose`.

### Why does it need administrator rights?

Reading a recovery password out of a BitLocker protector is privileged, as is adding
or removing one. `escrow` and `rotate` check up front and exit `6` rather than
half-running. `verify` needs no elevation when the server requires no API key and no restricted key file.

### Why is the binary called `checkin.exe` when the project is crypt-escrow?

To match the Mac Crypt client's `checkin`. The internal command name in help output
is `crypt`, so you will see `crypt escrow` in usage text while the file on disk is
`checkin.exe`. Same program.

### When does rotation happen?

When the server asks. Crypt Server flags a device once its key has been viewed or
handed out, and answers the next check-in with `rotation_required: true`. If
`escrow.auto_rotate` is on (the default), the client immediately creates a new
recovery protector, escrows it, and then removes the old ones. There is no
key-age policy and no scheduled rotation in the client.

### What happens if rotation is interrupted?

The new key is escrowed *before* any old protector is removed, so an interruption
leaves the machine with more valid recovery keys than it needs, never fewer. Extra
protectors stay until the next successful rotation with cleanup on.

### Almost every run exits `10`. Is something broken?

No. `10` is `AlreadyEscrowed` and it is a success state. With an hourly task and a
default one-hour interval, most runs will find nothing to do and exit in
milliseconds. Treat `0` and `10` as healthy.

### Should I run it hourly or daily?

Run frequently, gate with the interval. An hourly task with a modest
`key_escrow_interval_hours` gives a machine many chances to catch a window where the
server is reachable, at almost no cost — a skipped run is one file read. See
[Scheduling](Scheduling).

### Does it work on a machine with no TPM?

Yes, as far as this tool is concerned — it never touches the TPM. What a missing TPM
usually breaks is upstream: BitLocker policy requiring a TPM will not encrypt the
volume at all, and you land on exit `1`.

### Why is my device's serial `VM-<guid>` on the server?

Because the hardware reported a placeholder. `Win32_ComputerSystemProduct` and the
BIOS serial are both rejected when they read `System Serial Number`,
`To Be Filled By O.E.M.` or `Default string`, which is what most hypervisors report.
The fallback is `VM-<MachineGuid>` from the registry, and after that the machine
name. Run with `--verbose` to see which source won.

### Why is the escrowed username `NT AUTHORITY\SYSTEM`?

Because the run had no interactive session to attribute it to. The username is
resolved from the owner of `explorer.exe`; a `SYSTEM` scheduled task on a logged-out
machine falls back to the process identity.

### Why is the form field called `macname` if this is Windows?

It is the field name in the Crypt Server schema, shared with the Mac client. It
carries the Windows computer name. Not a bug.

### Can I use it with an API key instead of client certificates?

Yes. Set `server.auth.api_key` (or `CRYPT_API_KEY`, or the `ApiKey` policy value) and
it is sent as `X-API-Key` on every request. The header name is configurable. An
elevated run moves the key into a registry key only SYSTEM and Administrators can
read ([details](Configuration#api-key-storage)). Mutual
TLS is the stronger option — it lets the server refuse to talk to unenrolled devices
at all — but an API key is simpler to deploy.

### Where do I put the client certificate?

`LocalMachine\My`, selected by thumbprint or subject. That is the first strategy
tried and the recommended one: DPAPI-protected, can be marked non-exportable, and
renewable through your PKI. A certificate in `CurrentUser\My` for your admin account
is invisible to the `SYSTEM` task that actually runs escrow — the most common mTLS
misconfiguration. See [Configuration](Configuration#authentication).

### Is `--skip-cert-check` safe for internal servers?

No. It accepts any server certificate, which means anything that can answer for the
server's name receives real recovery keys. Use it to bring up a lab, then fix the
trust chain — install your internal CA root into `LocalMachine\Root` — and remove
the flag. Audit fleet logs for the `TLS certificate validation disabled` warning.

### Do `validate_key`, `skip_users` and `post_run_command` work?

They parse and round-trip through every configuration source, but **no code path
consumes them in this version**. They exist for parity with the Mac client's
preferences. Do not build a control around them.

### Why are `timeout_seconds` and `retry_attempts` ignored?

Same reason: they are in the model but not wired to the HTTP client, which uses a
hard-coded 30-second timeout and three attempts with 5 s and 10 s backoff. Both are
listed as open work in [Development](Development#contributing).

### Why does `config set` reject most of my keys?

It accepts every setting, listed in
[Configuration](Configuration#checkin-config-set), and needs an elevated prompt.
`server.timeout_seconds` is not accepted. Note it exits `0` even when it rejects a
key, so do not use it as a gate in a script.

### My Intune policy is set but the client ignores it.

Policy beats machine settings, environment variables and `config.yaml`; only a
command-line option overrides it. Run `checkin config show` to see the source of each
setting, and `--verbose` for the `Found <name> in policy` / `in MDM policy` lines.

### Are the GitHub release binaries signed?

No. They are built on a hosted runner with no certificate, and the release notes say
so and include the `signtool` recipe. Sign them with your own certificate before
fleet distribution — you want the tamper-evidence, and application control policies
need it.

### Does uninstalling remove the escrowed keys?

No. Uninstall removes the installed files and the Start menu shortcut. It leaves the
`PATH` entry, the scheduled task, `HKLM\SOFTWARE\Crypt`,
`C:\ProgramData\ManagedEncryption\`, the BitLocker protectors on the volume, and
every key already on the server. [Installation](Installation#uninstall) has the
cleanup commands.

### Can it escrow more than one volume?

One per run. `--drive` takes a single mount point and defaults to `C:`. Schedule a
second invocation for a data volume. Note the interval gate and the marker file are
global rather than per-drive, so two drives on a short interval will contend —
give the second one a separate schedule with `--force` if you need both reliably.

### Where are the logs?

Under a directory named for the day:
`C:\ProgramData\ManagedEncryption\logs\<yyyy-MM-dd>\crypt-escrow.log`, with the
structured `events.jsonl` stream beside it. Every run that day appends to both. Day
directories older than 30 days are deleted whole; `logging.retained_days` sets the
window. `--verbose` raises verbosity for one run; `logging.level` sets it
permanently. [Logging](Logging) shows what success and each failure mode look like.

# Server API

The client speaks the [Crypt Server](https://github.com/grahamgilbert/Crypt-Server)
API — the same two endpoints the macOS Crypt2 client uses. A server that already
accepts FileVault escrow from Macs accepts BitLocker escrow from this client without
server-side changes.

Base URL comes from configuration; a trailing `/` is trimmed before endpoints are
appended. Throughout this page the server is `https://crypt.example.com`.

## `POST /checkin/`

Escrows a recovery key. Body is `application/x-www-form-urlencoded`.

| Field | Source | Notes |
|---|---|---|
| `serial` | `DeviceInfoService.GetSerial()` | Device identity. `Win32_ComputerSystemProduct.IdentifyingNumber`, else BIOS serial, else `VM-<MachineGuid>`, else machine name. |
| `recovery_password` | BitLocker | The 48-digit numerical recovery password of the chosen RecoveryPassword protector. |
| `username` | `DeviceInfoService.GetCurrentUsername()` | Owner of `explorer.exe` as `DOMAIN\user`, else the identity of the running process. |
| `macname` | `Environment.MachineName` | The Windows computer name. The field is named `macname` because that is the field name in the Crypt Server schema; it is not Mac-specific. |
| `secret_type` | constant | Always `recovery_key` in this version. The `escrow.secret_type` config key parses but is not wired through. |

The protector GUID is deliberately **not** sent. It is only ever kept locally in the
marker file.

### Response

`application/json`, deserialised case-insensitively with a snake_case naming policy:

| Field | Type | Meaning |
|---|---|---|
| `serial` | string | Echo of the device serial. |
| `username` | string | Echo of the user. |
| `rotation_required` | bool | The server wants a new key. Typically set after an admin has viewed or handed out the current key. |
| `new_secret_escrowed` | bool | Server-side acknowledgement flag. Parsed, but the client does not currently branch on it. |

Unknown fields are ignored. A null or unparseable body is treated as an empty
response object, meaning `rotation_required` reads as `false`.

Example response body:

```json
{
  "serial": "EXAMPLE0001",
  "username": "CONTOSO\\jdoe",
  "rotation_required": true,
  "new_secret_escrowed": false
}
```

When `rotation_required` is true and `escrow.auto_rotate` is on, the client
immediately runs a rotation: new protector → escrow it → remove the old ones. That
is the whole rotation trigger. There is no scheduled rotation and no key-age policy
in the client; the *server* decides when a key is spent.

### Status handling

| Status | Behaviour |
|---|---|
| 2xx | Parse and return the response |
| 401 | Not retried. Raises an auth error; `escrow` and `rotate` exit `7`. Message points at `auth.api_key` / `CRYPT_API_KEY`. |
| 403 | Not retried. Raises an auth error; `escrow` and `rotate` exit `7`. Message points at an invalid API key. |
| Any other non-success | Counted as a failed attempt and retried |

### Retries and backoff

Three attempts, hard-coded. Between attempts the client sleeps
`5 × 2^(attempt-1)` seconds — so 5 s after the first failure and 10 s after the
second, for a worst case of roughly 15 s of waiting plus three 30-second timeouts.
Auth errors break out immediately without consuming retries. When all three fail,
the last exception is logged and the command exits `3`.

`server.retry_attempts` in YAML is parsed but not applied; the count is 3.

## `GET /verify/{serial}/{secret_type}/`

Asks whether a key is on file. Both path segments are URL-escaped. `secret_type` is
`recovery_key`.

```text
GET https://crypt.example.com/verify/EXAMPLE0001/recovery_key/
```

### Response

| Field | Type | Meaning |
|---|---|---|
| `escrowed` | bool | Server holds a key for this serial and type |
| `date_escrowed` | string | When it was escrowed; logged verbatim if present |

```json
{
  "escrowed": true,
  "date_escrowed": "2026-04-11T23:08:00Z"
}
```

### Status handling

401 and 403 raise an auth error, same as checkin. A 404, which Crypt Server returns
for a device it has no record of, means not escrowed. Any other failure — DNS,
connection refused, TLS failure, another error status, a malformed body — is raised
as an error, never read as "not escrowed".

So `checkin verify` exits `2` when the server says the key is not escrowed, `3` when
it cannot be reached or gives no usable answer, and `7` when it rejects
authentication. Inside `escrow`, a verify that cannot confirm the key is followed by
sending it again.

`verify` needs no BitLocker access, only the serial number. It carries whatever API
key or client certificate is configured, and it needs elevation when the server
requires an API key or the client key is a file a standard user cannot read.

## Authentication

### API key

When an API key is configured, it is sent as a request header on every call to both
endpoints. The header name defaults to `X-API-Key` and is configurable.

```text
X-API-Key: <your key>
```

There is no bearer-token or basic-auth mode. If your server expects
`Authorization: Bearer …`, set `api_key_header` to `Authorization` and put
`Bearer <token>` in `api_key` — the client sends the header value verbatim.

### Mutual TLS

Set `use_mtls: true` and configure one of the three certificate strategies. The
resolved certificate is added to the HTTP handler and presented during the TLS
handshake. Strategy order, protection characteristics and provisioning steps are in
[Configuration](Configuration#authentication).

If `use_mtls` is on and no certificate resolves, the client logs
`mTLS enabled but no valid certificate found` and proceeds anonymously. A server
requiring client certificates will then reject the handshake or return 401/403 —
so a missing certificate shows up as exit `7` or `3`, not as a local failure.

The macOS Crypt2 equivalent of the store-based strategy is `CommonNameForEscrow`.

## TLS expectations

- The server is expected to be HTTPS with a certificate chaining to a root the
  machine trusts. Chains are validated by the OS trust store, so an internal CA must
  be present in `LocalMachine\Root`.
- `--skip-cert-check` / `CRYPT_ESCROW_SKIP_CERT_CHECK` / `SkipCertCheck` /
  `verify_ssl: false` install a callback that accepts **any** server certificate and
  logs `TLS certificate validation disabled` at Warning. Escrowing a recovery key
  over a connection you have not authenticated is exactly the kind of thing an
  attacker on the path is waiting for. Use it to bring up a lab server, never in
  production. See [Security Model](Security-Model).
- Protocol versions and cipher suites are whatever the OS negotiates; the client
  sets no `SslProtocols` of its own.

## Server-side expectations

- Crypt Server 3.x or later.
- Reachable over HTTPS from every managed device.
- Able to store a Windows numerical recovery password against a Windows serial.
  Nothing in the payload is Mac-specific except the historical field name `macname`.

## Trying the contract by hand

To confirm a server responds before deploying anything, the verify endpoint is safe
to call — it sends no key material:

```powershell
Invoke-RestMethod -Uri 'https://crypt.example.com/verify/EXAMPLE0001/recovery_key/' -Headers @{ 'X-API-Key' = $env:CRYPT_API_KEY }
```

Do not hand-craft a `/checkin/` request with a real recovery password in a shell
history or a script file. Use `checkin escrow --verbose` instead, which sends the
key without ever writing it down.

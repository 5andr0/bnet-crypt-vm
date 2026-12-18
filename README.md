# bnet-crypt-vm

Login check for the offline `cookie.bin` session file.

The signature in the cookie file is the real credential. It never leaves the client. On every login the client sends only a **zero-knowledge proof** that it holds the signature, so the server cannot steal it.

```toml
[dependencies]
bnet-crypt-vm = { git = "https://github.com/5andr0/bnet-crypt-vm" }
```

## Flow

```text
CLIENT (game)                                        SERVER

vm.prepare_cookie(file, guid, serial) → ready         (once, at game start)

                    ── TLS connection ──
                                                      vm.challenge(exporter, ttl) → pending
                 ◀──────── nonce (32 bytes) ───────── pending.nonce()
ready.prove(nonce, exporter) → proof
                 ───────── proof (4,125 bytes) ─────▶
                 ───────── ready.token() ───────────▶
                 ───────── ready.machine_hash() ────▶
                                                      pending.authorize(&proof, &token, &machine_hash)
                                                        → Login { entitlements, user_hash }
```

Reconnect: the client keeps `ready` and calls `ready.prove(...)` again. The server makes a new `pending` for each connection.

## Both sides

### `Vm::embedded() → Option<Vm>`

Loads the bundled program. `None` means the bundled image is damaged.

```rust
let vm = bnet_crypt_vm::Vm::embedded().expect("bundled image");
```

## Client

### `vm.prepare_cookie(file, machine_guid, volume_serial) → Result<PreparedLogin, u32>`

Call once at game start.

| Input | Type | Value |
| --- | --- | --- |
| `file` | `&[u8]` | The whole `cookie.bin` |
| `machine_guid` | `&str` | MachineGuid as stored, e.g. `"309a56f2-7499-4cfa-ad70-84b6d80685bd"` |
| `volume_serial` | `&str` | Volume serial as a decimal string, e.g. `"2586757432"` |

Inside the VM it checks the signature, hashes GUID + serial, opens the token with that hash, and checks expiry and game id.

Output:
- `Ok(ready)`: the session is valid. `ready` keeps the signature for the rest of the game run.
- `Err(code)`: a [status code](#status-codes).

GUID and serial never leave the client. Only their hash (`ready.machine_hash()`) is sent.

Entitlements come back as flag bits only. Unknown entitlements set no bit.

`token()` and `machine_hash()` together open the token. Send them only over the TLS connection and never log them.

### `ready` (`PreparedLogin`)

| Call | Returns | Use |
| --- | --- | --- |
| `ready.entitlements()` | `u32` | Known flags: `HD = 1`, `BETA = 2`, `ROTW_DLC = 4` |
| `ready.token()` | `&[u8]` | The encrypted token. Send to the server. |
| `ready.machine_hash()` | `[u8; 20]` | Hash of GUID + serial. Send to the server. |
| `ready.prove(nonce, exporter)` | `Option<[u8; 4125]>` | The proof for one login. Send to the server. |

```rust
let can_create_warlock_game = ready.entitlements() & bnet_crypt_vm::ROTW_DLC != 0;
```

### `ready.prove(nonce, exporter) → Option<[u8; 4125]>`

| Input | Type | Value |
| --- | --- | --- |
| `nonce` | `[u8; 32]` | Received from the server |
| `exporter` | `[u8; 32]` | This TLS connection's [exporter](https://www.rfc-editor.org/rfc/rfc8446#section-7.5) value (same label and context as the server) |

Output: `Some(proof)`, or `None` if the session has expired.

A proof only works for this nonce and this TLS connection.

## Server

### `vm.challenge(exporter, ttl) → Option<PendingLogin>`

One per connection, after the TLS handshake.

| Input | Type | Value |
| --- | --- | --- |
| `exporter` | `[u8; 32]` | This TLS connection's exporter value |
| `ttl` | `Duration` | Time the client has to answer, e.g. 30 s |

Output: `Some(pending)`. `None` only if `ttl` is zero or the OS has no randomness.

### `pending.nonce() → [u8; 32]`

Send it to the client.

### `pending.authorize(&proof, &token, &machine_hash) → Result<Login, u32>`

| Input | Type | Value |
| --- | --- | --- |
| `proof` | `&[u8]` | 4,125 bytes from the client |
| `token` | `&[u8]` | Encrypted token from the client |
| `machine_hash` | `&[u8]` | 20 bytes from the client |

It checks:
1. the proof is valid for this nonce and connection;
2. the proof was made for this token;
3. the token opens with `machine_hash`;
4. the session has not expired and is for the right game.

Output:
- `Ok(Login)`:

  | Field | Type | Value |
  | --- | --- | --- |
  | `entitlements` | `u32` | Known flags `HD`, `BETA`, `ROTW_DLC` |
  | `user_hash` | `[u8; 32]` | Persistent per account. Use it for bans and to block a second login of the same account. |

- `Err(code)`: a [status code](#status-codes).

One call per `pending`. A second call returns `STATUS_INVALID`.

`vm.set_login_limit(n)` caps concurrent checks (default: CPU count). Over the cap, `authorize` returns `STATUS_BUSY`.

## What the server learns

| Sent | Server can do |
| --- | --- |
| proof | Verify it once. It cannot be turned back into the signature or used on another connection. |
| token | Read entitlements, expiry, game id and `user_hash`, only with the matching machine hash. |
| machine hash | Open the token. It does not reveal GUID or serial. |

Never sent: the signature, the cookie file, MachineGuid, volume serial.

## Status codes

| Code | Constant | Meaning |
| --- | --- | --- |
| 0 | `STATUS_OK` | OK |
| 1 | `STATUS_NO_ENTRY` | No session for this game in the file |
| 2 | `STATUS_INVALID_SIGNATURE` | Signature or proof invalid |
| 3 | `STATUS_EXPIRED` | Session expired |
| 4 | `STATUS_WRONG_GAME_ID` | Session is for another game |
| 5 | `STATUS_DECRYPT_FAILED` | Wrong GUID/serial or machine hash |
| 6 | `STATUS_INVALID` | Bad input, challenge used or timed out, or not the bundled image |
| 7 | `STATUS_BUSY` | Login limit reached, retry |

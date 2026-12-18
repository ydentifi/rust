<p align="center">
  <img src="https://raw.githubusercontent.com/ydentifi/rust/main/.assets/ydentifi-logo.png" alt="Ydentifi" width="120">
</p>

<h1 align="center">Ydentifi Rust Client</h1>

<p align="center">
  <a href="https://docs.rs/ydentifi"><img src="https://img.shields.io/badge/docs.rs-reference-1BA1C0?style=flat-square" alt="Rust Reference"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-1.88%2B-1BA1C0?style=flat-square" alt="Rust Version"></a>
  <a href="https://github.com/ydentifi/rust/releases"><img src="https://img.shields.io/badge/release-v0.2.1-1BA1C0?style=flat-square" alt="Release"></a>
  <a href="#security"><img src="https://img.shields.io/badge/security-scanned%2017%20Dec%202026-2EA043?style=flat-square" alt="Security: scanned 17 Dec 2026"></a>
  <a href="https://ydentifi.io"><img src="https://img.shields.io/badge/ydentifi-identity%20server-1BA1C0?style=flat-square" alt="Ydentifi"></a>
</p>

The Rust client for the [Ydentifi](https://ydentifi.io) identity server. A relying party uses it to create anonymous users, to enroll their phones, and to ask them to approve sign-ins and actions. It speaks gRPC over mutual TLS 1.3, with a hybrid post-quantum key exchange (X25519MLKEM768).

```bash
cargo add ydentifi futures-util
cargo add tokio --features macros,rt-multi-thread
```

Rust 1.88 or later and a Tokio runtime are required. `futures-util`, or `tokio-stream`, reads the three calls that return a stream.

---

## Contents

- [Before the first call](#before-the-first-call)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Runtime](#runtime)
- [Error handling](#error-handling)
- [Limits](#limits)
- [Deadlines](#deadlines)
- [Streaming](#streaming)
- [Concurrency](#concurrency)
- [Security](#security)
- [Known departures](#known-departures)
- [API reference](#api-reference)
  - [Users](#users)
    - [create_user](#create_user) · [bulk_create_users](#bulk_create_users) · [get_user](#get_user) · [export_users](#export_users) · [update_user_status](#update_user_status) · [delete_user](#delete_user) · [unlock_user_request_limits](#unlock_user_request_limits)
  - [Devices](#devices)
    - [list_devices_for_user](#list_devices_for_user) · [revoke_device](#revoke_device) · [ban_device](#ban_device) · [unban_device](#unban_device)
  - [Challenges](#challenges)
    - [issue_auth_challenge](#issue_auth_challenge) · [await_challenge](#await_challenge) · [list_active_challenges](#list_active_challenges) · [submit_offline_answer](#submit_offline_answer)
  - [TOTP](#totp)
    - [issue_user_totp_enrollment](#issue_user_totp_enrollment) · [verify_user_totp](#verify_user_totp)
  - [Enrollment and recovery](#enrollment-and-recovery)
    - [issue_enrollment_invite](#issue_enrollment_invite) · [issue_recovery_invite](#issue_recovery_invite)
- [Types](#types)
- [Version](#version)
- [Examples](#examples)
- [License](#license)

---

## Before the first call

The client calls a deployment of the Ydentifi server, which is self-hosted. The deployment's operator provides three inputs, and a fourth where it applies:

- **The server's address**: the host and port of its relying-party listener. The server listens on port 50051 unless its configuration sets another; a deployment behind a load balancer may publish another port, such as 443. An address without a port means port 443.
- **The relying party's certificate and private key**, issued by the deployment's certificate authority.
- **The deployment's CA bundle**, with which the client verifies the server.
- **The server's name**, optional: the name the server's certificate is verified against, given with `server_name` or `YDFI_SERVER_NAME` when the certificate does not name the host of the address, as when the address is an IP address.

A wrong CA bundle, server name or client certificate fails the TLS handshake, and the call returns an error of kind `ErrorKind::Unavailable`. The error's text carries the transport's description of the failure. When the address resolves to more than one IP address, that description can be the network fault of the last address tried, such as `network is unreachable` for an IPv6 address the host cannot reach. The text of every `ErrorKind::Unavailable` error of the transport that carries no reason, before the server has answered the call, therefore ends with a note that the TLS handshake may have failed, whatever the cause: a host name that does not resolve and a refused connection carry the same note.

The Ydentifi documentation describes how a deployment is run, in the [Quickstart](https://ydentifi.io/docs/quickstart); how relying-party certificates are issued, under [Certificates & PKI](https://ydentifi.io/docs/certificates); and how relying parties and users are managed, under [Manage RPs & users](https://ydentifi.io/docs/manage). The [documentation](https://ydentifi.io/docs) covers the rest, including the [limits and quotas](https://ydentifi.io/docs/limits).

---

## Quick start

```rust,no_run
#[tokio::main]
async fn main() -> Result<(), ydentifi::Error> {
    let client = ydentifi::Client::builder()
        .server_addr("auth.example.com:443")
        .cert_files("/etc/ydentifi/rp.crt", "/etc/ydentifi/rp.key")
        .ca_file("/etc/ydentifi/ca.pem")
        .build()?;

    let opaque_id = client.create_user().await?;
    println!("created user: {opaque_id}");

    client.close();
    Ok(())
}
```

One `Client` is built with `Client::builder()` and `build`, shared by every task that calls the server, and closed with `close` when it is no longer needed. `build` does not connect; the first call does.

When the server's certificate does not name the host of the address, as when the address is an IP address, the builder's `server_name` gives the name the certificate is verified against, as described under [The address](#the-address).

---

## Configuration

`build` uses what the builder was given, and reads the environment for each setting the builder was not given. A later setting of the same name replaces an earlier one.

**Required**

| Variable | Setting | Purpose |
|---|---|---|
| `YDFI_SERVER_ADDR` | `server_addr(host:port)` | The identity server's address. An empty setting is refused, not filled from the variable |
| `YDFI_TLS_CERT_PATH` | `cert_files` or `cert_pem` | The relying party's client certificate (PEM) |
| `YDFI_TLS_KEY_PATH` | `cert_files` or `cert_pem` | Its private key (PEM) |
| `YDFI_TLS_CA_PATH` | `ca_file` or `ca_pem` | The deployment's CA bundle that verifies the server (PEM) |

The two certificate variables are used only together: when the builder gives no certificate, one of them set alone is refused, with an error that names the other. An empty certificate path given to `cert_files`, or an empty path given to `ca_file`, is the same as none: the variables are then read.

**Optional**

| Variable | Setting | Purpose |
|---|---|---|
| `YDFI_SERVER_NAME` | `server_name` | The name the server's certificate is verified against. Required when the address is an IP address |
| — | `user_agent(ua)` | Replaces the default user agent, `ydentifi-rust/<version>`; the gRPC library adds its own name after it. The empty string selects the default. A user agent with a character outside printable ASCII (U+0020 to U+007E), a tab included, is refused |
| — | `keepalive(interval, timeout)` | HTTP/2 keepalive pings while a call is open, described below |
| — | `timeout(Some(d))` | The timeout of each call that is not a stream: 30 seconds unless set. `None` sets no limit, as described under [Deadlines](#deadlines) |

The two combinations `build` refuses are a certificate given both by `cert_files` and by `cert_pem`, and a CA bundle given both by `ca_file` and by `ca_pem`.

`keepalive` sends a ping after each `interval` without traffic while a call is open, and closes the connection when no answer comes within `timeout`. It keeps open a connection that a NAT or a load balancer may drop while it is idle. The server accepts a ping at most every 5 minutes, and closes a connection that pings more often, which ends its calls with `Unavailable`: an `interval` of 5 minutes or more keeps it open. An interval below 10 seconds is raised to 10 seconds, and a zero timeout selects 20 seconds. An interval or a timeout over 100 years, longer than the timers hold, is shortened to 100 years. Without `keepalive`, no pings are sent.

### The address

The address is a host with an optional port, checked by these rules:

1. An empty address is refused, as is one that holds any of `/ ? # @` or white space. A URL scheme such as `grpc://` is therefore refused.
2. The address has one of three shapes: `[v6]:port`, where `v6` is an IPv6 address (a zone is allowed); `host:port`, with exactly one colon; or a host with no colon. Anything else is refused: more than one colon outside brackets, a stray `[` or `]`, brackets that do not hold an IPv6 address, or an empty host.
3. A port is ASCII decimal digits with a value from 1 to 65535; leading zeros are allowed, and an empty port is refused.
4. A host that is an IP address requires `server_name` or `YDFI_SERVER_NAME`, which is then the verification name. For any other host, the verification name is the server name when one is given, or else the host in lower case.
5. A server name given is kept as given, and is refused unless it is a DNS name, an IPv4 address or an IPv6 address. A DNS name is made of labels of 1 to 63 ASCII letters, digits and hyphens, none beginning or ending with a hyphen, separated by dots, with one trailing dot allowed, at most 253 bytes long; its last label is neither all digits nor `0x` followed by hexadecimal digits. An IPv4 address has four decimal numbers without leading zeros. An IPv6 address has no zone, and may be given in brackets. A port, white space, an underscore and a `*` are therefore refused.

Host shapes such as `127.1`, `0x7f.1` or `2130706433` are names under these rules, not IP addresses: the server's certificate does not carry them, so TLS verification refuses them at the first call, with `ErrorKind::Unavailable`. The address is always resolved through DNS: `unix:443` names the host `unix`, never a local socket. The client connects to the address's host and port, and each call names the server by the verification name, with no port, as its HTTP/2 `:authority`.

`build` returns an error of kind `ErrorKind::Configuration` when:

- the address, the certificate and key, or the CA bundle are missing;
- the address or the server name breaks the rules above;
- the certificate, or the CA bundle, is given both as files and as PEM;
- a file cannot be read, or is not a regular file, such as a FIFO or a directory (the error names it by its base name only, never its directory);
- the certificate, key or CA bundle does not parse, including any one certificate of a chain or bundle, or the key is not the certificate's;
- the certificate's public key is not RSA, ECDSA or Ed25519;
- a CA bundle is given but holds no certificate;
- the user agent holds a character outside printable ASCII.

The error's text never quotes the content of a file that does not parse: a key that is not PEM is refused with a fixed text.

### The three certificate inputs

Mutual TLS authenticates both ends of the connection. Three inputs are involved:

- **The client certificate** (`YDFI_TLS_CERT_PATH`, `cert_files`, `cert_pem`) identifies the relying party to the server. It names the relying party's ID, and the deployment's certificate authority issued it. The server accepts any certificate that authority issued for that ID until it expires, so a renewed certificate works beside the old one, and a leaked key works until its certificate expires.
- **The private key** (`YDFI_TLS_KEY_PATH`, `cert_files`, `cert_pem`) proves possession of that certificate. Its file is to be readable by the relying party's process only.
- **The CA bundle** (`YDFI_TLS_CA_PATH`, `ca_file`, `ca_pem`) works the other way: it allows the client to check that it reached the real server. It is required, and the deployment's operator provides it: the server's certificate comes from the deployment's own CA, and the system trust store, which would trust any server a public CA names for the host, is never used. The server's certificate is also required to name it a Ydentifi server, with one URI of the form `spiffe://<trust domain>/server/<name>`; any other server is refused at the TLS handshake, with `ErrorKind::Unavailable`.

### Renewing the certificate

A certificate given by files (`cert_files`, or `YDFI_TLS_CERT_PATH` and `YDFI_TLS_KEY_PATH`) is read by `build`, and read again at each new connection, before the connection is opened. A pair that parses and is within its validity period is presented; a renewed certificate written to the same files is therefore used from the next connection onwards.

The server closes every connection at its maximum connection age: 30 minutes by default, and 24 hours at most. A renewed certificate is therefore in use within that age, and a certificate is to be renewed at least that long before it expires. Calls in flight are not affected by a renewal.

Each file is to be replaced atomically: a new file is written and then renamed over the old one. A pair that cannot be read, does not parse, or is outside its validity period is not presented; the certificate in use is presented again, and the refusal is logged at the `WARN` level of [`tracing`](https://docs.rs/tracing), once while the same problem lasts, with the files named by their base names only.

A certificate given with `cert_pem` is used for the client's lifetime; a new client is built to renew it.

### Logging

The client writes its warnings to [`tracing`](https://docs.rs/tracing), at the `WARN` level: the refusals of certificate files above, and no other warning. It also writes one `DEBUG` record per connection, with the server's address and the key exchange group agreed, and no secret. It never logs a call, a request, an answer, an error or a secret.

The builder takes no logger. A Rust library writes its records to `tracing`, and the application chooses where they go by the subscriber it installs. The records are written from the connection's background task, which may run on another thread than the call: the global subscriber (`tracing::subscriber::set_global_default`) receives them, and a subscriber set for one thread or scope (`tracing::subscriber::set_default`) may not.

### Strings and bytes

A Rust string is always UTF-8, so every string argument can be sent. The challenge text and an invite's context are bytes (`Vec<u8>`): they are sent as they are, and the server judges them.

---

## Runtime

Every call is asynchronous and runs on a Tokio runtime with its time and I/O drivers enabled (`enable_all`, as `#[tokio::main]` builds it). On a runtime without its time driver, a call that sets a timer panics, as Tokio's timers do, and every call with a deadline sets one. A call outside a Tokio runtime is refused with `ErrorKind::Configuration`.

A client may be built outside a runtime: its first call makes the connection, whose background task runs on that call's runtime. A call on another runtime makes a new connection there, so a client that moves between runtimes reconnects at each move; one runtime per client avoids it.

---

## Error handling

Every fallible method returns `ydentifi::Error`. It is examined in two ways, both on the same error.

**By kind**, with `kind()`:

```rust,no_run
use ydentifi::{Client, ErrorKind};

async fn exists(client: &Client, opaque_id: &str) -> Result<bool, ydentifi::Error> {
    match client.get_user(opaque_id).await {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}
```

A kind covers every reason of its code: on `issue_auth_challenge`, `ErrorKind::NotFound` also stands for a user with no enrolled phone (`ErrorReason::NoActiveDeviceForUser`). The reason, read in detail below, tells them apart.

**By detail**, with the reason and the other accessors:

```rust,no_run
use ydentifi::{AuthStrength, Client, ErrorReason, IssueAuthChallengeRequest};

async fn ask(client: &Client, opaque_id: &str) -> Result<Option<String>, ydentifi::Error> {
    let request =
        IssueAuthChallengeRequest::new(opaque_id, "Approve sign-in at ACME", AuthStrength::DeviceAccess);
    match client.issue_auth_challenge(request).await {
        Ok(challenge) => Ok(Some(challenge.challenge_id)),
        Err(err) if err.reason() == ErrorReason::UserLocked => Ok(None),
        Err(err) => {
            eprintln!(
                "kind={} reason={} trace={:?} subject={:?}",
                err.kind(),
                err.reason(),
                err.trace_id(),
                err.subject()
            );
            Err(err)
        }
    }
}
```

### Error kinds

| `ErrorKind` | gRPC code | Meaning |
|---|---|---|
| `NotFound` | `NotFound` | The user, device or challenge does not exist for the calling relying party. Another relying party's receives the same answer |
| `AlreadyExists` | `AlreadyExists` | What the call would create already exists, as on a repeated request with the same challenge ID |
| `Unauthenticated` | `Unauthenticated` | The certificate passed the TLS handshake, but the server refused it: it names no relying party the server knows, or it expired after the connection opened |
| `PermissionDenied` | `PermissionDenied` | The deployment's operator has disabled the relying party |
| `ResourceExhausted` | `ResourceExhausted` | A per-user limit is spent (reason `RATE_LIMIT_EXCEEDED`), the relying party's user cap is reached (`MAX_USERS_REACHED`), the relying party holds 1,000 bulk-create keys, or the user's newest challenge is too recent (`CHALLENGE_TOO_SOON`, which `is_challenge_too_soon()` reports) |
| `FailedPrecondition` | `FailedPrecondition` | The call is valid, but the user or the deployment is not in a state that allows it. `reason()` names the state. `is_device_limit_reached()` reports `MAX_DEVICES_REACHED`, and `is_totp_locked()` reports `TOTP_LOCKED` |
| `InvalidArgument` | `InvalidArgument` | A request field failed the server's checks; `field()` names it. A TTL the request's 32-bit field cannot carry, and an offline answer of the wrong form, are refused locally with this kind and no code; for the second, `is_malformed_offline_answer()` is true |
| `Unavailable` | `Unavailable` | The server could not be reached, the TLS handshake failed, or the deployment holds more users than its license allows |
| `Aborted` | `Aborted` | A concurrent call on the same user, device or key held a lock too long. Nothing changed; the call may be repeated |
| `DeadlineExceeded` | `DeadlineExceeded` | The call ran past its deadline |
| `Cancelled` | `Cancelled` | The call was in flight at `close`, or made after it |
| `Internal` | `Internal` | The server failed |
| `Configuration` | — | `build` could not build a client, as described under [Configuration](#configuration), or a call was made outside a Tokio runtime |

Two kinds stand for a gRPC code none of the above does: `Unimplemented` for the code of that name, as a server that does not offer offline approval answers `submit_offline_answer`, and `Other` for any other, as a newer server or the transport may give.

An answer of the server that the client cannot read, such as a time that is not RFC 3339, returns `MalformedResponse`, which has no gRPC code. A server that keeps to its protocol causes it in one case only: a server that does not offer offline approval answers a request of `AnswerMode::Offline` with an online challenge, and `issue_auth_challenge` refuses that answer, as described under [The offline ceremony](#the-offline-ceremony). It is also returned for an empty time in a field the server always sets, such as the `emitted_at` of a wait frame, and for a time with a leap second (a second of 60), neither of which such a server sends.

`ErrorKind` is `#[non_exhaustive]`: a match on it keeps a `_` arm.

### The accessors

- `kind()` is the kind, above.
- `is_status()` is true for an answer of the server or of the transport, and for a call the SDK ends itself as gRPC would: at or after `close` (`Cancelled`), and past its deadline (`DeadlineExceeded`), a call whose deadline had passed before it started included, though it sent no request. It is false for a local refusal: `Configuration`, `MalformedResponse`, and an argument the SDK refuses before sending it, such as a TTL of 2^32 seconds or more, or an offline answer of the wrong form. `code()` is the gRPC status code of a status error, and `None` otherwise.
- `reason()` is the server's reason, an `ErrorReason`, to be compared with its variants, such as `ErrorReason::UserNotFound`. It is `ErrorReason::Unspecified` when the status carries no detail: a transport error, or a status gRPC raised itself. Status details whose code or message differ from the call's own are not the call's, and are not read: the error then has the call's code and message, and no detail.
- `message()` is the status message, or the description of a local refusal.
- `trace_id()` is the call's W3C trace ID, 32 hexadecimal characters, when the server attached one. With it, the deployment's operators can find the call in the server's logs.
- `field()` is the request field that failed a check, named as the server's API names it, such as `totp_code` or `location_constraint.radius_m`.
- `subject()` is what the refusal refers to, as the call named it: the opaque ID on a refusal about the user, such as `USER_NOT_FOUND` or `NO_OFFLINE_DEVICE_FOR_USER`; the device ID on `DEVICE_NOT_FOUND`; the challenge ID on `CHALLENGE_NOT_FOUND`, `ANSWER_MODE_MISMATCH` and `CHALLENGE_ALREADY_TERMINAL`. On `RATE_LIMIT_EXCEEDED` from a per-user limit, and on `CHALLENGE_TOO_SOON`, it is `<relying party ID>:<opaque ID>`; on the limit of `unlock_user_request_limits`, it is `unlock_guard:<relying party ID>:<opaque ID>`. The `USER_LOCKED` of `submit_offline_answer` names the opaque ID of the challenge's user, which the call does not send.
- `is_malformed_offline_answer()` is true for an offline answer of the wrong form, which `submit_offline_answer` refuses before sending anything, as described there. The error is of the kind `InvalidArgument` and is not a status error: the answer is entered again, whereas the server's `INVALID_ARGUMENT` refuses the request itself.
- `auto_expires_at()` is set on `RATE_LIMIT_EXCEEDED` from a per-user limit and on `CHALLENGE_TOO_SOON`: the time from which the call is admitted again. A repetition before then is refused.
- `details()` is the status details of a status error, the encoded `google.rpc.Status` from which the reason and the other details are read; with `code()` and `message()`, it gives the gRPC status the error was made from. It is empty when the answer carried none or carried status details that are not read, and for a local refusal.

`Display` writes the message, the transport failures behind it, each once, and the trace ID when there is one. `Error::source` returns `None`: the causes are in the text. The text does not begin with `ydentifi: `, as the Ydentifi clients in other languages write it: a Rust error's text conventionally leaves out the crate's name, which its type already gives.

### Errors any call can return

The tables under each call list only that call's own errors. Any call can also return these:

| `ErrorKind` | Reason | When |
|---|---|---|
| `Unavailable` | — | The server cannot be reached, or the TLS handshake refused the certificate: a CA the deployment does not use issued it, or it has expired. The handshake fails before any gRPC status exists, so there is no reason |
| `Unavailable` | `LICENSE_USER_CAP_REACHED` | The deployment holds over 110% of its licensed seats. Every call is refused until its operator acts |
| `Unavailable` | `SERVER_UNAVAILABLE` | The server cannot read its own seat counts, so it refuses rather than guess |
| `Unavailable` | `SERVER_TIMEOUT` | The server's database did not answer in time, as when it is overloaded. Retry with backoff |
| `Unauthenticated` | `MTLS_CERT_REFUSED` | The certificate passed the handshake but names no relying party the server knows |
| `Unauthenticated` | `MTLS_CERT_EXPIRED` | The certificate expired after the connection opened, as described under [Renewing the certificate](#renewing-the-certificate) |
| `PermissionDenied` | `PERMISSION_DENIED` | The deployment's operator has disabled the relying party |
| `FailedPrecondition` | `LICENSE_EXPIRED` | The deployment's license expired more than 30 days ago |
| `FailedPrecondition` | `LICENSE_VIOLATED` | The server has no license loaded, or refuses the deployment's license for a reason other than its expiry and its licensed seats, such as a policy version this server does not support. Every call is refused until its operator installs a license the server accepts |
| `InvalidArgument` | `INVALID_ARGUMENT` | An ID is malformed: an opaque ID that is not 64 lowercase hexadecimal characters, a device ID that is not a UUID (an empty one included), a permanent ID that is over 256 bytes or not printable ASCII, or a challenge ID that is not a ULID. `field()` names it. The device ID of `submit_offline_answer` is the exception: it is evaluated as part of the answer, as described there |
| `Aborted` | `SERVER_UNAVAILABLE` | A concurrent call on the same user, device or key held a lock for over 5 seconds. Nothing changed; the call may be repeated |
| `DeadlineExceeded` | — | The call ran past its client's timeout or deadline, and the client ended it |
| `DeadlineExceeded` | `SERVER_TIMEOUT` | The call ran past 30 seconds, the server's limit for a call that is not a stream, or the server ended it at the call's deadline before the client did |
| `Cancelled` | — | The client was closed |
| `Internal` | `SERVER_INTERNAL` | The server failed. The message carries the trace ID: `YDFI_ERROR_SERVER_INTERNAL [<trace ID>]` |
| `Internal` | `SERVER_INTERNAL` | The server could not read the relying party's record to authenticate the call |

Four refusals come from the client, the size of a message or the connection, not from the state of the relying party or the user:

- A call made outside a Tokio runtime returns `Configuration`.
- A request over 64 KiB returns `ResourceExhausted` with no reason, as described under [Limits](#limits).
- A message of the server's answer over 4 MiB, the client's limit, ends the call with `ResourceExhausted` and no reason.
- A server that resets the call's stream with HTTP/2 `ENHANCE_YOUR_CALM` ends the call with `ResourceExhausted` and no reason. It is not a per-user limit. A connection the server closes with a `GOAWAY` of `ENHANCE_YOUR_CALM`, as it does for pings more frequent than it allows, ends its calls with `Unavailable`.

The SDK never repeats a call itself, with one exception: a call that the server never received is sent once more, as gRPC's transparent retry does. A call counts as never received only when its connection closed before its request was written, or when the server refused its stream before any processing: HTTP/2 `REFUSED_STREAM`, or a `GOAWAY` whose last stream identifier is below the stream's. A stream refused with `REFUSED_STREAM` is sent again on the same connection, and any other call on a new connection. A call that the server may have received is never sent again, whatever its error. A stream is sent once more only while it opens: once the server has answered it, it is never sent again. The second attempt keeps the call's deadline, and its failure is the call's error. A call in flight when the server retires its connection, at the end of its maximum connection age, can still end `Unavailable`, its cause a broken pipe, after the server received it: the close cut its answer off. Its outcome is then unknown; the caller reads the state before it repeats the call.

---

## Limits

Each user has limits of their own on the calls that reach their phone or test their codes. A call that finds a limit spent returns `ErrorKind::ResourceExhausted` with reason `RATE_LIMIT_EXCEEDED`, and `auto_expires_at()` is the time from which it is admitted again.

Each limit holds a number of attempts and earns them back one at a time. The deployment's operator chooses the relying party's plan: Standard unless another is set.

| Call | Standard | Conservative | Permissive |
|---|---|---|---|
| `issue_auth_challenge` | 10, one back every 4 h | 3, one back every 24 h | 20, one back every hour |
| `verify_user_totp` (wrong codes, and the refusals `USER_LOCKED` and `TOTP_SECRET_KEY_UNAVAILABLE`) | 5, one back every 15 min | 5, one back every 30 min | 10, one back every 5 min |
| `issue_enrollment_invite` | 5, one back every hour | 3, one back every 4 h | 10, one back every 30 min |
| `issue_recovery_invite` | 2, one back every 6 h | 2, one back every 24 h | 5, one back every 2 h |
| `issue_user_totp_enrollment` | 10, one back every hour | the same | the same |
| `unlock_user_request_limits` | 3, one back every 10 min | the same | the same |

- A limit that runs out refuses for at least 30 minutes, or until it has earned an attempt back if that takes longer.
- An approved challenge restores the user's challenge attempts in full, whether approved on the phone's connection or by an offline answer. A denial, a dismissal, a wrong offline answer or an expiry does not.
- `issue_auth_challenge` is refused with `CHALLENGE_TOO_SOON` while the user's newest challenge is still open and less than 15 seconds old. That costs no attempt. An answer or an expiry admits the next challenge at once.
- A request that fails validation (`ErrorKind::InvalidArgument`) costs no attempt on any call, except a challenge ID already used for a different request, which costs one.
- `unlock_user_request_limits` restores all of a user's attempts. It has a limit of its own, per user.
- There is no limit on the relying party as a whole.

Other bounds:

| What | Bound |
|---|---|
| Active devices per user | 3 |
| Users per relying party | Set by the deployment's operator (`MAX_USERS_REACHED`) |
| Challenge lifetime (`ttl`) | 30 to 300 seconds, sent in whole seconds; none, or under a second, means 60, or 120 for `AnswerMode::Offline` |
| Invite lifetime (`ttl`) | 60 to 600 seconds, sent in whole seconds; none, or under a second, means 300 |
| Challenge context | 16 to 256 bytes, as described under [issue_auth_challenge](#issue_auth_challenge); at most 160 bytes for `AnswerMode::Offline` |
| Invite context | Up to 256 bytes |
| Geofence radius | 50 to 500,000 meters |
| Match code | 0 (off) or 10 to 99 |
| `bulk_create_users` count | 1 to 1,000,000 |
| `bulk_create_users` idempotency key | 1 to 255 bytes of UTF-8, no NUL; at most 1,000 keys per relying party, each held for 30 days |
| `ban_device` reason | Up to 512 bytes of UTF-8, no NUL |
| Duration of a call that is not a stream | 30 seconds |
| Size of a request | 64 KiB. A larger request is refused with `ErrorKind::ResourceExhausted` and no reason, before authentication |
| Size of a message the client receives | 4 MiB. A larger one ends the call with `ErrorKind::ResourceExhausted` and no reason |

---

## Deadlines

A call that is not a stream ends after 30 seconds, the server's own limit, unless the builder's `timeout` sets another; `timeout(None)` sets no limit on the client's side. A stream has no limit by default. Two methods return a client, sharing the same connection, whose calls end at another time:

- `with_timeout(d)`: each call, streams included, ends `d` after it starts. A stream's timeout covers it from its first read to its last item.
- `with_deadline(instant)`: each call, streams included, ends at `instant`. A call made after the deadline ends at once, without a request.

A call past its deadline returns `ErrorKind::DeadlineExceeded`. A call is cancelled by dropping its future, and a stream by dropping the stream: the server is told that the call ended.

The end of a call ends the client's wait, but not always the server's work. Once the server has begun their work, `update_user_status`, `delete_user`, `revoke_device`, `ban_device`, `unban_device`, `verify_user_totp`, `issue_enrollment_invite` and `issue_recovery_invite` keep running on the server after the call's deadline or cancellation, for at most 10 seconds. `submit_offline_answer` does the same from the moment the server writes the answer. An `ErrorKind::DeadlineExceeded` or `ErrorKind::Cancelled` from one of them, or a future of one of them dropped, therefore does not mean that nothing changed: the outcome is unknown, and the state is read before the call is repeated.

The server ends a call that is not a stream after 30 seconds. It holds an `await_challenge` stream open until the challenge is answered, or until 5 seconds after the challenge expires, when it sends `Expired`. That bound holds only while the connection works: a connection the network drops without a word is not noticed without `keepalive`, and a stream with no deadline then waits for ever. Every stream is therefore given a deadline with `with_timeout` or `with_deadline`; for a wait, the challenge's lifetime plus a margin, such as 70 seconds for a lifetime of 60.

```rust,no_run
use std::time::Duration;

use futures_util::StreamExt;
use ydentifi::Client;

async fn wait(client: &Client, challenge_id: &str) -> Result<(), ydentifi::Error> {
    let mut frames = client
        .with_timeout(Duration::from_secs(70))
        .await_challenge(challenge_id);
    while let Some(frame) = frames.next().await {
        println!("{}", frame?.status);
    }
    Ok(())
}
```

Opening a connection, TLS included, takes at most 20 seconds; a call whose connection could not open in that time returns `ErrorKind::Unavailable`. Every call that waited for a connection that could not open returns its error at once; the next call opens a new connection.

When a stream's deadline passes, the items of the messages the client had already received are returned first, in order, and the `ErrorKind::DeadlineExceeded` error after them.

---

## Streaming

Three calls read a server stream and return a `Streaming<T>`, which implements `futures_core::Stream`:

- `export_users` yields each [`User`](#user);
- `bulk_create_users` yields the opaque ID of each user;
- `await_challenge` yields each frame of a challenge's wait, a [`ChallengeResult`](#challengeresult).

```rust,no_run
use futures_util::StreamExt;
use ydentifi::Client;

async fn export(client: &Client) -> Result<(), ydentifi::Error> {
    let mut users = client.export_users(None);
    while let Some(user) = users.next().await {
        println!("{}", user?.opaque_id);
    }
    Ok(())
}
```

- The call starts at the first read. Each call of the method returns a new stream, which is a new call.
- Each item is a `Result`. An error is returned once, and the stream ends after it.
- The stream ends without an error when the server ends it. A stream that has ended returns `None` however often it is read: `Streaming` implements `FusedStream`.
- Dropping the stream ends the call, as does the stream's deadline.
- A stream keeps its client's connection open, whether or not the client is still held.

---

## Concurrency

A `Client` is `Send` and `Sync`, and cheap to clone: every clone, and every client `with_timeout` or `with_deadline` returns, shares one connection. One client is built per identity server and shared by every task that calls it.

`close` closes the connection. Calls and streams in flight, and calls made after `close`, end with `ErrorKind::Cancelled`. A stream in flight first returns the items of the messages the client had already received, in order, and ends without an error when the server's end of the stream is among them. `close` may be called more than once and from any clone: the connection is closed once.

The client does not close a connection that carries no call: the server closes every connection at its maximum connection age, 30 minutes by default, and the next call opens another. A timer of the client's own would need a task of its own, while the connection's tasks run on the caller's runtime.

The client connects to the server directly, and follows no HTTP proxy: it makes its TCP connections itself, the gRPC library it is built on, tonic, offers no proxy, and the client reads no proxy variable.

---

## Security

Scanned on 17 December 2026, against the advisory databases of that day.

| Scan | Tool | Result |
|---|---|---|
| Vulnerabilities in the dependencies | [OSV-Scanner](https://google.github.io/osv-scanner/) v2.6.0 · [OSV.dev](https://osv.dev) | 🟢 No issues found in 121 crates |
| Licences of the dependencies | [SBOM](https://github.com/ydentifi/rust/blob/v0.2.1/security/sbom.cdx.json) | 🟢 121 crates: MIT OR Apache-2.0 (70), MIT (26), Apache-2.0 OR MIT (9), Apache-2.0 (3), ISC (3), (MIT OR Apache-2.0) AND Unicode-3.0 (1), Apache-2.0 AND ISC (1), Apache-2.0 OR ISC OR MIT (1), Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT (1), BSD-3-Clause (1), CC0-1.0 OR MIT-0 OR Apache-2.0 (1), ISC AND (Apache-2.0 OR ISC) (1), ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) (1), MIT OR Apache-2.0 OR LGPL-2.1-or-later (1), Unlicense OR MIT (1) |
| Secrets in the published files | [betterleaks](https://github.com/betterleaks/betterleaks) v1.9.0 | 🟢 No leaks found |
| Static analysis | [Clippy](https://doc.rust-lang.org/clippy/) 1.100 | 🟢 No warnings; the generated protobuf code is not linted |

🟢 Nothing found · 🟡 Found, and does not affect this release: the [VEX](https://github.com/ydentifi/rust/blob/v0.2.1/security/vex.openvex.json) states why · 🔴 Found, and affects this release

Vulnerabilities are to be reported to [security@ydentifi.io](mailto:security@ydentifi.io); for reference, see our [security policy](https://ydentifi.io/legal/security). [SECURITY.md](https://github.com/ydentifi/rust/blob/v0.2.1/SECURITY.md) holds the SBOM, the VEX and how to verify this release.

---

## Known departures

The client differs from the Ydentifi clients in other languages in five points. Four are limits of the Tokio runtime or of tonic, the gRPC library it is built on; the fifth is a narrower rule of its own.

- **One connection per runtime.** The connection belongs to the Tokio runtime of the call that opened it. A call on another runtime opens a new connection there, and the earlier connection stays open until its calls in flight end. Calls made on several runtimes therefore do not share one connection, and the client reconnects at each change of runtime.
- **A status message that is not UTF-8.** tonic reads a `grpc-message` that is not valid UTF-8 as the code `UNKNOWN` (2), with a message of its own. The error is then of the kind `Other`, and the server's code, message and status details are lost.
- **Several status details, or status details that are not base64.** When the trailers hold several `grpc-status-details-bin` headers, the client reads the first, where it should read none. A `grpc-status-details-bin` header that is not base64 makes the call panic in tonic, and no error is returned.
- **A code above 16.** tonic reads a `grpc-status` outside 0 to 16 as `UNKNOWN` (2), and keeps no number: `code()` returns `Some(2)`, and the error is of the kind `Other`. Its status details are still read. As the client cannot tell such codes apart, it reads, under `UNKNOWN`, status details whose code is 2 or outside 0 to 16.
- **The note on the TLS handshake.** The note that the TLS handshake may have failed, described under [Before the first call](#before-the-first-call), ends only the text of an `Unavailable` error of the transport that carries no reason, before the server has answered the call. The clients in other languages add it to every `Unavailable` error that carries no reason, an `UNAVAILABLE` status the server sends itself included. Such a status comes after a completed handshake, so the client does not point at the handshake there.

---

## API reference

Every method is called on a `Client`. Those that are not streams are `async` and return a `Result`; the three streams return a `Streaming<T>` at once and start their call at the first read.

IDs:

- An **opaque ID** names a user: 64 lowercase hexadecimal characters. It is the only handle the server keeps for a user, so the relying party stores it with its own user record. It is opaque.
- A **device ID** names one enrollment of one phone: a UUID.
- A **permanent ID** names one user's phone: 32 lowercase hexadecimal characters. It stands in for the ID the authenticator app on the phone reports, which the server never gives out. It is the same for the user's phone under one relying party and one deployment, and differs for another user, another relying party and another deployment; the app installed again may report a new ID, which gives the phone a new permanent ID.
- A **challenge ID** names a challenge: a 26-character ULID.

### Users

#### create_user

Creates an anonymous user for the calling relying party.

```rust,ignore
pub async fn create_user(&self) -> Result<String, Error>
```

**Returns** the new user's opaque ID.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `ResourceExhausted` | `MAX_USERS_REACHED` | The relying party has as many users as the operator allows. Deleting a user frees a place at once |

**Behavior**

- Every call creates a new user.
- Each server runs at most 4 user creations at once for one relying party: `create_user` calls and the 500-user chunks of `bulk_create_users` share them. The others wait, and a call that waits past its deadline returns `ErrorKind::DeadlineExceeded`. Many users are created with `bulk_create_users`.

---

#### bulk_create_users

Creates many users in one streamed call, for moving an existing user base onto Ydentifi.

```rust,ignore
pub fn bulk_create_users(&self, count: u32, idempotency_key: &str) -> Streaming<String>
```

**Parameters**

- `count` — how many users to create: 1 to 1,000,000.
- `idempotency_key` — a name for this batch, 1 to 255 bytes. A repeated call with the same key never creates a user twice. The same key always carries the same `count`.

**Returns** a stream of the opaque IDs, as described under [Streaming](#streaming).

**Errors**, returned by the stream:

| `ErrorKind` | Reason | When |
|---|---|---|
| `InvalidArgument` | `INVALID_ARGUMENT` | `count` is out of range, the key is empty, too long or holds NUL, or the key was used before with another `count`. `field()` is `count` when `count` is out of range, and `idempotency_key` otherwise |
| `ResourceExhausted` | `RATE_LIMIT_EXCEEDED` | A new key while the relying party already holds 1,000 keys. Each key is held for 30 days from its first user. A key already held is never refused. `field()` is `idempotency_key`, and the refusal carries no `auto_expires_at()` |
| `Aborted` | `SERVER_UNAVAILABLE` | Another call under the same key holds it. The call may be repeated with the same key |

**Behavior**

- Users are created in chunks of 500.
- A repeated call with the same key first returns the IDs the key already created that still exist, including any that an interrupted call created but never delivered. It then creates what is missing. An ID can therefore come from more than one call, and IDs are kept as a set.
- Reaching the relying party's user cap is not an error: the stream ends normally after fewer IDs than `count`. Once the operator raises the cap, a repeated call with the same key creates the rest.

---

#### get_user

Returns one user.

```rust,ignore
pub async fn get_user(&self, opaque_id: &str) -> Result<User, Error>
```

**Returns** the [`User`](#user).

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. Another relying party's user receives the same answer. `subject()` is the opaque ID sent |

---

#### export_users

Streams every user of the relying party, 500 to a page, for exports and for reconciliation with the relying party's own records.

```rust,ignore
pub fn export_users(&self, start_after: Option<&str>) -> Streaming<User>
```

**Parameters**

- `start_after` — where the export resumes: `None` starts from the beginning, and an opaque ID the export returned continues after it.

**Returns** a stream of the [`User`](#user)s, as described under [Streaming](#streaming).

**Errors**, returned by the stream:

| `ErrorKind` | Reason | When |
|---|---|---|
| `InvalidArgument` | `INVALID_ARGUMENT` | `start_after` names no user of the relying party, including one deleted since the export returned it. `field()` is `start_after_user_id`. The export is resumed from the ID before it, or started again from `None` |

**Behavior**

- The order of the users is unspecified.
- The server checks the certificate again before every page, so `ErrorKind::Unauthenticated` or `ErrorKind::PermissionDenied` can arrive in the middle of the stream.

---

#### update_user_status

Locks or unlocks a user.

```rust,ignore
pub async fn update_user_status(&self, opaque_id: &str, status: UserStatus) -> Result<(), Error>
```

**Parameters**

- `status` — `UserStatus::Locked` or `UserStatus::Active`. A locked user is refused challenges, TOTP checks and invites (`USER_LOCKED`).

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |
| `InvalidArgument` | `INVALID_ARGUMENT` | `status` is neither `UserStatus::Active` nor `UserStatus::Locked` |
| `Aborted` | `SERVER_UNAVAILABLE` | A status change or TOTP enrollment for the same user is in flight. The call may be repeated |

**Behavior**

- Setting the status the user already has succeeds and changes nothing.
- Locking a user ends every open challenge of the user as `Expired` and revokes the user's live invites.

---

#### delete_user

Deletes a user, with the user's devices and challenges.

```rust,ignore
pub async fn delete_user(&self, opaque_id: &str) -> Result<(), Error>
```

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |

**Behavior**

- The user's bans remain, and stay the user's: another user may enroll the phone. `unban_device` with the deleted user's opaque ID and the phone's permanent ID lifts one later.
- An open `await_challenge` on one of the user's challenges ends with `Expired` at the challenge's expiry, up to 5 seconds after it: the deletion itself does not end the wait.
- An opaque ID is never reused.

---

#### unlock_user_request_limits

Restores all of a user's attempts on every [per-user limit](#limits).

```rust,ignore
pub async fn unlock_user_request_limits(&self, opaque_id: &str) -> Result<(), Error>
```

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |
| `ResourceExhausted` | `RATE_LIMIT_EXCEEDED` | This user's unlocks are spent: 3, then one back every 10 minutes, on every plan |

**Behavior**

- It is intended for the end of a completed recovery. A lost phone may have spent the user's challenge attempts on sign-ins it could not answer, and enrolling the new phone does not restore them.
- Before a recovery, it would also lift the limit on unanswered challenges, which is what stops a flood of approval requests.
- It does not unlock TOTP codes locked after 100 wrong codes (`is_totp_locked()`). Only a new secret does.

---

### Devices

A user may have 3 active devices. No call returns a device's history; the deployment's server logs hold it.

#### list_devices_for_user

Lists a user's devices.

```rust,ignore
pub async fn list_devices_for_user(&self, opaque_id: &str) -> Result<Vec<Device>, Error>
```

**Returns** the user's [`Device`](#device)s, in every status: active, inactive and banned. It is empty for a user with no device.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |

**Behavior**

- Each device carries the permanent ID of its phone for the user. It differs for every user, relying party and deployment, so relying parties that compare their lists cannot link one handset's users by it, and one phone enrolled for 2 users has 2 permanent IDs.

---

#### revoke_device

Revokes one device. It can no longer sign in or approve, and the user's open challenges end if the device was active.

```rust,ignore
pub async fn revoke_device(&self, opaque_id: &str, device_id: &str) -> Result<(), Error>
```

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `DEVICE_NOT_FOUND` | The user has no device with that ID under the relying party. An unknown opaque ID, another user's device and another relying party's all receive the same answer. `subject()` is the device ID sent |

**Behavior**

- The device moves to `DeviceStatus::Inactive`. It is used again only after the user enrolls it again.
- Revoking a device that is not active succeeds and changes nothing.
- The user's TOTP secret is not replaced: the device's copy keeps producing valid codes. `issue_user_totp_enrollment` with `reuse_existing` false, called **after** the revocation, takes it away. A new secret goes to every device the user still has.

---

#### ban_device

Bans a phone for one user of the relying party: the user cannot enroll it again.

```rust,ignore
pub async fn ban_device(&self, opaque_id: &str, device_id: &str, reason: &str) -> Result<i32, Error>
```

**Parameters**

- `device_id` — one of the user's devices. The ban falls on its phone, for this user.
- `reason` — the relying party's note on the ban, up to 512 bytes, such as `"reported stolen"`.

**Returns** how many of the user's active devices on that phone the ban moved to `DeviceStatus::Banned`: 0 or 1, since a phone is active at most once for one user. The count is returned as the server sends it, a signed 32-bit integer, unchecked.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `DEVICE_NOT_FOUND` | As for `revoke_device` |
| `InvalidArgument` | `INVALID_ARGUMENT` | `reason` is over 512 bytes or holds NUL |

**Behavior**

- The ban is on the phone's permanent ID for the user, not on one enrollment.
- Banning a phone that is already banned succeeds and changes nothing.
- When the ban moves the user's active device, the user's challenges still waiting for an answer end `EXPIRED` and the call returns 1. A device that is no longer active keeps its status, its phone is banned for the user all the same, and the call returns 0. No call lists the relying party's bans.
- A ban reaches no other user: another user's device on the same phone keeps its status, and another user may enroll the phone.
- A ban applies to the calling relying party only.
- The user's TOTP secret is not replaced, as for `revoke_device`: it is replaced after the ban, not before.

---

#### unban_device

Lifts a user's ban on a phone, named by one of the user's devices or by its permanent ID.

```rust,ignore
pub async fn unban_device(&self, request: UnbanDeviceRequest) -> Result<(), Error>
```

**Parameters**, the fields of [`UnbanDeviceRequest`](#unbandevicerequest):

- `opaque_id` — the banned user. With `permanent_id`, the server checks only its form and does not look the user up, so the opaque ID of a deleted user is accepted. A ban is lifted only under the banned user's opaque ID: under another, the call succeeds and lifts nothing.
- `device_id` — one of the user's devices, whose phone's ban for the user is lifted.
- `permanent_id` — the phone's permanent ID as `list_devices_for_user` returned it for the user: up to 256 bytes of printable ASCII. After `delete_user`, which deletes the user's devices and keeps their bans, the permanent ID is the only way to name the phone.

Exactly one of `device_id` and `permanent_id` is set. The client sends the request as given and checks neither: the server refuses a request with both, or with neither, with `ErrorKind::InvalidArgument` on the field `device_id`. A malformed `permanent_id` is refused on the field `permanent_id`.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `DEVICE_NOT_FOUND` | With `device_id` only: as for `revoke_device` |

**Behavior**

- The user's banned devices on that phone move to `DeviceStatus::Inactive`, not to active: the user enrolls the phone again.
- Lifting a ban that does not exist succeeds and changes nothing.

---

### Challenges

A challenge asks the user to approve something on their phone. It is issued with `issue_auth_challenge`, and its answer is read with `await_challenge`. A challenge of the offline ceremony, in which the phone needs no network connection, is answered at the relying party's terminal and submitted with `submit_offline_answer`.

#### issue_auth_challenge

Issues a challenge to the user: to the user's phones in the online ceremony, or as request symbols for the relying party's terminal in the offline ceremony.

```rust,ignore
pub async fn issue_auth_challenge(&self, request: IssueAuthChallengeRequest) -> Result<Challenge, Error>
```

**Parameters**, in `IssueAuthChallengeRequest`, made with `IssueAuthChallengeRequest::new(opaque_id, context, min_strength)` and its setters:

- `opaque_id` — the user.
- `context` — **required.** What the user approves, as UTF-8 text the phone shows: 16 to 256 bytes, such as `"Transfer of 1,000 EUR to ACME Corp"`, and at most 160 bytes for `AnswerMode::Offline`. The user's signature covers it. [The challenge text](#the-challenge-text) lists what is refused.
- `min_strength` — **required.** The weakest unlock the approval may use: `AuthStrength::DeviceAccess` (biometric or passcode) or `AuthStrength::Biometric` (biometric only). An approval always meets it; a decline is not held to it.
- `.ttl(d)` — how long the challenge stays open: 30 to 300 seconds, sent in whole seconds, its fraction dropped. Without it, the challenge stays open 60 seconds, or 120 for `AnswerMode::Offline`, as it does for a TTL under one second, which is sent as 0. A TTL of 2^32 seconds or more, which the request's 32-bit field cannot carry, is refused before any request is sent, with `ErrorKind::InvalidArgument` and `is_status()` false.
- `.match_code(n)` — optional number matching. The relying party shows this number, 10 to 99, on its own screen; the user types it on the phone before approving. Without it, or with 0, there is none.
- `.location_constraint(c)` — an optional geofence, described under [LocationConstraint](#locationconstraint).
- `.challenge_id(id)` — optional: a 26-character uppercase ULID that the relying party creates, so that a request whose response was lost can be repeated without creating a second challenge. Without it, or when it is empty, the server creates the ID, and a repeated request creates a second challenge.
- `.answer_mode(mode)` — how the user answers. Without it, `AnswerMode::Unspecified`, the online ceremony. `AnswerMode::Offline` is the offline ceremony, described under [The offline ceremony](#the-offline-ceremony).

**Returns** a [`Challenge`](#challenge). In the online ceremony, the user's enrolled phones receive the challenge. In the offline ceremony, `offline_targets` holds a request symbol for each phone of the user that can answer offline.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |
| `NotFound` | `NO_ACTIVE_DEVICE_FOR_USER` | The user has no active device |
| `FailedPrecondition` | `USER_LOCKED` | The user is locked |
| `FailedPrecondition` | `NO_OFFLINE_DEVICE_FOR_USER` | The answer mode is `AnswerMode::Offline`, and none of the user's active devices can answer offline. `subject()` is the opaque ID sent. No attempt was spent; the user is asked by the online ceremony or by TOTP instead |
| `FailedPrecondition` | `DEVICE_INCAPABLE` | None of the user's active devices can meet `min_strength`, according to the capabilities each reported within the last 24 hours. A device that reported only `biometric` is also refused for `AuthStrength::DeviceAccess`; a device whose report is older than 24 hours is never refused |
| `InvalidArgument` | `MIN_STRENGTH_REQUIRED` | `min_strength` is `AuthStrength::Unspecified`. `field()` is `min_strength` |
| `InvalidArgument` | `INVALID_ARGUMENT` | A field is out of bounds or malformed: `context` (described below), the TTL, the match code, the geofence, an answer mode the server does not define, or a challenge ID that is not an uppercase ULID. For `AnswerMode::Offline`, also a geofence, a match code other than 0, or a `context` over 160 bytes. Or the challenge ID was already used for a different request. `field()` names it |
| `AlreadyExists` | `CHALLENGE_ALREADY_EXISTS` | The challenge ID was already used for this same request: the repetition found the challenge already issued |
| `ResourceExhausted` | `CHALLENGE_TOO_SOON` | The user's newest challenge is still open and less than 15 seconds old; `is_challenge_too_soon()` is true. No attempt was spent. The call is admitted again at `auto_expires_at()`, or once the user answers |
| `ResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's challenge attempts are spent, as listed under [Limits](#limits) |

Each challenge issued costs one of the user's attempts. So do these refusals: `USER_LOCKED`, `DEVICE_INCAPABLE`, and a reused challenge ID (`CHALLENGE_ALREADY_EXISTS`, or `INVALID_ARGUMENT` for a different request). An unknown user, a user with no active device, a user with no device that can answer offline (`NO_OFFLINE_DEVICE_FOR_USER`), `CHALLENGE_TOO_SOON` and a request that fails validation cost none.

**Behavior**

- A reused challenge ID is compared with the challenge it names on the user, `context`, `min_strength`, the match code, the geofence and the answer mode, not on the TTL.
- A phone enrolled after the challenge was issued cannot answer it.
- An approval with an unlock weaker than `min_strength` is refused to the phone and does not end the challenge, which stays open until another answer or its expiry.
- An approval that fails both the match code and the geofence ends `Rejected` with `VerificationFailure::WrongMatchCode`.

**Accessibility.** `AuthStrength::Biometric` accepts a biometric only, with no passcode. Some people cannot use one, for medical or physical reasons, or for a while after an injury. For those users a flag on the relying party's own user record selects `AuthStrength::DeviceAccess`, which accepts the passcode. Ydentifi never sees the flag. The passcode is accepted in the online ceremony only: a challenge of the offline ceremony is always answered after a biometric check, whatever `min_strength` asks.

##### The offline ceremony

In the offline ceremony the phone needs no network connection. The relying party's terminal shows a request symbol, the user's phone scans it, and the answer returns to the terminal as a code of 8 digits that the user types, or as an answer symbol that the terminal's reader reads. The relying party submits it with [`submit_offline_answer`](#submit_offline_answer).

- The terminal needs a display that can show one QR code, and a keypad, a QR reader, or both.
- The targets are the user's active devices that hold an offline key, at most 3, in enrollment order. A phone holds one where its application made one at enrollment.
- With two or more targets, the terminal lets the user choose the phone, labelled by `name` and `model`, and, where two look alike, by the first four characters of `device_id`, which the phone also shows. With one target, its symbol is shown at once. `name` and `model` are not checked by the server: the terminal shows them as untrusted text, escaped for the page or screen that shows them.
- `qr_encoded` is drawn unchanged, as one QR code in alphanumeric mode. The terminal keeps the `device_id` of the symbol it shows: that device is named when the answer is submitted.
- `context` is at most 160 bytes, besides the rules of [The challenge text](#the-challenge-text), and is refused where the phone would not show it as its bytes: the flags of England, Scotland and Wales, whose tag characters the phone's display drops, and U+180E in a Mongolian word, which an online challenge may carry. A geofence, and a match code other than 0, are refused.
- The phone answers only after a biometric check, with no passcode, whatever `min_strength` asks: `AuthStrength::DeviceAccess` admits the passcode in the online ceremony only.
- Without a TTL, the challenge stays open 120 seconds.
- The challenge is not sent to the phone over its connection. `await_challenge` reports its outcome as for any challenge, and `list_active_challenges` lists it while it is open.
- A repetition under the same challenge ID returns `AlreadyExists` and no symbols: the symbols of a challenge are made once.

**The terminal's session.** Each challenge is bound to the terminal session that issued it. The relying party keeps the challenge ID, and the device ID of the symbol shown, with that session on its own server, and submits an answer for that session only. The challenge ID is printed in the request symbol and is not a secret: an endpoint that takes a challenge ID and an answer from a browser without that binding lets anyone end another user's challenge, or guess at its code. When the session ends or is abandoned, no further answer is taken for its challenge, which then expires.

A server that does not offer offline approval issues an online challenge for a request of `AnswerMode::Offline`, and its answer names the online mode. `issue_auth_challenge` refuses that answer with `MalformedResponse`, which is not a status error. The online challenge that server issued runs to its expiry. An answer of `AnswerMode::Offline` with no target, or with a target whose `qr_encoded` is not `YOC:` followed by Base45 characters, is refused in the same way: the terminal has no symbol it may draw.

##### The challenge text

`context` is shown to the user, and the user's signature commits to its bytes. The server therefore refuses text a phone might show as something other than its bytes. It holds at most 256 bytes, every byte counted, and at least 16 bytes besides white space and characters that draw a blank, and at least one letter, digit or emoji. Judged against Unicode 17.0, it is refused if it holds:

- bytes that are not UTF-8, or text not in Unicode NFC;
- a control character, tabs and line breaks included, or U+2028 or U+2029;
- white space at either end or two in a row, or any space but U+0020, U+00A0, U+202F and U+3000;
- a private-use, noncharacter or unassigned code point, or U+FFFC;
- a bidirectional formatting character: the embeddings, overrides and isolates, and the marks U+200E, U+200F and U+061C;
- a zero-width joiner or non-joiner outside an emoji sequence Unicode recommends or the words of a script it shapes;
- a variation selector outside a sequence that selects a glyph, or any ideographic variation selector (U+E0100–U+E01EF);
- a tag character outside the flags of England, Scotland and Wales, or a regional indicator outside a recommended flag;
- any other invisible or formatting character, among them the Arabic number signs and the other prepended concatenation marks before a number (U+0600–U+0605, U+06DD, U+070F, U+0890, U+0891, U+08E2, U+110BD and U+110CD), whose sign over the number a phone's display drops;
- a character that draws a blank though it is not a space (U+2800, U+303F, U+1D159, U+13441, U+13442, U+1DA7F, U+1DA80, U+16FE4);
- a combining mark with nothing to mark, or more than six on one character;
- an overlay or enclosing mark (canonical combining class 1, such as the strokes U+0334–U+0338, and general category Me, such as U+20DD–U+20E0), which can strike out an amount the signature still commits to. U+20E3 at the end of a keycap emoji Unicode recommends is allowed.

The refusal names the character and its byte offset.

Real text uses some of what is refused. The relying party normalizes or strips it before it issues the challenge, as neither the client nor the server changes the text (`text.nfc().collect::<String>()`, with `UnicodeNormalization` from the `unicode-normalization` crate, handles the normalization):

- an emoji selector after an emoji that already shows as one (a star or check mark followed by U+FE0F), and a keycap without its U+FE0F;
- soft hyphens, and the zero-width space Thai, Khmer and Shan put between words;
- the Arabic number signs and the end of ayah before a number;
- a zero-width non-joiner where it breaks no join (Persian after alef, Sorani at a word's end);
- right-to-left marks and isolates around numbers and names;
- ideographic variation selectors in Japanese names;
- the Bassa Vah tone marks, some Vedic accents and the Church Slavonic number signs;
- tabs, line breaks, and doubled, leading or trailing spaces, and other space characters;
- the blank Braille pattern between Braille words, which is replaced by a space;
- text not in NFC: decomposed letters, marks in another order (such as Arabic shadda before its vowel, or pointed Hebrew), and Devanagari, Bengali, Gurmukhi and Oriya letters in their precomposed nukta forms.

The check is partial. It lets through:

- a space or a no-break space in each gap between words (about one bit a gap);
- a joiner after a virama in scripts whose fonts draw the same either way, such as Tamil and Sinhala (about 51 bits in 256 bytes);
- standardized variation selectors on CJK ideographs (about 42 bits), and the selector that gives a Myanmar letter its dotted form (about one bit a letter);
- up to six marks on each letter;
- emoji sequences newer than a phone's fonts, which it shows as their parts;
- look-alike letters from other scripts.

The phones draw the text from left to right in the order sent, whatever its letters, so a name in Hebrew or Arabic letters, or a single right-to-left sign in a name, cannot move the amounts and account numbers around it. Whole sentences in Hebrew or Arabic are not supported: their words and numbers follow each other from left to right, the wrong order for their reader.

---

#### await_challenge

Streams the frames of a challenge's wait, up to its outcome.

```rust,ignore
pub fn await_challenge(&self, challenge_id: &str) -> Streaming<ChallengeResult>
```

**Returns** a stream of [`ChallengeResult`](#challengeresult) frames, as described under [Streaming](#streaming). The first frame is the challenge's current state: `Pending`, `Delivered`, or already its outcome. The server ends the stream after the first frame whose status ends the wait, as `status.is_terminal()` reports: `Approved`, `Denied`, `Rejected`, `Expired` or `Dismissed`, which end the challenge, or `Superseded`, which ends this wait while the challenge stays open.

```rust,no_run
use std::time::{Duration, SystemTime};

use futures_util::StreamExt;
use ydentifi::{ChallengeStatus, Client};

async fn approved(
    client: &Client,
    challenge_id: &str,
    expires_at: SystemTime,
) -> Result<bool, ydentifi::Error> {
    // The server ends an unanswered wait up to 5 seconds after the
    // challenge's expiry, so the wait lasts until then, with a margin.
    let left = expires_at
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    let mut frames = client
        .with_timeout(left + Duration::from_secs(10))
        .await_challenge(challenge_id);
    while let Some(frame) = frames.next().await {
        let frame = frame?;
        if frame.status.is_terminal() {
            return Ok(frame.status == ChallengeStatus::Approved);
        }
    }
    Ok(false)
}
```

**Errors**, returned by the stream:

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `CHALLENGE_NOT_FOUND` | The relying party has no challenge with that ID. `subject()` is the ID sent |
| `InvalidArgument` | `INVALID_ARGUMENT` | `challenge_id` is not a ULID. `field()` is `challenge_id` |

**Behavior**

- A `ChallengeResult` names neither its challenge nor its user, and a wait on an approved challenge answers `Approved` again. The challenge ID is therefore kept on the relying party's server, bound to the user and the session that issued the challenge; it is never taken from the browser, and one `Approved` is accepted per challenge.
- The wait may begin before or after the user answers. An answer given before the stream opened arrives as its first frame.
- After the first frame, a frame is sent when the challenge reaches a terminal status. A delivery to the phone after the stream opened may or may not be reported by a `Delivered` frame.
- When no answer comes, the server ends the stream with `Expired` up to 5 seconds after the challenge expires. A deadline on the wait is required, as described under [Deadlines](#deadlines).
- A second wait on the same challenge, served by the same server, ends the first with `Superseded`.
- If the user is deleted during the wait, the wait ends with `Expired` at the challenge's expiry, up to 5 seconds after it.
- A challenge ID in lower case is answered with `CHALLENGE_NOT_FOUND`, although `issue_auth_challenge` refuses one with `INVALID_ARGUMENT`.
- `signature` is the phone's signature over the challenge. The server checked it before it declared `Approved`. No call returns the phone's key, so it cannot be checked independently; it is kept as a record. For a challenge of the offline ceremony it is the 64-byte ECDSA P-256 signature, `r` then `s`, of an answer symbol, and it is empty for an approval by code and on `Rejected`.

---

#### list_active_challenges

Lists a user's open challenges: those pending or delivered, not yet ended.

```rust,ignore
pub async fn list_active_challenges(&self, opaque_id: &str) -> Result<Vec<ActiveChallenge>, Error>
```

**Returns** the user's [`ActiveChallenge`](#activechallenge)s, possibly none.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |

**Behavior**

- A challenge past its expiry is not listed: the call ends it as `Expired`.

---

#### submit_offline_answer

Submits the answer to a challenge of the offline ceremony: the code the user typed, or the text of the answer symbol the terminal read.

```rust,ignore
pub async fn submit_offline_answer(&self, challenge_id: &str, device_id: &str, answer: OfflineAnswer) -> Result<ChallengeStatus, Error>
```

**Parameters**

- `challenge_id` — the challenge, as `Challenge::challenge_id` named it.
- `device_id` — the device whose request symbol the terminal showed, as `OfflineTarget::device_id` named it.
- `answer` — `OfflineAnswer::Code(code)`, the code the user typed: 8 ASCII digits, leading zeros kept, without the space the phone shows between its two halves; or `OfflineAnswer::Text(text)`, the text the terminal's reader returned for the phone's answer symbol: `YOA:` followed by 120 Base45 characters. Carriage returns and line feeds at the text's end, which a reader appends, are removed; nothing else is changed.

**Returns** the challenge's status after the answer is evaluated: `ChallengeStatus::Approved`, `Denied` or `Rejected`. The decline reason, the verification failure and the strength are read on `await_challenge`.

```rust,no_run
use ydentifi::{ChallengeStatus, Client, OfflineAnswer};

async fn submit(
    client: &Client,
    challenge_id: &str,
    device_id: &str,
    code: String,
) -> Result<bool, ydentifi::Error> {
    let status = client
        .submit_offline_answer(challenge_id, device_id, OfflineAnswer::Code(code))
        .await?;
    Ok(status == ChallengeStatus::Approved)
}
```

The form of the answer is checked before anything is sent. A code that is not 8 ASCII digits, and an answer text that does not begin `YOA:`, is not 124 bytes, holds a character outside the Base45 alphabet or does not decode to 80 bytes, are refused with `ErrorKind::InvalidArgument`; `is_malformed_offline_answer()` is true, and `is_status()` is false. The challenge is left as it was, and the answer may be entered again. A reader that types under another keyboard layout than the one it assumes changes letters of the prefix, and its text is refused here.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `InvalidArgument` | `INVALID_ARGUMENT` | `challenge_id` is not a ULID. `field()` is `challenge_id` |
| `NotFound` | `CHALLENGE_NOT_FOUND` | The relying party has no challenge with that ID. `subject()` is the ID sent |
| `FailedPrecondition` | `ANSWER_MODE_MISMATCH` | The challenge was not issued with `AnswerMode::Offline`. `subject()` is the ID sent |
| `FailedPrecondition` | `CHALLENGE_ALREADY_TERMINAL` | The challenge has ended, or is past its expiry, which marks it `Expired`. `subject()` is the ID sent. A submission that loses the challenge to another one at the same moment is answered so as well; the outcome is the first frame of `await_challenge` |
| `FailedPrecondition` | `USER_LOCKED` | The user was locked while the call was under way. `subject()` is the user's opaque ID. A lock made before the call ends the challenge `Expired` instead, and the call is refused `CHALLENGE_ALREADY_TERMINAL` |

A refusal evaluates nothing and leaves the challenge as it was.

**Behavior**

- A challenge takes one evaluated answer, and that answer ends it. `Approved` is the right code, or an answer symbol that carries a verified approval; `Denied` is an answer symbol that carries a verified decline. Anything else ends it `Rejected`, with `VerificationFailure::WrongOfflineAnswer`: a wrong code, an answer symbol whose signature does not verify under the named device's key, or a `device_id` that is not a target of the challenge or is not active.
- No count of wrong answers is kept. A wrong answer costs the challenge, and a further attempt needs a further challenge, which costs one of the user's attempts as any challenge does. The answer to a wrong answer carries its status and nothing more.
- An approval restores the user's challenge attempts in full. A decline, a wrong answer and an expiry do not.
- `device_id` is read as a UUID in its 36-character form, with its four hyphens, whatever the case of its letters. Any other form, such as a UUID in braces, with a `urn:uuid:` prefix or without hyphens, and an empty `device_id`, ends the challenge `Rejected` as a wrong answer.
- On `await_challenge`, an approval by code carries no signature; an approval or a decline by answer symbol carries the symbol's 64-byte ECDSA P-256 signature, `r` then `s`; `Rejected` carries no expression and no signature. `auth_strength` is `AuthStrength::Biometric` on `Approved` and `Denied`. No location is reported.
- After a call that ends without an answer, as on a deadline or a transport error, the server may have recorded the answer. The challenge's state is read with `await_challenge` before the answer is sent again: a challenge that has ended holds the outcome, and an answer sent to it again is refused with `CHALLENGE_ALREADY_TERMINAL`, which does not tell how it ended; a challenge still `Pending` did not receive it.
- Answers to one challenge are sent one at a time: a further answer is sent only after the call that carried the earlier one has ended and the challenge's state has been read with `await_challenge`.
- A server that does not offer offline approval answers with the gRPC code `Unimplemented`, which is `ErrorKind::Unimplemented`.

---

### TOTP

Every user has a TOTP secret from the moment the user is created, and the user's enrolled phones receive it. Codes are 6 digits, a new one every 30 seconds, SHA-1. The secret may also be given to a standard authenticator app.

#### issue_user_totp_enrollment

Returns the user's TOTP secret, or replaces it with a new one.

```rust,ignore
pub async fn issue_user_totp_enrollment(&self, opaque_id: &str, reuse_existing: bool) -> Result<TotpEnrollment, Error>
```

**Parameters**

- `reuse_existing` — `true` returns the current secret. `false` replaces it with a new one, which also unlocks codes locked after 100 wrong codes.

**Returns** a [`TotpEnrollment`](#totpenrollment): the secret in base32, its `otpauth://` URL, and that URL as a 255×255 QR code PNG. The URL's label may be changed, for example to show the user's name in an authenticator app.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |
| `FailedPrecondition` | `USER_LOCKED` | The user is locked |
| `FailedPrecondition` | `TOTP_SECRET_KEY_UNAVAILABLE` | `reuse_existing` is `true` and the stored secret cannot be read. A call with `false` issues a new one |
| `ResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's enrollment attempts are spent: 10, then one back every hour. Every call spends one |
| `Aborted` | `SERVER_UNAVAILABLE` | A status change or TOTP enrollment for the same user is in flight. The call may be repeated |

**Behavior**

- A new secret goes to every device the user still has.
- A secret is taken away from a phone in this order: the phone is removed (`revoke_device`, `ban_device` or `issue_recovery_invite`); this method is called with `reuse_existing` false; the user is then locked, if required. A phone removed after the new secret was issued may already hold it. Until this call, the old secret's codes still work, so the calls follow one another directly. A locked user is refused, which is why the lock comes last.

---

#### verify_user_totp

Checks a TOTP code the user typed.

```rust,ignore
pub async fn verify_user_totp(&self, opaque_id: &str, code: &str) -> Result<bool, Error>
```

**Parameters**

- `code` — exactly 6 ASCII digits.

**Returns** `true` when the code is valid. A code is checked against the current 30-second step and the steps on either side, about 90 seconds in all, and is accepted only if its step is later than the step of the last code accepted for the same secret. **A code therefore works once**: a code already accepted, or any code of an earlier or the same step, returns `false` and spends an attempt, as a wrong code does.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |
| `InvalidArgument` | `INVALID_ARGUMENT` | `code` is not 6 ASCII digits. `field()` is `totp_code` |
| `FailedPrecondition` | `USER_LOCKED` | The user is locked. The refusal spends an attempt |
| `FailedPrecondition` | `TOTP_LOCKED` | The user's codes are locked after 100 consecutive wrong codes; `is_totp_locked()` is true |
| `FailedPrecondition` | `TOTP_SECRET_KEY_UNAVAILABLE` | The stored secret cannot be read; `issue_user_totp_enrollment` issues a new one. The refusal spends an attempt |
| `ResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's attempts are spent, as listed under [Limits](#limits) |
| `Aborted` | `SERVER_UNAVAILABLE` | Another `verify_user_totp` for the same user is in flight. The call may be repeated |

**Behavior**

- A wrong code returns `Ok(false)` and spends an attempt. A valid code spends none.
- 100 consecutive wrong codes lock the user's codes. The 100th is checked and charged like any other, and returns the `TOTP_LOCKED` error. Every code after it returns that error without being checked or charged, a valid one too. A valid code before the 100th starts the count again.
- Only codes lock. The user stays active, and challenges still work. `User::totp_locked` shows the lock. Only `issue_user_totp_enrollment` with `reuse_existing` false lifts it.

---

### Enrollment and recovery

A user has one live invite at a time. Issuing an invite, of either kind, revokes the user's previous one.

#### issue_enrollment_invite

Issues an invite that the user scans with the Ydentifi app to enroll a phone.

```rust,ignore
pub async fn issue_enrollment_invite(&self, request: InviteRequest) -> Result<EnrollmentInvite, Error>
```

**Parameters**, in `InviteRequest`, made with `InviteRequest::new(opaque_id)` and its setters:

- `opaque_id` — the user.
- `.ttl(d)` — how long the invite can be scanned: 60 to 600 seconds, sent in whole seconds, its fraction dropped. Without it, the invite lasts 300 seconds, as it does for a TTL under one second, which is sent as 0. A TTL of 2^32 seconds or more, which the request's 32-bit field cannot carry, is refused before any request is sent, with `ErrorKind::InvalidArgument` and `is_status()` false.
- `.context(bytes)` — optional, up to 256 bytes. The phone does not show it, and the enrollment does not sign it.

**Returns** an [`EnrollmentInvite`](#enrollmentinvite--recoveryinvite). `qr_payload` is shown as a QR code.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |
| `FailedPrecondition` | `USER_LOCKED` | The user is locked. The refusal spends an attempt |
| `FailedPrecondition` | `MAX_DEVICES_REACHED` | The user already has 3 active devices; `is_device_limit_reached()` is true. No invite was issued, and an attempt was spent. The user's devices are listed, the user (once authenticated) chooses one to remove, it is revoked, and the invite is issued again |
| `InvalidArgument` | `INVALID_ARGUMENT` | The TTL or the context is out of bounds |
| `ResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's invite attempts are spent, as listed under [Limits](#limits) |

**Behavior**

- An invite enrolls one phone, once.
- Once the phone has claimed the invite, it has 2 more minutes to finish enrolling, even past the invite's expiry.

---

#### issue_recovery_invite

Revokes all of a user's active devices and issues an invite to enroll a new phone, for a user who has lost their phone.

```rust,ignore
pub async fn issue_recovery_invite(&self, request: InviteRequest) -> Result<RecoveryInvite, Error>
```

**Parameters**, in `InviteRequest`: the same as for `issue_enrollment_invite`.

**Returns** a [`RecoveryInvite`](#enrollmentinvite--recoveryinvite): an invite, and `revoked_device_count`, how many devices it revoked.

**Errors**

| `ErrorKind` | Reason | When |
|---|---|---|
| `NotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `subject()` is the opaque ID sent |
| `FailedPrecondition` | `USER_LOCKED` | The user is locked. The refusal spends an attempt |
| `InvalidArgument` | `INVALID_ARGUMENT` | The TTL or the context is out of bounds |
| `ResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's recovery attempts are spent, as listed under [Limits](#limits) |

**Behavior**

- **It revokes every active device of the user,** in the same step as it issues the invite, and ends every open challenge of the user as `Expired`. None of the revoked devices can sign in or approve again.
- **The server takes the call as the authority.** The relying party verifies, out of band, that the person is the user before the call.
- The revoked phones keep their copy of the TOTP secret, and the new phone receives the same secret. When a lost phone may be in someone else's hands, `issue_user_totp_enrollment` with `reuse_existing` false follows this call.
- After the recovery completes, `unlock_user_request_limits` restores the challenge attempts the lost phone spent.

---

## Types

The structs the calls return are `#[non_exhaustive]`: their fields are read directly, and a later version may add fields. The three request types are made with their `new` constructors and setters.

Every enum below is a wire enum: each variant stands for one value of the API, and `Unknown(i32)` holds a value this SDK does not name. `Display` gives the value's name, such as `APPROVED` for `ChallengeStatus::Approved`: the same name the other Ydentifi SDKs print. A value this SDK does not name prints as `UNKNOWN_<n>`. A variant prints the name of the value it stands for: `Unknown(1)`, made by hand, prints `ACTIVE` for `UserStatus`, as it is sent as 1. `i32::from` returns the wire value of a variant, and `From<i32>` makes the variant of a wire value, never `Unknown` for a value the SDK names. Equality and hashing follow the variant, as a `match` does: `Unknown(1)`, made by hand, is not equal to `UserStatus::Active`. Every type below is `#[non_exhaustive]`, so a `match` on one of the enums has a `_` arm.

### User

```rust,ignore
#[non_exhaustive]
pub struct User {
    pub opaque_id: String,
    pub status: UserStatus,
    pub created_at: SystemTime,
    pub last_authenticated_at: Option<SystemTime>, // a UTC day, at midnight; None until the first
    pub last_activity_at: Option<SystemTime>,      // a UTC day, at midnight; None until the first
    pub totp_locked: bool,                         // codes locked after 100 consecutive wrong codes
}
```

`last_authenticated_at` and `last_activity_at` hold the day only, not the time.

### UserStatus

```rust,ignore
#[non_exhaustive]
pub enum UserStatus {
    Unspecified, // 0
    Active,      // 1
    Locked,      // 2
    Unknown(i32),
}
```

### Device

```rust,ignore
#[non_exhaustive]
pub struct Device {
    pub device_id: String,    // one enrollment of one phone
    pub permanent_id: String, // the phone, for this user; names a banned phone to unban_device
    pub platform: DevicePlatform,
    pub status: DeviceStatus,
    pub created_at: SystemTime,
    pub last_authenticated_at: Option<SystemTime>, // a UTC day, at midnight; None until the first
    pub name: String,  // unchecked; shown as untrusted text
    pub model: String, // what the phone declared it is, such as "iPhone17,4"; unchecked
}
```

### DevicePlatform

```rust,ignore
#[non_exhaustive]
pub enum DevicePlatform {
    Unspecified, // 0
    Ios,         // 1
    Android,     // 2
    Unknown(i32),
}
```

### DeviceStatus

```rust,ignore
#[non_exhaustive]
pub enum DeviceStatus {
    Unspecified, // 0
    Active,      // 1
    Inactive,    // 3: revoked or replaced
    Banned,      // 4
    Unknown(i32),
}
```

### UnbanDeviceRequest

```rust,no_run
use ydentifi::UnbanDeviceRequest;

fn by_permanent_id(opaque_id: &str, permanent_id: &str) -> UnbanDeviceRequest {
    UnbanDeviceRequest::new(opaque_id).permanent_id(permanent_id)
}
```

`Debug` shows every field.

### Challenge

```rust,ignore
#[non_exhaustive]
pub struct Challenge {
    pub challenge_id: String,
    pub expires_at: SystemTime,
    pub answer_mode: AnswerMode,
    pub offline_targets: Vec<OfflineTarget>, // empty unless answer_mode is Offline
}
```

### AnswerMode

```rust,ignore
#[non_exhaustive]
pub enum AnswerMode {
    Unspecified, // 0: the online ceremony
    Offline,     // 1: the offline ceremony
    Unknown(i32),
}
```

### OfflineTarget

```rust,ignore
#[non_exhaustive]
pub struct OfflineTarget {
    pub device_id: String, // passed to submit_offline_answer when this symbol is shown
    pub name: String,  // unchecked; shown as untrusted text
    pub model: String, // as the device declared it; not verified
    pub platform: DevicePlatform,
    pub qr_encoded: String, // "YOC:" and Base45 characters, drawn unchanged as one QR code
}
```

### OfflineAnswer

```rust,ignore
#[non_exhaustive]
pub enum OfflineAnswer {
    Code(String), // 8 ASCII digits
    Text(String), // "YOA:" and 120 Base45 characters
}
```

`Debug` shows the code and the text as their length only, such as `Code(<redacted 8 bytes>)`.

### IssueAuthChallengeRequest

```rust,no_run
use std::time::Duration;

use ydentifi::{AuthStrength, IssueAuthChallengeRequest, LocationConstraint, LocationEnforcement};

fn transfer(opaque_id: &str) -> IssueAuthChallengeRequest {
    IssueAuthChallengeRequest::new(opaque_id, "Transfer of 1,000 EUR to ACME Corp", AuthStrength::Biometric)
        .ttl(Duration::from_secs(120))
        .match_code(42)
        .location_constraint(LocationConstraint::new(48.8566, 2.3522, 1_000, LocationEnforcement::Required))
}
```

The example sets no `challenge_id`, and the server creates the ID. A relying party that repeats a request whose response was lost sets `challenge_id` to a ULID of its own, new for each challenge and the same in each repetition of its request: an ID already sent with another request is refused with `INVALID_ARGUMENT`.

### ChallengeResult

```rust,ignore
#[non_exhaustive]
pub struct ChallengeResult {
    pub status: ChallengeStatus,         // what happened
    pub expression: ChallengeExpression, // what the user answered
    pub signature: Vec<u8>,              // the phone's signature, as described under await_challenge

    pub decline_reason: DeclineReason,             // set only when status is Denied
    pub verification_failure: VerificationFailure, // set only when status is Rejected

    pub location_result: Option<LocationResult>, // set only when the phone reported a location
    pub emitted_at: SystemTime,                   // when the server sent the frame

    pub auth_strength: AuthStrength, // the unlock the phone used; meets min_strength only on Approved
}
```

### ChallengeStatus

```rust,ignore
#[non_exhaustive]
#[must_use]
pub enum ChallengeStatus {
    Unspecified, // 0
    Pending,     // 1
    Delivered,   // 2
    Approved,    // 3: ends the challenge
    Denied,      // 4: ends it: the user refused
    Expired,     // 5: ends it
    Superseded,  // 6: ends this wait; the challenge stays open
    Dismissed,   // 7: ends it
    Rejected,    // 8: ends it: a check refused the approval, or the offline answer was wrong
    Unknown(i32),
}
```

`status.is_terminal()` reports whether a status ends a wait: each status that ends the challenge, and `Superseded`.

Only `Approved` authorises access. `ChallengeStatus` is `#[must_use]`: a status that `submit_offline_answer` returns, and that is dropped unread, as in `client.submit_offline_answer(c, d, a).await?;`, draws a warning, since `Rejected` and `Denied` are returned as `Ok`.

### ChallengeExpression / DeclineReason / VerificationFailure

```rust,ignore
#[non_exhaustive]
pub enum ChallengeExpression {
    Unspecified, // 0
    Approved,    // 1
    Declined,    // 2
    Dismissed,   // 3
    Unknown(i32),
}

#[non_exhaustive]
pub enum DeclineReason {
    Unspecified,     // 0
    NotMe,           // 1
    SecurityConcern, // 2
    WrongDetails,    // 3
    Cancelled,       // 4
    Unknown(i32),
}

#[non_exhaustive]
pub enum VerificationFailure {
    Unspecified,        // 0
    LocationMismatch,   // 1
    WrongMatchCode,     // 2
    WrongOfflineAnswer, // 3
    Unknown(i32),
}
```

### Distinguishing a refusal from a failed check

`status` is what happened. `expression` is what the user answered. They usually agree, and differ in one case: the user approves and a check refuses the approval. That arrives as `Rejected`, with expression `Approved`. A wrong answer to a challenge of the offline ceremony arrives as `Rejected` with `VerificationFailure::WrongOfflineAnswer` and no expression, since the server cannot tell what the user answered.

```rust,no_run
use ydentifi::{ChallengeResult, ChallengeStatus};

fn record(result: &ChallengeResult) {
    match result.status {
        ChallengeStatus::Approved => println!("access is granted"),
        ChallengeStatus::Denied => println!("declined: {}", result.decline_reason),
        ChallengeStatus::Rejected => println!("refused by a check: {}", result.verification_failure),
        other => println!("{other}"),
    }
}
```

Only `Approved` grants access, so a branch on `status` alone is safe. The other fields give an accurate record.

`Rejected` with `VerificationFailure::WrongMatchCode` calls for action. A user who approves and types a number that was not on the relying party's screen is what an approval driven from another session looks like, which is what number matching exists to detect. Recording it as a decline by the user records the opposite of what happened.

### AuthStrength

```rust,ignore
#[non_exhaustive]
pub enum AuthStrength {
    Unspecified,  // 0: refused as a min_strength
    DeviceAccess, // 1: biometric or passcode
    Biometric,    // 2: biometric only
    Unknown(i32),
}
```

### ActiveChallenge

```rust,ignore
#[non_exhaustive]
pub struct ActiveChallenge {
    pub challenge_id: String,
    pub status: ChallengeStatus, // Pending or Delivered
    pub context: Vec<u8>,
    pub location_constraint: Option<LocationConstraint>,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub delivered_at: Option<SystemTime>, // None until delivered
}
```

### LocationConstraint

```rust,ignore
#[non_exhaustive]
pub struct LocationConstraint {
    pub latitude: f64,       // -90 to 90
    pub longitude: f64,      // -180 to 180
    pub radius_meters: u32,  // 50 to 500,000
    pub enforcement: LocationEnforcement,
}

#[non_exhaustive]
pub enum LocationEnforcement {
    Unspecified, // 0: refused
    Advisory,    // 1: reported, not enforced
    Required,    // 2: outside it, an approval is Rejected
    Unknown(i32),
}
```

A constraint is made with `LocationConstraint::new(latitude, longitude, radius_meters, enforcement)`. The server refuses `LocationEnforcement::Unspecified`.

### LocationResult

```rust,ignore
#[non_exhaustive]
pub struct LocationResult {
    pub bucket: LocationBucket,
    pub accuracy: LocationAccuracy,
}

#[non_exhaustive]
pub enum LocationBucket {
    Unspecified,  // 0
    WithinRadius, // 1
    Near,         // 2
    Far,          // 3
    Unavailable,  // 4
    DeniedByUser, // 5
    Unknown(i32),
}

#[non_exhaustive]
pub enum LocationAccuracy {
    Unspecified, // 0
    High,        // 1
    Medium,      // 2
    Low,         // 3
    Unknown(i32),
}
```

The phone checks the constraint itself and reports only a bucket and an accuracy class, with an approval. The result carries no coordinates, and it is `None` on a decline, a dismissal, an expiry, and an approval without a reported location.

### InviteRequest

```rust,no_run
use std::time::Duration;

use ydentifi::InviteRequest;

fn invite(opaque_id: &str) -> InviteRequest {
    InviteRequest::new(opaque_id)
        .ttl(Duration::from_secs(600))
        .context("enrolment from the account page")
}
```

### EnrollmentInvite / RecoveryInvite

```rust,ignore
#[non_exhaustive]
pub struct EnrollmentInvite {
    pub invite_token: Vec<u8>,
    pub qr_payload: Vec<u8>, // shown as a QR code
    pub expires_at: SystemTime,
}

#[non_exhaustive]
pub struct RecoveryInvite {
    pub invite_token: Vec<u8>,
    pub qr_payload: Vec<u8>,
    pub expires_at: SystemTime,
    pub revoked_device_count: u32,
}
```

`invite_token` and `qr_payload` are secrets: whoever holds them can enroll a phone for the user. `Debug` shows them as their length only, such as `<redacted 32 bytes>`, and `expires_at` in RFC 3339 to the second, in UTC: `EnrollmentInvite { invite_token: <redacted 32 bytes>, qr_payload: <redacted 96 bytes>, expires_at: 2026-10-07T12:00:00Z }`. The fields read as normal, so a serializer of the relying party's own, or a log of the fields themselves, shows them in full.

### TotpEnrollment

```rust,ignore
#[non_exhaustive]
pub struct TotpEnrollment {
    pub qr_code_png_base64: String, // the otpauth:// URL as a QR code, a base64 PNG
    pub totp_url: String,           // otpauth://totp/...
    pub secret_base32: String,      // the same secret in base32
}
```

All three fields carry the TOTP secret and are not to be logged or stored in plain text. `Debug` shows them as their length only. The fields read as normal, so a log of the fields themselves shows them in full.

### Error and ErrorReason

`Error` and its accessors are described under [Error handling](#error-handling). `ErrorReason` is a wire enum, as above, with a variant for every reason of the protocol, such as `ErrorReason::UserNotFound`; `Display` gives the reason's name, such as `USER_NOT_FOUND`.

---

## Version

```rust,ignore
ydentifi::VERSION // "0.2.1"
```

The default user agent is `"ydentifi-rust/0.2.1"`, which the gRPC library follows with its own name. Versions are 0.x: a minor version may change the API.

---

## Examples

Every method of `Client` has an example in its [API documentation](https://docs.rs/ydentifi). The [examples](https://github.com/ydentifi/rust/tree/main/examples) directory holds complete programs:

- `quick_start.rs` — a user is created and read back;
- `sign_in.rs` — a challenge is issued and its outcome awaited;
- `enroll.rs` — an enrollment invite is issued for the Ydentifi app to scan;
- `bulk_import.rs` — a user base is created in one streamed call, under an idempotency key;
- `totp.rs` — a TOTP code is checked;
- `offline.rs` — a challenge of the offline ceremony is issued, and the code the user typed is submitted.

Each reads its configuration from the environment variables of [Configuration](#configuration), and runs with `cargo run --example <name>`.

---

## License

Apache License 2.0. See [LICENSE](LICENSE).

//! A client of the Ydentifi relying-party API.
//!
//! # Configuration
//!
//! [`Client::builder`] returns a [`ClientBuilder`], which builds a [`Client`]
//! from its settings and from environment variables. A server address, the
//! relying party's mTLS certificate and key, and the deployment's CA bundle
//! are required. A TLS verification name, keepalive parameters, a user agent
//! and a default timeout may also be given. A certificate given as files is
//! read again for each new connection, so a renewed certificate written to the
//! same files is used from the next connection onwards.
//!
//! ```no_run
//! # async fn run() -> Result<(), ydentifi::Error> {
//! let client = ydentifi::Client::builder()
//!     .server_addr("auth.example.com:443")
//!     .cert_files("rp.crt", "rp.key")
//!     .ca_file("ca.crt")
//!     .build()?;
//! let opaque_id = client.create_user().await?;
//! let user = client.get_user(&opaque_id).await?;
//! println!("{} is {}", user.opaque_id, user.status);
//! client.close();
//! # Ok(())
//! # }
//! ```
//!
//! # Runtime
//!
//! Every call is asynchronous and runs on a Tokio runtime with its time and
//! I/O drivers enabled (`enable_all`, as `#[tokio::main]` builds it): on a
//! runtime without its time driver, a call that sets a timer panics, as
//! Tokio's timers do, and every call with a deadline sets one. A
//! call outside a Tokio runtime is refused with [`ErrorKind::Configuration`]. A client may be built
//! outside a runtime: its first call makes the connection, whose background
//! task runs on that call's runtime. A call on another runtime makes a new
//! connection there, so a client that moves between runtimes reconnects at
//! each move; one runtime per client avoids it.
//!
//! # Errors
//!
//! Every fallible method returns [`Error`]. [`Error::kind`] classifies it by
//! the gRPC code of the server's answer, or as a local refusal such as an
//! invalid configuration. [`Error::reason`] is the server's reason, and the
//! other accessors return the remaining details of the answer.
//!
//! ## Errors any call can return
//!
//! Each method's `# Errors` section lists that call's own errors. Any call
//! can also return these:
//!
//! - [`ErrorKind::Unavailable`]: The server cannot be reached, or the TLS
//!   handshake refused the certificate: a CA the deployment does not use
//!   issued it, or it has expired. The handshake fails before any gRPC status
//!   exists, so there is no reason.
//! - [`ErrorKind::Unavailable`] (`LICENSE_USER_CAP_REACHED`): The deployment
//!   holds over 110% of its licensed seats. Every call is refused until its
//!   operator acts.
//! - [`ErrorKind::Unavailable`] (`SERVER_UNAVAILABLE`): The server cannot
//!   read its own seat counts, so it refuses rather than guess.
//! - [`ErrorKind::Unavailable`] (`SERVER_TIMEOUT`): The server's database
//!   did not answer in time, as when it is overloaded. A retry with
//!   backoff may succeed.
//! - [`ErrorKind::Unauthenticated`] (`MTLS_CERT_REFUSED`): The certificate
//!   passed the handshake but names no relying party the server knows.
//! - [`ErrorKind::Unauthenticated`] (`MTLS_CERT_EXPIRED`): The certificate
//!   expired after the connection opened. A renewed certificate is used from
//!   the next connection.
//! - [`ErrorKind::PermissionDenied`] (`PERMISSION_DENIED`): The deployment's
//!   operator has disabled the relying party.
//! - [`ErrorKind::FailedPrecondition`] (`LICENSE_EXPIRED`): The deployment's
//!   license expired more than 30 days ago.
//! - [`ErrorKind::FailedPrecondition`] (`LICENSE_VIOLATED`): The server has
//!   no license loaded, or refuses the deployment's license for a reason
//!   other than its expiry and its licensed seats, such as a policy version
//!   this server does not support. Every call is refused until its operator
//!   installs a license the server accepts.
//! - [`ErrorKind::InvalidArgument`] (`INVALID_ARGUMENT`): An ID is malformed:
//!   an opaque ID that is not 64 lowercase hexadecimal characters, a device
//!   ID that is not a UUID (an empty one included), a permanent ID that is
//!   over 256 bytes or not printable ASCII, or a challenge ID that is not a
//!   ULID. `field()` names it. The device ID of
//!   [`Client::submit_offline_answer`] is the exception: it is evaluated as
//!   part of the answer, as described there.
//! - [`ErrorKind::Aborted`] (`SERVER_UNAVAILABLE`): A concurrent call on the
//!   same user, device or key held a lock for over 5 seconds. Nothing
//!   changed; the call may be repeated.
//! - [`ErrorKind::DeadlineExceeded`]: The call ran past its client's timeout
//!   or deadline, and the client ended it.
//! - [`ErrorKind::DeadlineExceeded`] (`SERVER_TIMEOUT`): The call ran past 30
//!   seconds, the server's limit for a call that is not a stream, or the
//!   server ended it at the call's deadline before the client did.
//! - [`ErrorKind::Cancelled`]: The client was closed.
//! - [`ErrorKind::Internal`] (`SERVER_INTERNAL`): The server failed. The
//!   message carries the trace ID: `YDFI_ERROR_SERVER_INTERNAL [<trace ID>]`.
//! - [`ErrorKind::Internal`] (`SERVER_INTERNAL`): The server could not read
//!   the relying party's record to authenticate the call.
//! - [`ErrorKind::MalformedResponse`]: An answer of the server could not be
//!   read, such as a time that is not RFC 3339, or an empty time in a field
//!   the server always sets, such as the `emitted_at` of a wait frame. A
//!   server that keeps to its protocol causes it in one case only: a server
//!   that does not offer offline approval answers a request of
//!   [`AnswerMode::Offline`] with an online challenge, which
//!   [`Client::issue_auth_challenge`] refuses.
//! - [`ErrorKind::Configuration`]: The call was made outside a Tokio runtime.
//! - [`ErrorKind::ResourceExhausted`] with no reason: The request is over 64
//!   KiB, a message of the server's answer is over the client's limit of 4
//!   MiB, or the server reset the call's stream with HTTP/2
//!   `ENHANCE_YOUR_CALM`. None is a per-user limit. A connection the server
//!   closes with a `GOAWAY` of `ENHANCE_YOUR_CALM`, as it does for pings more
//!   frequent than it allows, ends its calls with [`ErrorKind::Unavailable`].
//!
//! The SDK never repeats a call itself, with one exception: a call that the
//! server never received is sent once more, as gRPC's transparent retry
//! does. A call counts as never received only when its connection closed
//! before its request was written, or when the server refused its stream
//! before any processing: HTTP/2 `REFUSED_STREAM`, or a `GOAWAY` whose last
//! stream identifier is below the stream's. A stream refused with
//! `REFUSED_STREAM` is sent again on the same connection, and any other call
//! on a new connection. A call that
//! the server may have received is never sent again, whatever its error. A
//! stream is sent once more only while it opens: once the server has answered
//! it, it is never sent again. The second attempt keeps the call's deadline,
//! and its failure is the call's error. A call in flight when the server
//! retires its connection, at the end of its maximum connection age, can still
//! end [`ErrorKind::Unavailable`], its cause a broken pipe, after the server
//! received it: the close cut its answer off. Its outcome is then unknown; the
//! caller reads the state before it repeats the call.
//!
//! # Deadlines and cancellation
//!
//! A call that is not a stream ends after the client's default timeout, 30
//! seconds unless [`ClientBuilder::timeout`] sets another. A stream has no
//! default limit. [`Client::with_timeout`] and [`Client::with_deadline`]
//! return a client whose calls end at the time given. A call is cancelled by
//! dropping its future, and a stream by dropping the stream: the server is
//! told that the call ended.
//!
//! # Streams
//!
//! [`Client::bulk_create_users`], [`Client::export_users`] and
//! [`Client::await_challenge`] return a [`Streaming`], a
//! `futures_core::Stream`. It is read with a combinator such as `next` of
//! `futures_util::StreamExt`, for which the `futures-util` or `futures` crate
//! is added as a dependency.
//!
//! # Concurrency
//!
//! A [`Client`] is cheap to clone, and every clone shares one connection.
//! It is `Send` and `Sync`, and may be used by many tasks at once.

#[macro_use]
mod macros;

mod client;
mod config;
mod convert;
mod error;
mod proto;
mod reason;
#[cfg(test)]
mod sdk_cases;
mod streaming;
mod tls;
mod types;

pub use client::{Client, ClientBuilder};
pub use error::{Error, ErrorKind};
pub use reason::ErrorReason;
pub use streaming::Streaming;
pub use types::{
    ActiveChallenge, AnswerMode, AuthStrength, Challenge, ChallengeExpression, ChallengeResult,
    ChallengeStatus, DeclineReason, Device, DevicePlatform, DeviceStatus, EnrollmentInvite,
    InviteRequest, IssueAuthChallengeRequest, LocationAccuracy, LocationBucket, LocationConstraint,
    LocationEnforcement, LocationResult, OfflineAnswer, OfflineTarget, RecoveryInvite,
    TotpEnrollment, UnbanDeviceRequest, User, UserStatus, VerificationFailure,
};

/// The semantic version of this SDK release, sent in the default user agent.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The result of a call of this SDK.
pub type Result<T, E = Error> = std::result::Result<T, E>;

// The README's examples, compiled as the crate's doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

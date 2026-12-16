//! The SDK's error type.

use std::error::Error as StdError;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use tonic::Code;

use crate::proto::identity;
use crate::reason::ErrorReason;
use crate::tls::ConnectionClosed;

/// The kind of an [`Error`]: the gRPC code of the server's answer, or the
/// local refusal the SDK made before any answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The user, device or challenge does not exist for the calling relying
    /// party. Another relying party's receives the same answer.
    NotFound,
    /// What the call would create already exists, as on a repeated request
    /// with the same challenge ID.
    AlreadyExists,
    /// The server refused the client certificate after the TLS handshake: it
    /// names no relying party the server knows, or it expired after the
    /// connection opened.
    Unauthenticated,
    /// The relying party is disabled.
    PermissionDenied,
    /// A per-user limit is spent (`RATE_LIMIT_EXCEEDED`), the relying party
    /// holds as many users as it may (`MAX_USERS_REACHED`), or a challenge was
    /// issued too soon after the last (`CHALLENGE_TOO_SOON`, see
    /// [`Error::is_challenge_too_soon`]).
    ResourceExhausted,
    /// The state of the user or the deployment does not allow the call;
    /// [`Error::reason`] names the state.
    FailedPrecondition,
    /// The server refused the request as invalid, and [`Error::field`] names
    /// the field; or the SDK refused an argument before sending it, such as a
    /// TTL of 2^32 seconds or more, or an offline answer of the wrong form
    /// (see [`Error::is_malformed_offline_answer`]).
    InvalidArgument,
    /// The server could not be reached, the TLS handshake failed, or the
    /// deployment holds more users than its license allows
    /// (`LICENSE_USER_CAP_REACHED`).
    Unavailable,
    /// A concurrent call on the same user, device or key held a lock too
    /// long. The call changed nothing and may be made again.
    Aborted,
    /// The call ran past its deadline.
    DeadlineExceeded,
    /// The call was cancelled, as is every call in flight or made after
    /// [`Client::close`](crate::Client::close).
    Cancelled,
    /// The server failed. [`Error::trace_id`] allows the deployment's
    /// operators to find the call in the server's logs.
    Internal,
    /// The server does not implement the call, as a server that does not
    /// offer offline approval answers
    /// [`submit_offline_answer`](crate::Client::submit_offline_answer).
    Unimplemented,
    /// The client's configuration is missing, invalid or conflicting, or a
    /// call was made outside a Tokio runtime. A file is named by its base
    /// name only.
    Configuration,
    /// An answer of the server could not be read, such as a time that is not
    /// RFC 3339; or an issued challenge's answer mode is not the one the
    /// request named, or a challenge of
    /// [`AnswerMode::Offline`](crate::AnswerMode::Offline) has no target or a
    /// target whose symbol is not `YOC:` followed by Base45 characters.
    MalformedResponse,
    /// A gRPC code that no other kind stands for, as a newer server or the
    /// transport may give.
    Other,
}

impl fmt::Display for ErrorKind {
    /// Writes the kind in words, such as "not found".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ErrorKind::NotFound => "not found",
            ErrorKind::AlreadyExists => "already exists",
            ErrorKind::Unauthenticated => "unauthenticated",
            ErrorKind::PermissionDenied => "permission denied",
            ErrorKind::ResourceExhausted => "resource exhausted",
            ErrorKind::FailedPrecondition => "failed precondition",
            ErrorKind::InvalidArgument => "invalid argument",
            ErrorKind::Unavailable => "unavailable",
            ErrorKind::Aborted => "aborted",
            ErrorKind::DeadlineExceeded => "deadline exceeded",
            ErrorKind::Cancelled => "cancelled",
            ErrorKind::Internal => "internal",
            ErrorKind::Unimplemented => "unimplemented",
            ErrorKind::Configuration => "configuration",
            ErrorKind::MalformedResponse => "malformed response",
            ErrorKind::Other => "other",
        })
    }
}

/// An error of a call or of building a client.
///
/// A status error, the answer of the server or of the transport to a call,
/// carries the gRPC code and the details of the answer; a call past its
/// deadline or of a closed client is one. A local refusal carries none: an
/// invalid configuration ([`ErrorKind::Configuration`]), an answer that
/// cannot be read ([`ErrorKind::MalformedResponse`]), or an argument the SDK
/// refused before sending it ([`ErrorKind::InvalidArgument`]), an offline
/// answer of the wrong form among them
/// ([`Error::is_malformed_offline_answer`]).
pub struct Error {
    inner: Box<Inner>,
}

struct Inner {
    kind: ErrorKind,
    code: Option<i32>,
    reason: ErrorReason,
    message: String,
    trace_id: Option<String>,
    field: Option<String>,
    subject: Option<String>,
    auto_expires_at: Option<SystemTime>,
    /// The status details the details above were read from; empty when none
    /// were read.
    details: Vec<u8>,
    /// The text of the transport failures behind a status error, which
    /// `Display` writes after the message; `None` for an answer of the server
    /// or a local refusal.
    cause: Option<String>,
    /// Whether the transport, not the server, gave the status.
    transport: bool,
    /// Whether the server had answered the call before the transport
    /// failed, so that the connection, and its TLS handshake, worked.
    answered: bool,
    /// Whether the SDK refused an offline answer of the wrong form.
    malformed_offline_answer: bool,
}

/// The end of the text of an `Unavailable` error that carries no reason: a
/// failed TLS handshake can read as the last address's network fault, such
/// as "network is unreachable" for an IPv6 address the host cannot reach.
const UNAVAILABLE_HINT: &str = "; if the server is reachable, the TLS handshake may have failed: \
     check the CA bundle, the server name and the client certificate";

impl Error {
    /// Returns the kind of the error.
    pub fn kind(&self) -> ErrorKind {
        self.inner.kind
    }

    /// Returns the gRPC status code of a status error, or `None` for a local
    /// refusal.
    pub fn code(&self) -> Option<i32> {
        self.inner.code
    }

    /// Reports whether the error is the server's or the transport's answer
    /// to a call, rather than a local refusal.
    pub fn is_status(&self) -> bool {
        self.inner.code.is_some()
    }

    /// Returns the server's reason, or [`ErrorReason::Unspecified`] when the
    /// answer carries none.
    pub fn reason(&self) -> ErrorReason {
        self.inner.reason
    }

    /// Returns the message of the server's answer, or the description of a
    /// local refusal.
    pub fn message(&self) -> &str {
        &self.inner.message
    }

    /// Returns the call's W3C trace ID, 32 hexadecimal characters, when the
    /// server sent one. It allows the deployment's operators to find the call
    /// in the server's logs.
    pub fn trace_id(&self) -> Option<&str> {
        self.inner.trace_id.as_deref()
    }

    /// Returns the request field that failed validation, when the server
    /// named one.
    pub fn field(&self) -> Option<&str> {
        self.inner.field.as_deref()
    }

    /// Returns what the refusal refers to, when the server named it: the
    /// opaque ID on a refusal about the user, such as `USER_NOT_FOUND` or
    /// `NO_OFFLINE_DEVICE_FOR_USER`; the device ID on `DEVICE_NOT_FOUND`; the
    /// challenge ID on `CHALLENGE_NOT_FOUND`, `ANSWER_MODE_MISMATCH` and
    /// `CHALLENGE_ALREADY_TERMINAL`; and the limit on `RATE_LIMIT_EXCEEDED`
    /// and `CHALLENGE_TOO_SOON`. Each is the value the call sent, except on
    /// the `USER_LOCKED` of
    /// [`submit_offline_answer`](crate::Client::submit_offline_answer), which
    /// names the opaque ID of the challenge's user.
    pub fn subject(&self) -> Option<&str> {
        self.inner.subject.as_deref()
    }

    /// Returns the time from which the refused call is admitted again, set on
    /// `RATE_LIMIT_EXCEEDED` from a per-user limit and on
    /// `CHALLENGE_TOO_SOON`.
    pub fn auto_expires_at(&self) -> Option<SystemTime> {
        self.inner.auto_expires_at
    }

    /// Returns the status details of a status error: the encoded
    /// `google.rpc.Status` that the answer carried in its
    /// `grpc-status-details-bin` trailer, from which the reason and the other
    /// details are read. With [`code`](Self::code) and
    /// [`message`](Self::message), it gives the gRPC status the error was
    /// made from. It is empty when the answer carried none, when they do not
    /// carry the call's own code and message, and for a local refusal.
    pub fn details(&self) -> &[u8] {
        &self.inner.details
    }

    /// Reports whether the user's newest challenge is still open and less
    /// than 15 seconds old: the reason `CHALLENGE_TOO_SOON` under the kind
    /// [`ErrorKind::ResourceExhausted`]. The refusal spends none of the user's
    /// attempts; [`Error::auto_expires_at`] is the time from which a new
    /// challenge is admitted.
    pub fn is_challenge_too_soon(&self) -> bool {
        self.inner.kind == ErrorKind::ResourceExhausted
            && self.inner.reason == ErrorReason::ChallengeTooSoon
    }

    /// Reports whether an enrolment invite was refused because the user has
    /// three active devices: the reason `MAX_DEVICES_REACHED` under the kind
    /// [`ErrorKind::FailedPrecondition`].
    pub fn is_device_limit_reached(&self) -> bool {
        self.inner.kind == ErrorKind::FailedPrecondition
            && self.inner.reason == ErrorReason::MaxDevicesReached
    }

    /// Reports whether 100 consecutive incorrect codes have locked the user's
    /// TOTP verification: the reason `TOTP_LOCKED` under the kind
    /// [`ErrorKind::FailedPrecondition`]. A new TOTP secret lifts the lock.
    pub fn is_totp_locked(&self) -> bool {
        self.inner.kind == ErrorKind::FailedPrecondition
            && self.inner.reason == ErrorReason::TotpLocked
    }

    /// Reports whether
    /// [`submit_offline_answer`](crate::Client::submit_offline_answer)
    /// refused the answer's form before sending anything: a code that is not
    /// 8 ASCII digits, or an answer text that is not `YOA:` and 120 Base45
    /// characters decoding to 80 bytes. The error is of the kind
    /// [`ErrorKind::InvalidArgument`] and is not a status error; the
    /// challenge is left as it was, and the answer may be entered again. It
    /// is false for every status error, the server's `INVALID_ARGUMENT`
    /// included.
    pub fn is_malformed_offline_answer(&self) -> bool {
        self.inner.kind == ErrorKind::InvalidArgument && self.inner.malformed_offline_answer
    }

    fn local(kind: ErrorKind, message: String) -> Self {
        Error {
            inner: Box::new(Inner {
                kind,
                code: None,
                reason: ErrorReason::Unspecified,
                message,
                trace_id: None,
                field: None,
                subject: None,
                auto_expires_at: None,
                details: Vec::new(),
                cause: None,
                transport: false,
                answered: false,
                malformed_offline_answer: false,
            }),
        }
    }

    pub(crate) fn configuration(message: impl Into<String>) -> Self {
        Self::local(ErrorKind::Configuration, message.into())
    }

    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::local(ErrorKind::MalformedResponse, message.into())
    }

    pub(crate) fn invalid_argument(message: impl Into<String>) -> Self {
        Self::local(ErrorKind::InvalidArgument, message.into())
    }

    /// The refusal of an offline answer of the wrong form.
    pub(crate) fn malformed_offline_answer(message: impl Into<String>) -> Self {
        let mut err = Self::local(ErrorKind::InvalidArgument, message.into());
        err.inner.malformed_offline_answer = true;
        err
    }

    /// The transport's answer to a call whose deadline passed.
    pub(crate) fn deadline_exceeded() -> Self {
        Self::from_status(tonic::Status::deadline_exceeded("deadline exceeded"))
    }

    /// The transport's answer to a call of a closed client.
    pub(crate) fn closed() -> Self {
        Self::from_status(tonic::Status::cancelled("the client is closed"))
    }

    /// Converts the status of a gRPC call, as [`from_answer`](Self::from_answer)
    /// converts its parts.
    pub(crate) fn from_status(status: tonic::Status) -> Self {
        Self::from_answer(
            status.code(),
            status.message(),
            status.details(),
            &failures(&status),
        )
    }

    /// Converts a gRPC status given by its code, its message, its status
    /// details and the failures behind it, with the fields of the first
    /// `ErrorDetail` among its status details. Status details that do not
    /// carry the call's own code and message are ignored, as is a detail
    /// whose `auto_expires_at` the system's clock cannot hold; details of
    /// other types, and details that do not decode, are skipped.
    fn from_answer(
        code: Code,
        message: &str,
        details: &[u8],
        failures: &[(Failure, String)],
    ) -> Self {
        let transport = !failures.is_empty();
        let behind = || failures.iter().map(|(failure, _)| *failure);
        // A failure of the HTTP/2 connection or stream reaches tonic's client
        // as an Unknown "transport error"; its code is the one the gRPC
        // specification gives the HTTP/2 cause.
        // A Cancelled status with a cause behind it is the transport's, not
        // the caller's: hyper reports a connection the server closed, as on
        // a refused client certificate, as a cancelled operation.
        // tonic ends a call whose message is over the client's receive limit
        // with an OUT_OF_RANGE of its own; gRPC's code for it is
        // RESOURCE_EXHAUSTED.
        let read = match code {
            Code::Unknown => transport_code(behind()).unwrap_or(Code::Unknown),
            Code::Cancelled if transport => transport_code(behind()).unwrap_or(Code::Unavailable),
            Code::OutOfRange if over_receive_limit(message, details) => Code::ResourceExhausted,
            code => code,
        };
        let mut err = Inner {
            kind: kind_of(read),
            code: Some(read as i32),
            reason: ErrorReason::Unspecified,
            message: message.to_owned(),
            trace_id: None,
            field: None,
            subject: None,
            auto_expires_at: None,
            details: Vec::new(),
            cause: None,
            transport,
            answered: false,
            malformed_offline_answer: false,
        };
        if let Some(rpc) = status_details(code, message, details) {
            err.details = details.to_vec();
            if let Some((detail, auto_expires_at)) = first_error_detail(&rpc) {
                err.reason = ErrorReason::from(detail.reason);
                err.trace_id = non_empty(detail.trace_id);
                err.field = non_empty(detail.field);
                err.subject = non_empty(detail.subject);
                err.auto_expires_at = auto_expires_at;
            }
        }
        err.cause = cause(message, failures.iter().map(|(_, text)| text.as_str()));
        Error {
            inner: Box::new(err),
        }
    }

    /// Marks a failure that came after the server had answered the call, as
    /// on a stream whose connection closes while it is read: the handshake
    /// worked, so the text gives no hint at it.
    pub(crate) fn after_answer(mut self) -> Self {
        self.inner.answered = true;
        self
    }

    /// Returns the error a call gets when it fails at or after its deadline:
    /// `DeadlineExceeded`, whether the client's timer, gRPC's own timer or
    /// the server's reset of the stream ended the call first. An answer of
    /// the server, which carries its reason or trace ID, is kept.
    pub(crate) fn at_deadline(self, deadline: Option<std::time::Instant>) -> Self {
        let past = deadline.is_some_and(|d| std::time::Instant::now() >= d);
        let transport = self.inner.reason == ErrorReason::Unspecified
            && self.inner.trace_id.is_none()
            && matches!(
                self.inner.kind,
                ErrorKind::Cancelled
                    | ErrorKind::Other
                    | ErrorKind::Unavailable
                    | ErrorKind::DeadlineExceeded
            );
        if past && transport && self.inner.kind != ErrorKind::DeadlineExceeded {
            Error::deadline_exceeded()
        } else {
            self
        }
    }
}

/// A failure behind a status, by what the SDK reads from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// A request that was never written: hyper's `Canceled`, or the client's
    /// own [`ConnectionClosed`].
    Unwritten,
    /// A failure of HTTP/2: whether the server sent it, whether it is a
    /// `GOAWAY`, a stream reset or an I/O failure, and its reason.
    Http2 {
        remote: bool,
        go_away: bool,
        reset: bool,
        io: bool,
        reason: Option<h2::Reason>,
    },
    /// An I/O failure.
    Io,
    /// A failure of any other type.
    Other,
}

impl Failure {
    fn of(err: &(dyn StdError + 'static)) -> Self {
        if err
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_canceled)
            || err.downcast_ref::<ConnectionClosed>().is_some()
        {
            Failure::Unwritten
        } else if let Some(h2) = err.downcast_ref::<h2::Error>() {
            Failure::Http2 {
                remote: h2.is_remote(),
                go_away: h2.is_go_away(),
                reset: h2.is_reset(),
                io: h2.is_io(),
                reason: h2.reason(),
            }
        } else if err.downcast_ref::<std::io::Error>().is_some() {
            Failure::Io
        } else {
            Failure::Other
        }
    }
}

/// The failures behind a status, the outermost first, each with its text.
fn failures(status: &tonic::Status) -> Vec<(Failure, String)> {
    let mut failures = Vec::new();
    let mut source = StdError::source(status);
    while let Some(err) = source {
        failures.push((Failure::of(err), err.to_string()));
        source = err.source();
    }
    failures
}

/// Reports whether a call failed before the server received it, so that
/// sending it again cannot make the server act on it twice, as
/// [`never_received_behind`] decides from the failures behind the status.
pub(crate) fn never_received(status: &tonic::Status) -> bool {
    never_received_behind(failures(status).into_iter().map(|(failure, _)| failure))
}

/// Reports whether failures behind a status, the outermost first, show a
/// call that the server never received. It holds for four failures, and for
/// no other:
///
/// - hyper's `Canceled`, which its HTTP/2 client gives only to a request
///   whose message it never wrote: the connection had closed when the request
///   was handed to it, or closed while the request waited for the
///   connection's task or for its stream to open;
/// - the server's `RST_STREAM` with `REFUSED_STREAM`, which closes a stream
///   before any processing (RFC 9113, section 8.7);
/// - the server's `GOAWAY`, which h2 gives to each stream above the frame's
///   last stream identifier, streams the server did not process (RFC 9113,
///   section 6.8), and to each request handed to the connection after the
///   frame, whose message is never written;
///
/// and for the client's own [`ConnectionClosed`], which a call gets before
/// it is written when its channel's connection has ended.
///
/// A stream that was open when its connection failed or closed is not
/// counted: the server may have received it.
fn never_received_behind(failures: impl IntoIterator<Item = Failure>) -> bool {
    for failure in failures {
        match failure {
            Failure::Unwritten => return true,
            Failure::Http2 {
                remote,
                go_away,
                reason,
                ..
            } => return remote && (go_away || reason == Some(h2::Reason::REFUSED_STREAM)),
            Failure::Io | Failure::Other => {}
        }
    }
    false
}

/// Reports whether the server refused a call's stream alone, with
/// `RST_STREAM` and `REFUSED_STREAM`, and not its connection: the call is
/// then sent again on the same connection. Every other call that the server
/// never received is sent again on a new connection.
pub(crate) fn refused_stream(status: &tonic::Status) -> bool {
    refused_stream_behind(failures(status).into_iter().map(|(failure, _)| failure))
}

/// Reports whether failures behind a status, the outermost first, show the
/// server's refusal of the call's stream alone: the first HTTP/2 failure
/// among them is a `RST_STREAM` with `REFUSED_STREAM` that the server sent.
fn refused_stream_behind(failures: impl IntoIterator<Item = Failure>) -> bool {
    failures
        .into_iter()
        .find_map(|failure| match failure {
            Failure::Http2 {
                remote,
                reset,
                reason,
                ..
            } => Some(remote && reset && reason == Some(h2::Reason::REFUSED_STREAM)),
            _ => None,
        })
        .unwrap_or(false)
}

/// The gRPC code of a transport failure, by the first HTTP/2 or I/O failure
/// behind the status: a stream reset by its reason, as the gRPC
/// specification maps them, and a closed connection or an I/O failure as
/// `Unavailable`.
fn transport_code(failures: impl IntoIterator<Item = Failure>) -> Option<Code> {
    failures.into_iter().find_map(|failure| match failure {
        Failure::Http2 { go_away, io, .. } if go_away || io => Some(Code::Unavailable),
        Failure::Http2 { reason, .. } => Some(match reason {
            Some(h2::Reason::REFUSED_STREAM) => Code::Unavailable,
            Some(h2::Reason::CANCEL) => Code::Cancelled,
            Some(h2::Reason::ENHANCE_YOUR_CALM) => Code::ResourceExhausted,
            Some(h2::Reason::INADEQUATE_SECURITY) => Code::PermissionDenied,
            _ => Code::Internal,
        }),
        Failure::Io => Some(Code::Unavailable),
        Failure::Unwritten | Failure::Other => None,
    })
}

/// The text of the failures behind a status, each said once, from their
/// texts, the outermost first. The texts are read in their `": "`-separated
/// parts, and a part that the message or an earlier part already holds is
/// left out, as is tonic's bare "transport error"; `None` when nothing is
/// left.
fn cause<'a>(message: &str, texts: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut kept: Vec<String> = Vec::new();
    for text in texts {
        for part in text.split(": ") {
            let part = part.trim();
            let said = part.is_empty()
                || part == "transport error"
                || message.contains(part)
                || kept.iter().any(|k| k.contains(part));
            if !said {
                kept.push(part.to_owned());
            }
        }
    }
    (!kept.is_empty()).then(|| kept.join(": "))
}

/// The kind of a gRPC code, as every Ydentifi SDK classifies it.
fn kind_of(code: Code) -> ErrorKind {
    match code {
        Code::NotFound => ErrorKind::NotFound,
        Code::AlreadyExists => ErrorKind::AlreadyExists,
        Code::Unauthenticated => ErrorKind::Unauthenticated,
        Code::PermissionDenied => ErrorKind::PermissionDenied,
        Code::ResourceExhausted => ErrorKind::ResourceExhausted,
        Code::FailedPrecondition => ErrorKind::FailedPrecondition,
        Code::InvalidArgument => ErrorKind::InvalidArgument,
        Code::Unavailable => ErrorKind::Unavailable,
        Code::Aborted => ErrorKind::Aborted,
        Code::DeadlineExceeded => ErrorKind::DeadlineExceeded,
        Code::Cancelled => ErrorKind::Cancelled,
        Code::Internal => ErrorKind::Internal,
        Code::Unimplemented => ErrorKind::Unimplemented,
        _ => ErrorKind::Other,
    }
}

fn non_empty(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

/// The `google.rpc.Status` that a gRPC status carries its details in.
#[derive(Clone, PartialEq, Message)]
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
    #[prost(message, repeated, tag = "3")]
    details: Vec<Any>,
}

/// A `google.protobuf.Any`: a message and the URL of its type.
#[derive(Clone, PartialEq, Message)]
struct Any {
    #[prost(string, tag = "1")]
    type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

const ERROR_DETAIL_TYPE: &str = "identity.ErrorDetail";

/// Returns the status details of a status of `code` and `message` when they
/// agree with it: bytes that decode as a `google.rpc.Status` whose code and
/// message are the status's own. Status details that do not are not the
/// call's, and are ignored.
///
/// tonic reads a `grpc-status` outside 0 to 16 as `Unknown`, and keeps no
/// number. The code of the status details is therefore read as tonic reads
/// a code before the two are compared: under `Unknown`, status details whose
/// code is 2 or outside 0 to 16 agree with the status.
fn status_details(code: Code, message: &str, details: &[u8]) -> Option<RpcStatus> {
    if details.is_empty() {
        return None;
    }
    let rpc = RpcStatus::decode(details).ok()?;
    (Code::from_i32(rpc.code) == code && rpc.message == message).then_some(rpc)
}

/// Returns the first `ErrorDetail` among status details, with the instant of
/// its `auto_expires_at`, skipping details of other types and details that
/// do not decode. A detail whose `auto_expires_at` the system's clock cannot
/// hold cannot be read, and none is returned.
fn first_error_detail(details: &RpcStatus) -> Option<(identity::ErrorDetail, Option<SystemTime>)> {
    let detail = details.details.iter().find_map(|any| {
        let name = any.type_url.rsplit('/').next()?;
        if name != ERROR_DETAIL_TYPE {
            return None;
        }
        identity::ErrorDetail::decode(any.value.as_slice()).ok()
    })?;
    let auto_expires_at = match detail.auto_expires_at_unix_ms {
        ms if ms > 0 => Some(UNIX_EPOCH.checked_add(Duration::from_millis(ms.unsigned_abs()))?),
        _ => None,
    };
    Some((detail, auto_expires_at))
}

/// The start of the message of tonic's refusal of a message over the
/// client's receive limit, 4 MiB.
const RECEIVE_LIMIT_MESSAGE: &str = "Error, decoded message length too large";

/// Reports whether a status of `message` and status details `details` is
/// tonic's refusal of a message over the client's receive limit, which
/// carries no status details.
fn over_receive_limit(message: &str, details: &[u8]) -> bool {
    details.is_empty() && message.starts_with(RECEIVE_LIMIT_MESSAGE)
}

impl fmt::Display for Error {
    /// Writes the message and the transport failures behind it, each once,
    /// with a hint at a failed TLS handshake when the transport could not
    /// reach the server before any answer, and the trace ID when there is
    /// one. The causes are
    /// in the text only: [`source`](StdError::source) returns `None`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = &self.inner;
        match &inner.cause {
            Some(cause) if cause.starts_with(&inner.message) => f.write_str(cause)?,
            Some(cause) => write!(f, "{}: {cause}", inner.message)?,
            None => f.write_str(&inner.message)?,
        }
        // A failure of the transport, not an answer of the server.
        if inner.transport
            && !inner.answered
            && inner.kind == ErrorKind::Unavailable
            && inner.reason == ErrorReason::Unspecified
        {
            f.write_str(UNAVAILABLE_HINT)?;
        }
        if let Some(trace_id) = &inner.trace_id {
            write!(f, " (trace_id={trace_id})")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = &self.inner;
        let mut d = f.debug_struct("Error");
        d.field("kind", &inner.kind);
        if let Some(code) = inner.code {
            d.field("code", &code);
        }
        d.field("reason", &inner.reason)
            .field("message", &inner.message);
        if let Some(v) = &inner.trace_id {
            d.field("trace_id", v);
        }
        if let Some(v) = &inner.field {
            d.field("field", v);
        }
        if let Some(v) = &inner.subject {
            d.field("subject", v);
        }
        if let Some(v) = &inner.auto_expires_at {
            d.field("auto_expires_at", v);
        }
        if let Some(v) = &inner.cause {
            d.field("cause", v);
        }
        d.finish()
    }
}

impl StdError for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    fn detail(reason: i32) -> identity::ErrorDetail {
        identity::ErrorDetail {
            reason,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            field: "opaque_id".to_owned(),
            subject: "local-rp:abc".to_owned(),
            auto_expires_at_unix_ms: 1_893_456_000_000,
        }
    }

    fn any(type_url: &str, message: &impl Message) -> Any {
        Any {
            type_url: type_url.to_owned(),
            value: message.encode_to_vec(),
        }
    }

    fn status_with(code: Code, details: Vec<Any>) -> tonic::Status {
        let rpc = RpcStatus {
            code: code as i32,
            message: "refused".to_owned(),
            details,
        };
        tonic::Status::with_details(code, "refused", rpc.encode_to_vec().into())
    }

    /// The status details of a refusal of `code`, with the message
    /// "refused".
    fn details_of(code: Code, details: Vec<Any>) -> Vec<u8> {
        RpcStatus {
            code: code as i32,
            message: "refused".to_owned(),
            details,
        }
        .encode_to_vec()
    }

    /// The error of the server's refusal of `code`, with the message
    /// "refused" and `details`, and no failure behind it.
    fn refusal(code: Code, details: Vec<Any>) -> Error {
        Error::from_answer(code, "refused", &details_of(code, details), &[])
    }

    /// An HTTP/2 failure of `reason`, as the server sends it in `RST_STREAM`
    /// when `reset`, and as h2 gives it of its own otherwise.
    fn http2(reason: h2::Reason, reset: bool) -> Failure {
        Failure::Http2 {
            remote: reset,
            go_away: false,
            reset,
            io: false,
            reason: Some(reason),
        }
    }

    #[test]
    fn sdk_070_the_kind_follows_the_code_and_a_reason_narrows_it_only_under_its_own() {
        let cases = [
            (
                Code::ResourceExhausted,
                ErrorReason::ChallengeTooSoon,
                ErrorKind::ResourceExhausted,
            ),
            (
                Code::FailedPrecondition,
                ErrorReason::MaxDevicesReached,
                ErrorKind::FailedPrecondition,
            ),
            (
                Code::FailedPrecondition,
                ErrorReason::TotpLocked,
                ErrorKind::FailedPrecondition,
            ),
            (
                Code::NotFound,
                ErrorReason::UserNotFound,
                ErrorKind::NotFound,
            ),
            (
                Code::Unimplemented,
                ErrorReason::NotImplemented,
                ErrorKind::Unimplemented,
            ),
            (
                Code::Aborted,
                ErrorReason::ServerUnavailable,
                ErrorKind::Aborted,
            ),
        ];
        for (code, reason, kind) in cases {
            let err = refusal(
                code,
                vec![any(
                    "type.googleapis.com/identity.ErrorDetail",
                    &detail(i32::from(reason)),
                )],
            );
            assert_eq!(err.kind(), kind, "{code:?} {reason}");
            assert_eq!(err.reason(), reason);
        }
        let too_soon = refusal(
            Code::ResourceExhausted,
            vec![any("type.googleapis.com/identity.ErrorDetail", &detail(48))],
        );
        assert!(too_soon.is_challenge_too_soon());
        assert!(!too_soon.is_device_limit_reached() && !too_soon.is_totp_locked());
        // A reason narrows only under its own code.
        let elsewhere = refusal(
            Code::FailedPrecondition,
            vec![any("type.googleapis.com/identity.ErrorDetail", &detail(48))],
        );
        assert!(!elsewhere.is_challenge_too_soon());
    }

    /// The refusal of an offline answer's form is a local `InvalidArgument`
    /// of its own; the server's `INVALID_ARGUMENT`, and any other local
    /// refusal, is not it.
    #[test]
    fn a_malformed_offline_answer_is_an_invalid_argument_of_its_own() {
        let refused = Error::malformed_offline_answer("the code is 7 bytes, not 8 digits");
        assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
        assert!(refused.is_malformed_offline_answer());
        assert!(!refused.is_status());
        let server = refusal(
            Code::InvalidArgument,
            vec![any(
                "type.googleapis.com/identity.ErrorDetail",
                &detail(i32::from(ErrorReason::InvalidArgument)),
            )],
        );
        assert_eq!(server.kind(), ErrorKind::InvalidArgument);
        assert!(!server.is_malformed_offline_answer());
        assert!(!Error::invalid_argument("TTL").is_malformed_offline_answer());
    }

    #[test]
    fn a_kind_prints_in_words() {
        let words: Vec<String> = [
            ErrorKind::NotFound,
            ErrorKind::AlreadyExists,
            ErrorKind::Unauthenticated,
            ErrorKind::PermissionDenied,
            ErrorKind::ResourceExhausted,
            ErrorKind::FailedPrecondition,
            ErrorKind::InvalidArgument,
            ErrorKind::Unavailable,
            ErrorKind::Aborted,
            ErrorKind::DeadlineExceeded,
            ErrorKind::Cancelled,
            ErrorKind::Internal,
            ErrorKind::Unimplemented,
            ErrorKind::Configuration,
            ErrorKind::MalformedResponse,
            ErrorKind::Other,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            words,
            [
                "not found",
                "already exists",
                "unauthenticated",
                "permission denied",
                "resource exhausted",
                "failed precondition",
                "invalid argument",
                "unavailable",
                "aborted",
                "deadline exceeded",
                "cancelled",
                "internal",
                "unimplemented",
                "configuration",
                "malformed response",
                "other",
            ]
        );
    }

    #[test]
    fn debug_shows_every_detail_the_error_holds() {
        let err = refusal(
            Code::ResourceExhausted,
            vec![any(
                "type.googleapis.com/identity.ErrorDetail",
                &detail(120),
            )],
        );
        let shown = format!("{err:?}");
        for part in [
            "kind: ResourceExhausted",
            "code: 8",
            "reason: RateLimitExceeded",
            "message: \"refused\"",
            "trace_id: \"0123456789abcdef0123456789abcdef\"",
            "field: \"opaque_id\"",
            "subject: \"local-rp:abc\"",
            "auto_expires_at: ",
        ] {
            assert!(shown.contains(part), "{part} in {shown}");
        }
        let local = format!("{:?}", Error::invalid_argument("refused"));
        assert!(
            !local.contains("code:") && !local.contains("trace_id"),
            "{local}"
        );
        let caused = Error::from_answer(
            Code::Unknown,
            "transport error",
            &[],
            &[(Failure::Io, "connection reset".to_owned())],
        );
        assert!(format!("{caused:?}").contains("cause: "), "{caused:?}");
    }

    #[test]
    fn sdk_074_the_details_of_the_first_error_detail_are_kept() {
        let other = RpcStatus {
            code: 0,
            message: "another message".to_owned(),
            details: vec![],
        };
        let err = refusal(
            Code::ResourceExhausted,
            vec![
                any("type.googleapis.com/google.rpc.RetryInfo", &other),
                any("type.googleapis.com/identity.ErrorDetail", &detail(120)),
                any("type.googleapis.com/identity.ErrorDetail", &detail(48)),
            ],
        );
        assert_eq!(err.reason(), ErrorReason::RateLimitExceeded);
        assert_eq!(err.trace_id(), Some("0123456789abcdef0123456789abcdef"));
        assert_eq!(err.field(), Some("opaque_id"));
        assert_eq!(err.subject(), Some("local-rp:abc"));
        assert_eq!(
            err.auto_expires_at(),
            Some(UNIX_EPOCH + Duration::from_millis(1_893_456_000_000))
        );
        assert_eq!(err.code(), Some(Code::ResourceExhausted as i32));
        assert!(err.is_status());
        assert_eq!(
            err.to_string(),
            "refused (trace_id=0123456789abcdef0123456789abcdef)"
        );
    }

    /// A detail that leaves its trace ID, field or subject empty gives the
    /// error none of them, not an empty one; its reason is still read.
    #[test]
    fn an_empty_value_of_a_detail_is_none() {
        let mut empty = detail(i32::from(ErrorReason::UserNotFound));
        empty.trace_id = String::new();
        empty.field = String::new();
        empty.subject = String::new();
        let err = refusal(
            Code::NotFound,
            vec![any("type.googleapis.com/identity.ErrorDetail", &empty)],
        );
        assert_eq!(err.reason(), ErrorReason::UserNotFound);
        assert_eq!(err.trace_id(), None);
        assert_eq!(err.field(), None);
        assert_eq!(err.subject(), None);
        assert_eq!(err.to_string(), "refused");
    }

    #[test]
    fn sdk_074_a_reason_newer_than_the_sdk_keeps_the_kind_of_its_code() {
        let err = refusal(
            Code::FailedPrecondition,
            vec![any(
                "type.googleapis.com/identity.ErrorDetail",
                &detail(999),
            )],
        );
        assert_eq!(err.kind(), ErrorKind::FailedPrecondition);
        assert_eq!(err.reason(), ErrorReason::Unknown(999));
        assert_eq!(err.reason().to_string(), "UNKNOWN_999");
        assert!(!err.is_device_limit_reached() && !err.is_totp_locked());
    }

    #[test]
    fn sdk_074_a_code_newer_than_the_sdk_is_of_kind_other() {
        let err = Error::from_status(status_with(
            Code::Unknown,
            vec![any("type.googleapis.com/identity.ErrorDetail", &detail(1))],
        ));
        // gRPC gives Unknown for a code it does not know.
        assert_eq!(err.kind(), ErrorKind::Other);
        assert_eq!(err.code(), Some(Code::Unknown as i32));
        assert_eq!(err.reason(), ErrorReason::UserNotFound);
        assert_eq!(err.trace_id(), Some("0123456789abcdef0123456789abcdef"));
    }

    /// The status of a call answered with a `grpc-status` of `code`, as
    /// tonic reads it from the trailers.
    fn status_from_trailers(code: &'static str, details: &RpcStatus) -> tonic::Status {
        use tonic::codegen::http::{HeaderMap, HeaderValue};

        let mut trailers = HeaderMap::new();
        tonic::Status::with_details(Code::Unknown, "refused", details.encode_to_vec().into())
            .add_header(&mut trailers)
            .unwrap();
        trailers.insert("grpc-status", HeaderValue::from_static(code));
        tonic::Status::from_header_map(&trailers).unwrap()
    }

    /// A status of code 17, whose status details
    /// carry code 17, is read with its detail, although tonic keeps the code
    /// as `Unknown`; status details of a code that tonic knows do not agree
    /// with it.
    #[test]
    fn sdk_074_b_the_detail_of_a_code_above_16_is_read() {
        let details = vec![any("type.googleapis.com/identity.ErrorDetail", &detail(1))];
        let newer = RpcStatus {
            code: 17,
            message: "refused".to_owned(),
            details: details.clone(),
        };
        let status = status_from_trailers("17", &newer);
        assert_eq!(status.code(), Code::Unknown);
        let err = Error::from_status(status);
        assert_eq!(err.kind(), ErrorKind::Other);
        assert_eq!(err.code(), Some(Code::Unknown as i32));
        assert_eq!(err.message(), "refused");
        assert_eq!(err.reason(), ErrorReason::UserNotFound);
        assert_eq!(err.trace_id(), Some("0123456789abcdef0123456789abcdef"));
        assert_eq!(err.field(), Some("opaque_id"));
        assert_eq!(err.subject(), Some("local-rp:abc"));
        assert_eq!(
            err.auto_expires_at(),
            Some(UNIX_EPOCH + Duration::from_millis(1_893_456_000_000))
        );
        assert_eq!(err.details(), newer.encode_to_vec().as_slice());

        let known = RpcStatus {
            code: Code::NotFound as i32,
            message: "refused".to_owned(),
            details,
        };
        let err = Error::from_status(status_from_trailers("17", &known));
        assert_eq!(err.kind(), ErrorKind::Other);
        assert_eq!(err.code(), Some(Code::Unknown as i32));
        assert_eq!(err.reason(), ErrorReason::Unspecified);
        assert_eq!(err.trace_id(), None);
        assert_eq!(err.field(), None);
        assert_eq!(err.subject(), None);
        assert!(err.details().is_empty());
    }

    #[test]
    fn details_that_do_not_decode_are_ignored() {
        let garbage =
            tonic::Status::with_details(Code::NotFound, "gone", vec![0xff, 0xff, 0xff].into());
        let err = Error::from_status(garbage);
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.reason(), ErrorReason::Unspecified);
        assert_eq!(err.trace_id(), None);
        let bad_detail = status_with(
            Code::NotFound,
            vec![Any {
                type_url: "type.googleapis.com/identity.ErrorDetail".to_owned(),
                value: vec![0xff],
            }],
        );
        assert_eq!(
            Error::from_status(bad_detail).reason(),
            ErrorReason::Unspecified
        );
    }

    /// Status details are read only when
    /// they carry the call's own code and message; otherwise the error is
    /// the call's own status, with no detail.
    #[test]
    fn status_details_that_disagree_with_the_call_are_ignored() {
        let details = vec![any("type.googleapis.com/identity.ErrorDetail", &detail(1))];
        let agreeing = status_with(Code::NotFound, details.clone());
        let read = Error::from_status(agreeing.clone());
        assert_eq!(read.reason(), ErrorReason::UserNotFound);
        assert!(!read.details().is_empty());
        assert_eq!(read.details(), agreeing.details());
        for (code, message) in [
            (Code::Internal, "refused"),
            (Code::NotFound, "another message"),
        ] {
            let rpc = RpcStatus {
                code: code as i32,
                message: message.to_owned(),
                details: details.clone(),
            };
            let status =
                tonic::Status::with_details(Code::NotFound, "refused", rpc.encode_to_vec().into());
            let err = Error::from_status(status);
            let case = format!("status details of {code:?} and {message:?}");
            assert_eq!(err.kind(), ErrorKind::NotFound, "{case}");
            assert_eq!(err.code(), Some(Code::NotFound as i32), "{case}");
            assert_eq!(err.message(), "refused", "{case}");
            assert_eq!(err.reason(), ErrorReason::Unspecified, "{case}");
            assert_eq!(err.trace_id(), None, "{case}");
            assert_eq!(err.subject(), None, "{case}");
            assert_eq!(err.auto_expires_at(), None, "{case}");
            assert!(err.details().is_empty(), "{case}");
        }
        assert!(Error::configuration("no address").details().is_empty());
    }

    /// A detail whose `auto_expires_at` the system's
    /// clock cannot hold is not read at all. A 64-bit Unix clock holds every
    /// such instant; a Windows clock does not.
    #[test]
    fn a_detail_whose_instant_the_clock_cannot_hold_is_not_read() {
        let mut far = detail(1);
        far.auto_expires_at_unix_ms = i64::MAX;
        let err = Error::from_status(status_with(
            Code::NotFound,
            vec![any("type.googleapis.com/identity.ErrorDetail", &far)],
        ));
        match UNIX_EPOCH.checked_add(Duration::from_millis(i64::MAX.unsigned_abs())) {
            Some(at) => {
                assert_eq!(err.auto_expires_at(), Some(at));
                assert_eq!(err.reason(), ErrorReason::UserNotFound);
            }
            None => {
                assert_eq!(err.auto_expires_at(), None);
                assert_eq!(err.reason(), ErrorReason::Unspecified);
                assert_eq!(err.trace_id(), None);
                assert_eq!(err.field(), None);
                assert_eq!(err.subject(), None);
            }
        }
    }

    /// A body of one frame of data, as a server's answer.
    struct OneFrame(Option<hyper::body::Bytes>);

    impl hyper::body::Body for OneFrame {
        type Data = hyper::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.take().map(|data| Ok(hyper::body::Frame::data(data))))
        }
    }

    /// A message over the client's receive
    /// limit, 4 MiB, ends the call with `ResourceExhausted` and no reason.
    /// tonic's decoder refuses it with an `OUT_OF_RANGE` of its own, which
    /// the client converts; the server's own `OUT_OF_RANGE` keeps its code.
    #[tokio::test]
    async fn a_message_over_the_receive_limit_is_resource_exhausted() {
        use tonic::codec::Codec;

        // The header of a message of 4 MiB and one byte.
        let mut header = vec![0u8];
        header.extend_from_slice(&(4 * 1024 * 1024 + 1u32).to_be_bytes());
        let decoder = tonic_prost::ProstCodec::<
            identity::CreateUserRequest,
            identity::CreateUserResponse,
        >::default()
        .decoder();
        let mut messages = tonic::codec::Streaming::new_response(
            decoder,
            OneFrame(Some(header.into())),
            tonic::codegen::http::StatusCode::OK,
            None,
            None,
        );
        let status = messages.message().await.unwrap_err();
        assert_eq!(status.code(), Code::OutOfRange, "{status:?}");
        let err = Error::from_status(status);
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted, "{err}");
        assert_eq!(err.code(), Some(Code::ResourceExhausted as i32));
        assert_eq!(err.reason(), ErrorReason::Unspecified);
        let server = Error::from_status(tonic::Status::out_of_range("past the end"));
        assert_eq!(server.kind(), ErrorKind::Other);
        assert_eq!(server.code(), Some(Code::OutOfRange as i32));
    }

    /// A call that reaches a channel whose connection has ended is never
    /// written, and is sent again: tonic gives the client's own error behind
    /// its error of the connector. The failure of a connection attempt is
    /// not. The server's `GOAWAY`, and its `RST_STREAM` with
    /// `REFUSED_STREAM`, mark a call it never received; only the second
    /// refuses the stream alone.
    #[test]
    fn h2_and_io_errors_are_sorted_by_what_h2_reports() {
        let local = h2::Error::from(h2::Reason::REFUSED_STREAM);
        assert_eq!(
            Failure::of(&local),
            Failure::Http2 {
                remote: false,
                go_away: false,
                reset: false,
                io: false,
                reason: Some(h2::Reason::REFUSED_STREAM),
            }
        );
        // A REFUSED_STREAM that h2 raises itself is neither the server's
        // refusal nor a request the server never received.
        assert!(!refused_stream_behind([Failure::of(&local)]));
        assert!(!never_received_behind([Failure::of(&local)]));
        let broken = std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        assert_eq!(Failure::of(&broken), Failure::Io);
    }

    #[test]
    fn a_call_on_a_channel_whose_connection_ended_is_never_received() {
        let closed = [
            (Failure::Other, "transport error".to_owned()),
            (Failure::of(&ConnectionClosed), ConnectionClosed.to_string()),
        ];
        assert_eq!(closed[1].0, Failure::Unwritten);
        let behind = || closed.iter().map(|(failure, _)| *failure);
        assert!(never_received_behind(behind()));
        assert!(!refused_stream_behind(behind()));
        let err = Error::from_answer(Code::Unavailable, "transport error", &[], &closed);
        assert_eq!(err.kind(), ErrorKind::Unavailable);
        assert!(!never_received_behind([Failure::Other, Failure::Other]));

        let go_away = Failure::Http2 {
            remote: true,
            go_away: true,
            reset: false,
            io: false,
            reason: Some(h2::Reason::NO_ERROR),
        };
        assert!(never_received_behind([Failure::Other, go_away]));
        assert!(!refused_stream_behind([Failure::Other, go_away]));
        let refused = http2(h2::Reason::REFUSED_STREAM, true);
        assert!(never_received_behind([Failure::Other, refused]));
        assert!(refused_stream_behind([Failure::Other, refused]));
    }

    #[test]
    fn an_unavailable_error_without_a_reason_points_at_the_handshake() {
        let err = Error::from_answer(
            Code::Unavailable,
            "transport error",
            &[],
            &[(Failure::Io, "network is unreachable".to_owned())],
        );
        assert!(err.to_string().ends_with(UNAVAILABLE_HINT), "{err}");
        // A connection that fails after the server answered had a handshake
        // that worked.
        let after = Error::from_answer(
            Code::Unavailable,
            "error reading a body from connection",
            &[],
            &[(Failure::Io, "broken pipe".to_owned())],
        )
        .after_answer();
        assert_eq!(after.kind(), ErrorKind::Unavailable);
        assert!(!after.to_string().contains("TLS handshake"), "{after}");
        // The server's own Unavailable without a detail is no handshake.
        let drained =
            Error::from_answer(Code::Unavailable, "the server is shutting down", &[], &[]);
        assert!(!drained.to_string().contains("TLS handshake"), "{drained}");
        let with_reason = refusal(
            Code::Unavailable,
            vec![any(
                "type.googleapis.com/identity.ErrorDetail",
                &detail(100),
            )],
        );
        assert!(
            !with_reason.to_string().contains("TLS handshake"),
            "{with_reason}"
        );
        let local = Error::configuration("no address");
        assert_eq!(local.to_string(), "no address");
        assert!(!local.is_status());
    }

    #[test]
    fn a_failure_at_the_deadline_is_deadline_exceeded() {
        let past = Some(std::time::Instant::now() - Duration::from_millis(1));
        let future = Some(std::time::Instant::now() + Duration::from_secs(60));
        for (code, message) in [
            (Code::Cancelled, "Timeout expired"),
            (Code::Unknown, "transport error"),
            (Code::Unavailable, "connection reset"),
        ] {
            let failed = || Error::from_answer(code, message, &[], &[]);
            let err = failed().at_deadline(past);
            assert_eq!(err.kind(), ErrorKind::DeadlineExceeded, "{code:?}");
            let early = failed().at_deadline(future);
            assert_ne!(
                early.kind(),
                ErrorKind::DeadlineExceeded,
                "{code:?} before the deadline"
            );
            assert_ne!(
                failed().at_deadline(None).kind(),
                ErrorKind::DeadlineExceeded
            );
        }
        // An answer of the server is kept, deadline or not.
        let answer = refusal(
            Code::NotFound,
            vec![any("type.googleapis.com/identity.ErrorDetail", &detail(1))],
        );
        assert_eq!(answer.at_deadline(past).kind(), ErrorKind::NotFound);
        let unavailable = refusal(
            Code::Unavailable,
            vec![any(
                "type.googleapis.com/identity.ErrorDetail",
                &detail(100),
            )],
        );
        assert_eq!(
            unavailable.at_deadline(past).reason(),
            ErrorReason::LicenseUserCapReached
        );
    }

    /// hyper's HTTP/2 client fails as `Canceled` a request that waited for
    /// the connection's task when the task ended, and one handed to a
    /// connection that had closed: neither was written.
    #[tokio::test]
    async fn a_request_hyper_never_wrote_is_never_received() {
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let (near, _far) = tokio::io::duplex(1 << 20);
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(near))
                .await
                .unwrap();
        let request = || {
            tonic::codegen::http::Request::post("http://localhost/identity.IdentityService/GetUser")
                .body(tonic::body::Body::empty())
                .unwrap()
        };
        let waiting = sender.send_request(request());
        drop(conn);
        let waited = waiting.await.expect_err("the request was answered");
        let late = sender
            .send_request(request())
            .await
            .expect_err("the request was answered");
        for err in [waited, late] {
            assert!(err.is_canceled(), "{err:?}");
            let status = tonic::Status::from_error(Box::new(err));
            assert_eq!(status.code(), Code::Cancelled, "{status:?}");
            assert!(never_received(&status), "{status:?}");
            assert_eq!(Error::from_status(status).kind(), ErrorKind::Unavailable);
        }
    }

    #[test]
    fn a_failure_without_a_refusal_behind_it_is_not_never_received() {
        for behind in [
            // The server's answer, and a timeout: nothing is behind them.
            &[][..],
            &[Failure::Io][..],
            // A reason h2 gives itself, not the server's.
            &[http2(h2::Reason::REFUSED_STREAM, false)][..],
        ] {
            assert!(!never_received_behind(behind.iter().copied()), "{behind:?}");
            assert!(!refused_stream_behind(behind.iter().copied()), "{behind:?}");
        }
    }

    #[test]
    fn an_http2_failure_has_the_code_the_grpc_specification_gives_it() {
        for (reason, kind) in [
            (h2::Reason::CANCEL, ErrorKind::Cancelled),
            (h2::Reason::REFUSED_STREAM, ErrorKind::Unavailable),
            (h2::Reason::ENHANCE_YOUR_CALM, ErrorKind::ResourceExhausted),
            (h2::Reason::INADEQUATE_SECURITY, ErrorKind::PermissionDenied),
            (h2::Reason::PROTOCOL_ERROR, ErrorKind::Internal),
        ] {
            // tonic's client gives an h2 failure no code of its own.
            let err = Error::from_answer(
                Code::Unknown,
                "transport error",
                &[],
                &[(
                    http2(reason, true),
                    format!("stream error received: {reason}"),
                )],
            );
            assert_eq!(err.kind(), kind, "{reason:?}");
            assert!(err.to_string().contains(&format!("{reason}")), "{err}");
        }
        let io = Error::from_answer(
            Code::Unknown,
            "connection reset",
            &[],
            &[(Failure::Io, "connection reset".to_owned())],
        );
        assert_eq!(io.kind(), ErrorKind::Unavailable);
        assert_eq!(
            Error::from_answer(Code::Unknown, "no cause", &[], &[]).kind(),
            ErrorKind::Other
        );
    }

    #[test]
    fn a_connection_closed_under_a_call_is_unavailable_not_cancelled() {
        let cancelled = Error::from_answer(Code::Cancelled, "operation was canceled", &[], &[]);
        assert_eq!(
            cancelled.kind(),
            ErrorKind::Cancelled,
            "no cause: the caller's"
        );
        // hyper's "operation was canceled: connection closed", as tonic gives it.
        let closed = [(Failure::Io, "connection closed".to_owned())];
        let err = Error::from_answer(Code::Cancelled, "operation was canceled", &[], &closed);
        assert_eq!(err.kind(), ErrorKind::Unavailable, "{err:?}");
        assert!(
            err.to_string().contains("TLS handshake may have failed"),
            "{err}"
        );
        let unknown = Error::from_answer(Code::Unknown, "connection closed", &[], &closed);
        assert_eq!(unknown.kind(), ErrorKind::Unavailable);
        let reset = Error::from_answer(
            Code::Cancelled,
            "stream reset",
            &[],
            &[(
                http2(h2::Reason::CANCEL, false),
                h2::Reason::CANCEL.to_string(),
            )],
        );
        assert_eq!(
            reset.kind(),
            ErrorKind::Cancelled,
            "a CANCEL reset stays Cancelled"
        );
    }

    #[test]
    fn the_text_says_each_cause_once() {
        let err = Error::from_answer(
            Code::Unknown,
            "transport error",
            &[],
            &[(
                Failure::Io,
                "transport error: connect to 127.0.0.1:1: refused".to_owned(),
            )],
        );
        let text = err.to_string();
        assert_eq!(text.matches("transport error").count(), 1, "{text}");
        // The shape a refused connection has: the message is the cause.
        let refused = "connect to 127.0.0.1:1: Connection refused (os error 111)";
        let err = Error::from_answer(
            Code::Unavailable,
            refused,
            &[],
            &[(Failure::Io, format!("transport error: {refused}"))],
        );
        let text = err.to_string();
        assert_eq!(text.matches("Connection refused").count(), 1, "{text}");
        assert!(text.ends_with(UNAVAILABLE_HINT), "{text}");
        assert!(
            StdError::source(&err).is_none(),
            "the cause is in the text only"
        );
        assert_eq!(ErrorKind::DeadlineExceeded.to_string(), "deadline exceeded");
    }

    #[test]
    fn errors_cross_threads() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<Error>();
    }
}

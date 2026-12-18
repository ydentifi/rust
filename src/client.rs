//! The client and its builder.

use std::ffi::OsString;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::crypto::CryptoProvider;
use tokio::sync::watch;
use tonic::transport::{Channel, Endpoint};

use crate::config::{self, Address};
use crate::convert;
use crate::error::{self, Error};
use crate::proto::identity;
use crate::proto::identity::identity_service_client::IdentityServiceClient;
use crate::streaming::{Started, Streaming};
use crate::tls::{CertFiles, ClientIdentity, Connector, FilesState, ServerVerifier};
use crate::types::{
    ActiveChallenge, Challenge, ChallengeResult, ChallengeStatus, Device, EnrollmentInvite,
    InviteRequest, IssueAuthChallengeRequest, OfflineAnswer, RecoveryInvite, TotpEnrollment,
    UnbanDeviceRequest, User, UserStatus,
};

/// The timeout of a call that is not a stream unless
/// [`ClientBuilder::timeout`] sets another: the server's own limit.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The shortest keepalive interval: a shorter one is raised to it, as gRPC
/// raises it, since the server closes a connection that pings too often.
const MIN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// The longest keepalive interval or timeout the HTTP/2 library's timers
/// hold: a longer one is shortened to it, 100 years, a time no connection
/// reaches.
const MAX_KEEPALIVE: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// The keepalive timeout that a zero timeout selects.
const DEFAULT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// Builds a [`Client`] from its settings and from environment variables.
///
/// A setting takes precedence over the corresponding variable, and a later
/// setting replaces an earlier one of the same name. The variables are:
///
/// | Variable | Setting | Meaning |
/// |---|---|---|
/// | `YDFI_SERVER_ADDR` | [`server_addr`](Self::server_addr) | The server's host, with an optional port (required) |
/// | `YDFI_SERVER_NAME` | [`server_name`](Self::server_name) | The TLS verification name, required for an IP address |
/// | `YDFI_TLS_CERT_PATH` | [`cert_files`](Self::cert_files) | The relying party's certificate file (PEM) |
/// | `YDFI_TLS_KEY_PATH` | [`cert_files`](Self::cert_files) | The relying party's private key file (PEM) |
/// | `YDFI_TLS_CA_PATH` | [`ca_file`](Self::ca_file) | The deployment's CA bundle that verifies the server (PEM) |
///
/// The certificate files are required unless [`cert_files`](Self::cert_files)
/// or [`cert_pem`](Self::cert_pem) gives the certificate, and the CA bundle
/// unless [`ca_file`](Self::ca_file) or [`ca_pem`](Self::ca_pem) gives it.
#[derive(Default, Clone)]
#[must_use]
pub struct ClientBuilder {
    server_addr: Option<String>,
    server_name: Option<String>,
    cert_files: Option<(PathBuf, PathBuf)>,
    cert_pem: Option<(Vec<u8>, Vec<u8>)>,
    ca_file: Option<PathBuf>,
    ca_pem: Option<Vec<u8>>,
    user_agent: Option<String>,
    keepalive: Option<(Duration, Duration)>,
    timeout: Option<Option<Duration>>,
}

impl ClientBuilder {
    /// Returns a builder with no settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the server's address: a host with an optional port, with an IPv6
    /// address in brackets, such as `auth.example.com:443` or
    /// `[2001:db8::1]:443`. An address without a port means port 443. It
    /// takes precedence over `YDFI_SERVER_ADDR`. An empty address is refused
    /// by [`build`](Self::build): it is never replaced by `YDFI_SERVER_ADDR`.
    pub fn server_addr(mut self, addr: impl Into<String>) -> Self {
        self.server_addr = Some(addr.into());
        self
    }

    /// Sets the name that the server's certificate is verified against,
    /// which is also sent as the TLS server name and as the HTTP/2
    /// `:authority` of each call. It is required when the address is an IP
    /// address. Without it, the name is the address's host in lower case. It
    /// takes precedence over `YDFI_SERVER_NAME`; an empty name is the same as
    /// none, so `YDFI_SERVER_NAME` is then used if set. [`build`](Self::build)
    /// refuses a name that is not a DNS name of ASCII letters, digits and
    /// hyphens, an IPv4 address, or an IPv6 address without a zone, in
    /// brackets or not.
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// Sets the files of the relying party's certificate and key, in PEM.
    /// [`build`](Self::build) reads them, and the client reads them again
    /// for each new connection: a valid pair written to the files is
    /// presented from the next connection onwards. A pair that cannot be
    /// read, does not parse or is outside its validity period is not used,
    /// and the refusal is logged at the `WARN` level of [`tracing`]. Each
    /// file is to be replaced atomically, by a rename. The files take
    /// precedence over `YDFI_TLS_CERT_PATH` and `YDFI_TLS_KEY_PATH`. An
    /// empty certificate path is the same as none, whatever the key path:
    /// the variables are then used. A certificate path with an empty key
    /// path is refused by [`build`](Self::build), once the certificate file
    /// is read.
    ///
    /// [`tracing`]: https://docs.rs/tracing
    pub fn cert_files(mut self, cert: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Self {
        self.cert_files = Some((cert.into(), key.into()));
        self
    }

    /// Sets the relying party's certificate and key as PEM, used for the
    /// client's lifetime. They take precedence over `YDFI_TLS_CERT_PATH` and
    /// `YDFI_TLS_KEY_PATH`; [`build`](Self::build) refuses them together
    /// with [`cert_files`](Self::cert_files).
    pub fn cert_pem(mut self, cert: impl Into<Vec<u8>>, key: impl Into<Vec<u8>>) -> Self {
        self.cert_pem = Some((cert.into(), key.into()));
        self
    }

    /// Sets the file of the deployment's CA bundle that verifies the server,
    /// in PEM. It takes precedence over `YDFI_TLS_CA_PATH`;
    /// [`build`](Self::build) refuses it together with
    /// [`ca_pem`](Self::ca_pem). An empty path is the same as none: the
    /// variable is then used.
    pub fn ca_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_file = Some(path.into());
        self
    }

    /// Sets the deployment's CA bundle that verifies the server, as PEM. It
    /// takes precedence over `YDFI_TLS_CA_PATH`; [`build`](Self::build)
    /// refuses it together with [`ca_file`](Self::ca_file). A bundle that
    /// holds no certificate is refused.
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.ca_pem = Some(pem.into());
        self
    }

    /// Sets the gRPC user agent. The default, which the empty string also
    /// selects, is `ydentifi-rust/` followed by [`VERSION`](crate::VERSION);
    /// the gRPC library adds its own name after it. [`build`](Self::build)
    /// refuses a user agent with a character outside U+0020 to U+007E,
    /// printable ASCII.
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Sets HTTP/2 keepalive pings: one after each `interval` without
    /// traffic while a call is open, with `timeout` to wait for the answer
    /// before the connection is closed. A connection that a NAT or a load
    /// balancer may drop while it is idle is kept open this way. The server
    /// closes a connection that pings more often than its policy allows,
    /// which ends its calls with
    /// [`ErrorKind::Unavailable`](crate::ErrorKind::Unavailable). An interval
    /// below 10 seconds is raised to 10 seconds, and a zero timeout selects
    /// 20 seconds, as gRPC does. An interval or a timeout over 100
    /// years, longer than the timers hold, is shortened to 100 years.
    pub fn keepalive(mut self, interval: Duration, timeout: Duration) -> Self {
        self.keepalive = Some((interval, timeout));
        self
    }

    /// Sets the timeout of each call that is not a stream: 30 seconds, the
    /// server's own limit, unless set; `None` sets no limit. Streams have no
    /// default limit.
    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Builds the client. The certificate and the CA bundle are read and
    /// parsed; no connection is made until the first call.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Configuration`](crate::ErrorKind::Configuration), with
    /// the problem in its text: a required setting or variable is missing,
    /// the address is invalid, an IP address comes without a server name,
    /// the server name given is not a DNS name or an IP address, two settings
    /// conflict, a certificate, key or CA bundle cannot be read or parsed,
    /// the certificate's public key is not RSA, ECDSA or Ed25519, or the user
    /// agent holds a character outside printable ASCII. A file is named by
    /// its base name only.
    pub fn build(self) -> Result<Client, Error> {
        self.build_with(&|name| std::env::var_os(name).filter(|v| !v.is_empty()))
    }

    pub(crate) fn build_with(
        self,
        env: &dyn Fn(&str) -> Option<OsString>,
    ) -> Result<Client, Error> {
        // An address or a name is text; a path may be any bytes the system
        // allows.
        let env_text = |name: &str| -> Result<Option<String>, Error> {
            env(name)
                .map(|v| {
                    v.into_string()
                        .map_err(|_| Error::configuration(format!("{name} is not valid UTF-8")))
                })
                .transpose()
        };
        // An empty certificate path, or an empty CA path, gives no file: the
        // setting is absent, and the variables are read in its place.
        let cert_files = self
            .cert_files
            .filter(|(cert, _)| !cert.as_os_str().is_empty());
        let ca_file = self.ca_file.filter(|path| !path.as_os_str().is_empty());
        if cert_files.is_some() && self.cert_pem.is_some() {
            return Err(Error::configuration(
                "the certificate is given both as files and as PEM",
            ));
        }
        if ca_file.is_some() && self.ca_pem.is_some() {
            return Err(Error::configuration(
                "the CA bundle is given both as a file and as PEM",
            ));
        }
        let addr = match self.server_addr {
            Some(addr) if addr.is_empty() => {
                return Err(Error::configuration(
                    "server_addr was given an empty address",
                ));
            }
            Some(addr) => addr,
            None => env_text("YDFI_SERVER_ADDR")?.ok_or_else(|| {
                Error::configuration(
                    "a server address is required (YDFI_SERVER_ADDR or server_addr)",
                )
            })?,
        };
        let server_name = match self.server_name.filter(|n| !n.is_empty()) {
            Some(name) => Some(name),
            None => env_text("YDFI_SERVER_NAME")?,
        };
        let Address {
            host,
            port,
            verification_name,
        } = config::parse_address(&addr, server_name.as_deref())?;

        // Half a pair given as PEM is refused as such, before it is parsed,
        // so the error names what is missing.
        if let Some((cert, key)) = &self.cert_pem
            && (cert.is_empty() || key.is_empty())
        {
            return Err(Error::configuration(
                "cert_pem needs both a certificate and a key",
            ));
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let identity = match (cert_files, self.cert_pem) {
            (Some((cert, key)), _) => files_identity(cert, key, &provider)?,
            (None, Some((cert, key))) => ClientIdentity::Fixed(
                config::parse_identity(&cert, &key, &provider)
                    .map_err(Error::configuration)?
                    .key,
            ),
            (None, None) => match (env("YDFI_TLS_CERT_PATH"), env("YDFI_TLS_KEY_PATH")) {
                (Some(cert), Some(key)) => files_identity(cert.into(), key.into(), &provider)?,
                (Some(_), None) => {
                    return Err(Error::configuration(
                        "a certificate and key are required: YDFI_TLS_CERT_PATH is set without YDFI_TLS_KEY_PATH, and the two are used together",
                    ));
                }
                (None, Some(_)) => {
                    return Err(Error::configuration(
                        "a certificate and key are required: YDFI_TLS_KEY_PATH is set without YDFI_TLS_CERT_PATH, and the two are used together",
                    ));
                }
                (None, None) => {
                    return Err(Error::configuration(
                        "a certificate and key are required (YDFI_TLS_CERT_PATH and YDFI_TLS_KEY_PATH, cert_files or cert_pem)",
                    ));
                }
            },
        };
        let ca = match (ca_file, self.ca_pem) {
            (Some(path), _) => config::read_file(&path).map_err(Error::configuration)?,
            (None, Some(pem)) => pem,
            (None, None) => match env("YDFI_TLS_CA_PATH") {
                Some(path) => config::read_file(path.as_ref()).map_err(Error::configuration)?,
                // The server's certificate comes from the deployment's own
                // CA, so its bundle is required: a public trust store would
                // trust any server that a public CA names for the host.
                None => {
                    return Err(Error::configuration(
                        "the deployment's CA bundle is required (YDFI_TLS_CA_PATH, ca_file or ca_pem)",
                    ));
                }
            },
        };
        let roots = config::parse_ca_bundle(&ca).map_err(Error::configuration)?;
        let verifier =
            ServerVerifier::new(roots, provider.clone()).map_err(Error::configuration)?;

        let agent = user_agent(self.user_agent);
        if !agent.chars().all(|c| (' '..='~').contains(&c)) {
            return Err(Error::configuration(format!(
                "the user agent {agent:?} holds a character outside U+0020 to U+007E"
            )));
        }
        let mut endpoint = server_uri(&verification_name)
            .user_agent(agent)
            .map_err(|e| Error::configuration(format!("the user agent: {e}")))?;
        if let Some((interval, timeout)) = self.keepalive.map(keepalive) {
            endpoint = endpoint
                .http2_keep_alive_interval(interval)
                .keep_alive_timeout(timeout)
                .keep_alive_while_idle(false);
        }
        let (closed, _) = watch::channel(false);
        let connector = Connector::new(
            host.clone(),
            port,
            verification_name.clone(),
            Arc::new(verifier),
            provider,
            identity,
            closed.subscribe(),
        );
        Ok(Client {
            shared: Arc::new(Shared {
                server: (host, port),
                verification_name,
                endpoint,
                connector,
                state: Mutex::new(State::Idle),
                closed,
                default_timeout: self.timeout.unwrap_or(Some(DEFAULT_TIMEOUT)),
            }),
            deadline: CallDeadline::Default,
        })
    }
}

/// The URI of the server, which gives the HTTP/2 `:authority` of each call:
/// the verification name, with no port, and an IPv6 address in brackets.
/// The connection is made to the address's host and port, whatever the URI.
/// A name that no URI can hold, such as one that is not ASCII, is no name
/// TLS can take either, so no call with it reaches a server; its URI names
/// the reserved host `invalid.` instead.
fn server_uri(verification_name: &str) -> Endpoint {
    let authority = if verification_name.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{verification_name}]")
    } else {
        verification_name.to_owned()
    };
    Endpoint::from_shared(format!("https://{authority}"))
        .unwrap_or_else(|_| Endpoint::from_static("https://invalid.").clone())
}

/// The user agent a client sends: the one set, or `ydentifi-rust/` and the
/// version when none is, or the empty one.
fn user_agent(set: Option<String>) -> String {
    set.filter(|ua| !ua.is_empty())
        .unwrap_or_else(|| format!("ydentifi-rust/{}", crate::VERSION))
}

/// The keepalive interval and timeout a client uses: an interval below 10
/// seconds is raised to it, a zero timeout selects 20 seconds, and either
/// over 100 years is shortened to 100 years.
fn keepalive((interval, timeout): (Duration, Duration)) -> (Duration, Duration) {
    let timeout = if timeout.is_zero() {
        DEFAULT_KEEPALIVE_TIMEOUT
    } else {
        timeout
    };
    (
        interval.clamp(MIN_KEEPALIVE_INTERVAL, MAX_KEEPALIVE),
        timeout.min(MAX_KEEPALIVE),
    )
}

/// Returns the request of a call, which carries its deadline to the server
/// as `grpc-timeout`. A deadline already passed ends the call at once,
/// without a request.
fn timed_request<Req>(
    message: Req,
    deadline: Option<Instant>,
) -> Result<tonic::Request<Req>, Error> {
    let mut request = tonic::Request::new(message);
    if let Some(deadline) = deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::deadline_exceeded());
        }
        // gRPC carries at most 8 digits of hours; a longer timeout is the
        // client's alone.
        if remaining <= MAX_GRPC_TIMEOUT {
            request.set_timeout(remaining);
        }
    }
    Ok(request)
}

/// The longest timeout the `grpc-timeout` header carries: 99,999,999 hours.
const MAX_GRPC_TIMEOUT: Duration = Duration::from_secs(99_999_999 * 3600);

impl std::fmt::Debug for ClientBuilder {
    /// Shows the settings, with the material given as PEM as its lengths
    /// only: the key is a secret. The timeout is shown as the client will
    /// use it: `Some(30s)` when it is not set, and `None` for no limit.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::types::Length;
        // Files are shown by their base names, as errors and logs name them.
        let base = |p: &PathBuf| config::base_name(p);
        f.debug_struct("ClientBuilder")
            .field("server_addr", &self.server_addr)
            .field("server_name", &self.server_name)
            .field(
                "cert_files",
                &self.cert_files.as_ref().map(|(c, k)| (base(c), base(k))),
            )
            .field(
                "cert_pem",
                &self
                    .cert_pem
                    .as_ref()
                    .map(|(c, k)| (Length(c.len()), Length(k.len()))),
            )
            .field("ca_file", &self.ca_file.as_ref().map(base))
            .field("ca_pem", &self.ca_pem.as_ref().map(|c| Length(c.len())))
            .field("user_agent", &self.user_agent)
            .field("keepalive", &self.keepalive)
            .field("timeout", &self.timeout.unwrap_or(Some(DEFAULT_TIMEOUT)))
            .finish()
    }
}

/// Reads and parses a certificate given as files: the certificate file,
/// then the key file, then the pair. The client reads them again for each
/// new connection.
fn files_identity(
    cert: PathBuf,
    key: PathBuf,
    provider: &CryptoProvider,
) -> Result<ClientIdentity, Error> {
    let cert_pem = config::read_file(&cert).map_err(Error::configuration)?;
    // A key path left empty names no file: half a pair.
    if key.as_os_str().is_empty() {
        return Err(Error::configuration(
            "cert_files needs both a certificate path and a key path",
        ));
    }
    let key_pem = config::read_file(&key).map_err(Error::configuration)?;
    let identity =
        config::parse_identity(&cert_pem, &key_pem, provider).map_err(Error::configuration)?;
    Ok(ClientIdentity::Files(Box::new(CertFiles {
        cert,
        key,
        state: Mutex::new(FilesState {
            current: identity.key,
            refused: None,
        }),
    })))
}

/// A client of the Ydentifi relying-party API.
///
/// A client is cheap to clone: every clone shares one connection and one
/// [`close`](Self::close). It is `Send` and `Sync`.
#[derive(Clone)]
pub struct Client {
    shared: Arc<Shared>,
    deadline: CallDeadline,
}

struct Shared {
    /// The server's host and port, and the name its certificate is verified
    /// against.
    server: (String, u16),
    verification_name: String,
    endpoint: Endpoint,
    connector: Connector,
    state: Mutex<State>,
    closed: watch::Sender<bool>,
    default_timeout: Option<Duration>,
}

enum State {
    Idle,
    /// Connected through a channel whose worker task runs on the runtime
    /// `runtime`, and whose connection `connector` makes; `channel` numbers
    /// the channels the client has made, from 0.
    Open {
        service: IdentityServiceClient<Channel>,
        runtime: tokio::runtime::Id,
        channel: u64,
        connector: Connector,
    },
    Closed,
}

/// When a call of a client ends.
#[derive(Clone, Copy, Debug)]
enum CallDeadline {
    /// A call that is not a stream ends after the default timeout; a stream
    /// has no limit.
    Default,
    /// Every call ends this long after it starts.
    Timeout(Duration),
    /// Every call ends at this instant.
    At(Instant),
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (host, port) = &self.shared.server;
        f.debug_struct("Client")
            .field("host", host)
            .field("port", port)
            .field("server_name", &self.shared.verification_name)
            .field("closed", &*self.shared.closed.borrow())
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// The name the server's certificate is verified against.
    #[cfg(test)]
    pub(crate) fn verification_name(&self) -> &str {
        &self.shared.verification_name
    }

    /// A client of a server that is never reached, for unit tests.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Client {
        let material = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        ClientBuilder::new()
            .server_addr("auth.example.com:443")
            .cert_pem(material.cert.pem(), material.signing_key.serialize_pem())
            .ca_pem(material.cert.pem())
            .build_with(&|_| None)
            .unwrap()
    }

    /// Returns a receiver of the client's closed signal, which turns true
    /// when the client is closed.
    pub(crate) fn closed_signal(&self) -> watch::Receiver<bool> {
        self.shared.closed.subscribe()
    }

    /// Returns a builder of a client.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # fn run() -> Result<(), ydentifi::Error> {
    /// let client = ydentifi::Client::builder()
    ///     .server_addr("auth.example.com:443")
    ///     .cert_files("/etc/ydentifi/rp.crt", "/etc/ydentifi/rp.key")
    ///     .ca_file("/etc/ydentifi/ca.pem")
    ///     .build()?;
    /// # drop(client);
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Returns a client whose calls, streams included, each end `timeout`
    /// after they start, with an error of kind
    /// [`ErrorKind::DeadlineExceeded`](crate::ErrorKind::DeadlineExceeded).
    /// A stream's timeout covers it from its first read to its last item.
    /// The client shares this client's connection.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// let user = client
    ///     .with_timeout(Duration::from_secs(5))
    ///     .get_user(opaque_id)
    ///     .await?;
    /// println!("{}", user.status);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_timeout(&self, timeout: Duration) -> Client {
        Client {
            shared: self.shared.clone(),
            deadline: CallDeadline::Timeout(timeout),
        }
    }

    /// Returns a client whose calls, streams included, end at `deadline`,
    /// with an error of kind
    /// [`ErrorKind::DeadlineExceeded`](crate::ErrorKind::DeadlineExceeded).
    /// A call made after the deadline ends at once, without a request. The
    /// client shares this client's connection.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::time::{Duration, Instant};
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// let deadline = Instant::now() + Duration::from_secs(10);
    /// let bounded = client.with_deadline(deadline);
    /// let opaque_id = bounded.create_user().await?;
    /// bounded.get_user(&opaque_id).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_deadline(&self, deadline: Instant) -> Client {
        Client {
            shared: self.shared.clone(),
            deadline: CallDeadline::At(deadline),
        }
    }

    /// Closes the client's connection. Calls and streams in flight, and calls
    /// made after `close`, end with an error of kind
    /// [`ErrorKind::Cancelled`](crate::ErrorKind::Cancelled). A stream in
    /// flight first returns the items of the messages the client had already
    /// received, in order, and ends without an error when the server's end of
    /// the stream is among them. `close` may be called more than once and
    /// from any clone; it closes the connection once.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// client.close();
    /// let err = client.create_user().await.unwrap_err();
    /// assert_eq!(err.kind(), ydentifi::ErrorKind::Cancelled);
    /// # Ok(())
    /// # }
    /// ```
    pub fn close(&self) {
        self.shared.closed.send_replace(true);
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *state = State::Closed;
    }

    /// Returns the gRPC client and the number of its channel, connecting
    /// lazily on the first call. The channel's worker task runs on the
    /// runtime of the call that made it; a call on another runtime makes a
    /// new channel there, so that the client never waits on a runtime that is
    /// idle or gone.
    ///
    /// A channel makes one connection attempt (see [`Connector`]): a call
    /// made while it is in progress waits for it, and ends with its failure;
    /// a call made after the attempt failed gets a new channel, which makes
    /// a new attempt.
    ///
    /// `replace` is the channel of a call that the server never received: a
    /// new channel takes its place, so that the call is sent again on a new
    /// connection, unless another call has replaced that channel already.
    /// The old channel's connection stays open while calls on it are in
    /// flight, and closes after them.
    ///
    /// The runtime is known by its `tokio::runtime::Id`. Tokio documents that
    /// the ID of a runtime that is gone may be given to a new one. Tokio 1.54
    /// draws every ID from one counter of the process, which on a target with
    /// 64-bit atomics never wraps, and on one without them is 32 bits wide.
    /// A reused ID would hand a new runtime the channel of a runtime that is
    /// gone, and its calls would fail.
    fn service(
        &self,
        replace: Option<u64>,
    ) -> Result<(IdentityServiceClient<Channel>, u64), Error> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::configuration("the call was made outside a Tokio runtime"))?
            .id();
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let channel = match &*state {
            State::Closed => return Err(Error::closed()),
            State::Open {
                service,
                runtime: open,
                channel,
                connector,
            } if *open == runtime && replace != Some(*channel) && !connector.failed() => {
                return Ok((service.clone(), *channel));
            }
            State::Open { channel, .. } => channel.wrapping_add(1),
            State::Idle => 0,
        };
        let connector = self.shared.connector.for_channel();
        let service = IdentityServiceClient::new(
            self.shared
                .endpoint
                .clone()
                .connect_with_connector_lazy(connector.clone()),
        );
        *state = State::Open {
            service: service.clone(),
            runtime,
            channel,
            connector,
        };
        Ok((service, channel))
    }

    /// The instant a call that starts now ends at, if any.
    /// A timeout too long for the clock to hold sets no deadline.
    fn call_deadline(&self, stream: bool) -> Option<Instant> {
        match self.deadline {
            CallDeadline::Default if stream => None,
            CallDeadline::Default => self
                .shared
                .default_timeout
                .and_then(|t| Instant::now().checked_add(t)),
            CallDeadline::Timeout(t) => Instant::now().checked_add(t),
            CallDeadline::At(at) => Some(at),
        }
    }

    /// Sends a call on `service`, the channel numbered `channel`, with
    /// `request`, made from `message`. A call that the server never
    /// received, as [`error::never_received`] decides, is sent once more,
    /// with a request made again from `message` for the time left before
    /// `deadline`: on the same channel when the server refused its stream
    /// alone ([`error::refused_stream`]), so that the client keeps one
    /// connection, and on a new channel otherwise. A call whose deadline has
    /// passed ends with `DeadlineExceeded` instead, and nothing is sent. No
    /// other failure is sent again, and the second failure of a call is its
    /// error.
    async fn send<Req, Resp, F, Fut>(
        &self,
        message: Req,
        deadline: Option<Instant>,
        (service, channel): (IdentityServiceClient<Channel>, u64),
        request: tonic::Request<Req>,
        call: F,
    ) -> Result<tonic::Response<Resp>, Error>
    where
        F: Fn(IdentityServiceClient<Channel>, tonic::Request<Req>) -> Fut,
        Fut: Future<Output = Result<tonic::Response<Resp>, tonic::Status>>,
    {
        let sent = match call(service.clone(), request).await {
            Err(status) if error::never_received(&status) => {
                // A call past its deadline ends here, before it is sent
                // again.
                let request = timed_request(message, deadline)?;
                let service = if error::refused_stream(&status) {
                    service
                } else {
                    self.service(Some(channel))?.0
                };
                call(service, request).await
            }
            sent => sent,
        };
        sent.map_err(|s| Error::from_status(s).at_deadline(deadline))
    }

    /// Runs a call that is not a stream: it ends at its deadline, or at
    /// once when the client is closed. A call that the server never received
    /// is sent once more, as [`send`](Self::send) says.
    async fn unary<Req, Resp, F, Fut>(&self, message: Req, call: F) -> Result<Resp, Error>
    where
        Req: Clone,
        F: Fn(IdentityServiceClient<Channel>, tonic::Request<Req>) -> Fut,
        Fut: Future<Output = Result<tonic::Response<Resp>, tonic::Status>>,
    {
        let mut closed = self.shared.closed.subscribe();
        if *closed.borrow_and_update() {
            return Err(Error::closed());
        }
        let deadline = self.call_deadline(false);
        let request = timed_request(message.clone(), deadline)?;
        let service = self.service(None)?;
        let sent = self.send(message, deadline, service, request, call);
        let response = async {
            match deadline {
                Some(at) => tokio::time::timeout_at(at.into(), sent)
                    .await
                    .unwrap_or_else(|_| Err(Error::deadline_exceeded())),
                None => sent.await,
            }
        };
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => Err(Error::closed()),
            result = response => result.map(tonic::Response::into_inner),
        }
    }

    /// Returns the stream of a streaming call, which starts at its first
    /// read; `convert` turns each message of the server into items. A call
    /// that the server never received is sent once more when the stream
    /// opens, as [`send`](Self::send) says; once the server has answered,
    /// the call is never sent again.
    fn stream<Req, M, T, F, Fut, C>(&self, message: Req, call: F, convert: C) -> Streaming<T>
    where
        Req: Clone + Send + 'static,
        M: Send + 'static,
        T: Send + 'static,
        F: Fn(IdentityServiceClient<Channel>, tonic::Request<Req>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<tonic::Response<tonic::Streaming<M>>, tonic::Status>>
            + Send
            + 'static,
        C: FnMut(M) -> (Vec<T>, Option<Error>) + Send + 'static,
    {
        let client = self.clone();
        let start = move || {
            let deadline = client.call_deadline(true);
            let request = timed_request(message.clone(), deadline)?;
            let service = client.service(None)?;
            let messages = Box::pin(async move {
                client
                    .send(message, deadline, service, request, call)
                    .await
                    .map(tonic::Response::into_inner)
            });
            Ok(Started {
                messages,
                deadline: deadline.map(tokio::time::Instant::from_std),
            })
        };
        Streaming::new(self.clone(), start, convert)
    }

    /// Creates an anonymous user of the calling relying party and returns its
    /// opaque ID, 64 lowercase hexadecimal characters.
    ///
    /// # Errors
    ///
    /// - `ResourceExhausted` (`MAX_USERS_REACHED`): The relying party has as
    ///   many users as the operator allows. Deleting a user frees a place at
    ///   once.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// let opaque_id = client.create_user().await?;
    /// println!("created user {opaque_id}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn create_user(&self) -> Result<String, Error> {
        let response = self
            .unary(identity::CreateUserRequest {}, |mut s, r| async move {
                s.create_user(r).await
            })
            .await?;
        Ok(response.opaque_id)
    }

    /// Creates `count` users in one streamed call and returns the stream of
    /// their opaque IDs. One idempotency key is always used with one count: a
    /// call again under the key first returns the users the key already
    /// created that still exist, then creates the rest, so an ID may come
    /// from more than one call. When the relying party's user cap stops the
    /// creation, the stream ends without an error after fewer than `count`
    /// IDs.
    ///
    /// # Errors
    ///
    /// The stream ends with an error item in these cases:
    ///
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): `count` is out of range, the
    ///   key is empty, too long or holds NUL, or the key was used before with
    ///   another `count`. `field()` is `count` when `count` is out of range,
    ///   and `idempotency_key` otherwise.
    /// - `ResourceExhausted` (`RATE_LIMIT_EXCEEDED`): A new key while the
    ///   relying party already holds 1,000 keys. Each key is held for 30 days
    ///   from its first user. A key already held is never refused. `field()` is
    ///   `idempotency_key`, and the refusal carries no `auto_expires_at()`.
    /// - `Aborted` (`SERVER_UNAVAILABLE`): Another call under the same key
    ///   holds it. The call may be repeated with the same key.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use futures_util::StreamExt;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// let mut ids = client.bulk_create_users(10, "import-2026-11");
    /// while let Some(id) = ids.next().await {
    ///     println!("{}", id?);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn bulk_create_users(&self, count: u32, idempotency_key: &str) -> Streaming<String> {
        let request = identity::BulkCreateUsersRequest {
            count,
            idempotency_key: idempotency_key.to_owned(),
        };
        self.stream(
            request,
            |mut s, r| async move { s.bulk_create_users(r).await },
            convert::bulk_frame,
        )
    }

    /// Returns one user.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. Another relying party's user receives the same answer.
    ///   `subject()` is the opaque ID sent.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// let user = client.get_user(opaque_id).await?;
    /// println!("{} is {}", user.opaque_id, user.status);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_user(&self, opaque_id: &str) -> Result<User, Error> {
        let request = identity::GetUserRequest {
            opaque_id: opaque_id.to_owned(),
        };
        let response = self
            .unary(request, |mut s, r| async move { s.get_user(r).await })
            .await?;
        convert::user(response)
    }

    /// Returns the stream of every user of the calling relying party, in no
    /// particular order: after the opaque ID `start_after`, when one is
    /// given, to resume an export.
    ///
    /// # Errors
    ///
    /// The stream ends with an error item in these cases:
    ///
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): `start_after` names no user of
    ///   the relying party, including one deleted since the export returned it.
    ///   `field()` is `start_after_user_id`. The export is resumed from the ID
    ///   before it, or started again from `None`.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use futures_util::StreamExt;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// let mut users = client.export_users(None);
    /// while let Some(user) = users.next().await {
    ///     println!("{}", user?.opaque_id);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn export_users(&self, start_after: Option<&str>) -> Streaming<User> {
        let request = identity::ExportUsersRequest {
            start_after_user_id: start_after.unwrap_or_default().to_owned(),
        };
        self.stream(
            request,
            |mut s, r| async move { s.export_users(r).await },
            convert::export_page,
        )
    }

    /// Locks or unlocks a user: `status` is [`UserStatus::Locked`] or
    /// [`UserStatus::Active`].
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): `status` is neither
    ///   `UserStatus::Active` nor `UserStatus::Locked`.
    /// - `Aborted` (`SERVER_UNAVAILABLE`): A status change or TOTP enrollment
    ///   for the same user is in flight. The call may be repeated.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ydentifi::UserStatus;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// client.update_user_status(opaque_id, UserStatus::Locked).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn update_user_status(
        &self,
        opaque_id: &str,
        status: UserStatus,
    ) -> Result<(), Error> {
        let request = identity::UpdateUserStatusRequest {
            opaque_id: opaque_id.to_owned(),
            status: i32::from(status),
        };
        self.unary(
            request,
            |mut s, r| async move { s.update_user_status(r).await },
        )
        .await?;
        Ok(())
    }

    /// Deletes a user with its devices and challenges. The bans of its
    /// devices' phones remain.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// client.delete_user(opaque_id).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn delete_user(&self, opaque_id: &str) -> Result<(), Error> {
        let request = identity::DeleteUserRequest {
            opaque_id: opaque_id.to_owned(),
        };
        self.unary(request, |mut s, r| async move { s.delete_user(r).await })
            .await?;
        Ok(())
    }

    /// Restores every attempt of every per-user limit of a user. It is meant
    /// for the end of a recovery, after unanswered challenges of a lost phone
    /// have spent the user's attempts. Before a recovery it would also lift
    /// the protection the limits give against a flood of approval requests.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    /// - `ResourceExhausted` (`RATE_LIMIT_EXCEEDED`): This user's unlocks are
    ///   spent: 3, then one back every 10 minutes, on every plan.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// client.unlock_user_request_limits(opaque_id).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn unlock_user_request_limits(&self, opaque_id: &str) -> Result<(), Error> {
        let request = identity::UnlockUserRequestLimitsRequest {
            opaque_id: opaque_id.to_owned(),
        };
        self.unary(request, |mut s, r| async move {
            s.unlock_user_request_limits(r).await
        })
        .await?;
        Ok(())
    }

    /// Returns a user's devices in every status: active, inactive and
    /// banned. Each carries the permanent ID of its phone for the user,
    /// which differs for every user, relying party and deployment.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// for device in client.list_devices_for_user(opaque_id).await? {
    ///     println!("{} {} {}", device.device_id, device.platform, device.status);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn list_devices_for_user(&self, opaque_id: &str) -> Result<Vec<Device>, Error> {
        let request = identity::ListDevicesForUserRequest {
            opaque_id: opaque_id.to_owned(),
        };
        let response = self
            .unary(request, |mut s, r| async move {
                s.list_devices_for_user(r).await
            })
            .await?;
        response.devices.into_iter().map(convert::device).collect()
    }

    /// Moves a device from active to inactive and ends the user's open
    /// challenges. Revoking a device that is not active succeeds and changes
    /// nothing. The user's TOTP secret is not replaced.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`DEVICE_NOT_FOUND`): The user has no device with that ID
    ///   under the relying party. An unknown opaque ID, another user's device
    ///   and another relying party's all receive the same answer. `subject()`
    ///   is the device ID sent.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let (opaque_id, device_id) = ("", "");
    /// client.revoke_device(opaque_id, device_id).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn revoke_device(&self, opaque_id: &str, device_id: &str) -> Result<(), Error> {
        let request = identity::RevokeDeviceRequest {
            opaque_id: opaque_id.to_owned(),
            device_id: device_id.to_owned(),
        };
        self.unary(request, |mut s, r| async move { s.revoke_device(r).await })
            .await?;
        Ok(())
    }

    /// Bans the phone of one of a user's devices from the calling relying
    /// party, by its permanent ID for the user, and returns how many of the
    /// user's active devices on that phone the ban moved to banned: 0 or 1,
    /// as the server sends it, unchecked. The phone is banned for the user
    /// whatever the status of the device named. If the ban moves the user's
    /// active device, the user's challenges still waiting for an answer end
    /// `Expired` and the call returns 1. A ban reaches no other user. The
    /// user's TOTP secret is not replaced.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`DEVICE_NOT_FOUND`): As for `revoke_device`.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): `reason` is over 512 bytes or
    ///   holds NUL.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let (opaque_id, device_id) = ("", "");
    /// let banned = client.ban_device(opaque_id, device_id, "reported stolen").await?;
    /// println!("{banned} active device moved to banned");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn ban_device(
        &self,
        opaque_id: &str,
        device_id: &str,
        reason: &str,
    ) -> Result<i32, Error> {
        let request = identity::BanDeviceRequest {
            opaque_id: opaque_id.to_owned(),
            device_id: device_id.to_owned(),
            reason: reason.to_owned(),
        };
        let response = self
            .unary(request, |mut s, r| async move { s.ban_device(r).await })
            .await?;
        Ok(convert::banned_count(response))
    }

    /// Lifts the user's ban on a phone, named by one of the user's devices
    /// or by its permanent ID. The user's banned devices on that phone move
    /// to inactive, not to active. Lifting a ban that does not exist
    /// succeeds and changes nothing. With a permanent ID, the server checks
    /// only the form of the opaque ID, so the opaque ID of a deleted user is
    /// accepted. The request is sent as given: the server refuses one that
    /// names the phone both ways, or neither.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`DEVICE_NOT_FOUND`): With a device ID only: as for
    ///   `revoke_device`.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): On the field `device_id`,
    ///   both `device_id` and `permanent_id` are set, or neither is, or
    ///   `device_id` is not a device ID. On the field `permanent_id`,
    ///   `permanent_id` is over 256 bytes or holds a byte outside printable
    ///   ASCII.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ydentifi::UnbanDeviceRequest;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let (opaque_id, permanent_id) = ("", "");
    /// client
    ///     .unban_device(UnbanDeviceRequest::new(opaque_id).permanent_id(permanent_id))
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn unban_device(&self, request: UnbanDeviceRequest) -> Result<(), Error> {
        let request = convert::unban_device_request(request);
        self.unary(request, |mut s, r| async move { s.unban_device(r).await })
            .await?;
        Ok(())
    }

    /// Returns a user's open challenges: those pending or delivered.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// for challenge in client.list_active_challenges(opaque_id).await? {
    ///     println!("{} {}", challenge.challenge_id, challenge.status);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn list_active_challenges(
        &self,
        opaque_id: &str,
    ) -> Result<Vec<ActiveChallenge>, Error> {
        let request = identity::ListActiveChallengesRequest {
            opaque_id: opaque_id.to_owned(),
        };
        let response = self
            .unary(request, |mut s, r| async move {
                s.list_active_challenges(r).await
            })
            .await?;
        response
            .challenges
            .into_iter()
            .map(convert::active_challenge)
            .collect()
    }

    /// Returns the user's TOTP secret when `reuse_existing` is true, or
    /// replaces it with a new one when it is false. A new secret is sent to
    /// every device the user still has, and lifts a TOTP lock.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    /// - `FailedPrecondition` (`USER_LOCKED`): The user is locked.
    /// - `FailedPrecondition` (`TOTP_SECRET_KEY_UNAVAILABLE`): `reuse_existing`
    ///   is `true` and the stored secret cannot be read. A call with `false`
    ///   issues a new one.
    /// - `ResourceExhausted` (`RATE_LIMIT_EXCEEDED`): The user's enrollment
    ///   attempts are spent: 10, then one back every hour. Every call spends
    ///   one.
    /// - `Aborted` (`SERVER_UNAVAILABLE`): A status change or TOTP enrollment
    ///   for the same user is in flight. The call may be repeated.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// let enrollment = client.issue_user_totp_enrollment(opaque_id, true).await?;
    /// // The URL is shown to the user as a QR code, or the secret typed in.
    /// let _url = enrollment.totp_url;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn issue_user_totp_enrollment(
        &self,
        opaque_id: &str,
        reuse_existing: bool,
    ) -> Result<TotpEnrollment, Error> {
        let request = identity::IssueUserTotpEnrollmentRequest {
            opaque_id: opaque_id.to_owned(),
            reuse_existing,
        };
        let response = self
            .unary(request, |mut s, r| async move {
                s.issue_user_totp_enrollment(r).await
            })
            .await?;
        Ok(convert::totp_enrollment(response))
    }

    /// Checks a six-digit TOTP code. It returns true for a valid code, and
    /// false without an error for an incorrect code or a code already
    /// accepted once.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): `code` is not 6 ASCII digits.
    ///   `field()` is `totp_code`.
    /// - `FailedPrecondition` (`USER_LOCKED`): The user is locked. The refusal
    ///   spends an attempt.
    /// - `FailedPrecondition` (`TOTP_LOCKED`): The user's codes are locked
    ///   after 100 consecutive wrong codes; `is_totp_locked()` is true.
    /// - `FailedPrecondition` (`TOTP_SECRET_KEY_UNAVAILABLE`): The stored
    ///   secret cannot be read; `issue_user_totp_enrollment` issues a new one.
    ///   The refusal spends an attempt.
    /// - `ResourceExhausted` (`RATE_LIMIT_EXCEEDED`): The user's attempts are
    ///   spent, as the README's Limits section lists.
    /// - `Aborted` (`SERVER_UNAVAILABLE`): Another `verify_user_totp` for the
    ///   same user is in flight. The call may be repeated.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// if client.verify_user_totp(opaque_id, "123456").await? {
    ///     println!("the code is valid");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn verify_user_totp(&self, opaque_id: &str, code: &str) -> Result<bool, Error> {
        // The skew is left to the server's default, as the other SDKs leave it.
        let request = identity::VerifyUserTotpRequest {
            opaque_id: opaque_id.to_owned(),
            totp_code: code.to_owned(),
            ..Default::default()
        };
        let response = self
            .unary(
                request,
                |mut s, r| async move { s.verify_user_totp(r).await },
            )
            .await?;
        Ok(response.valid)
    }

    /// Issues an invite that the user scans with the Ydentifi app to enrol a
    /// phone. A user with three active devices is refused; see
    /// [`Error::is_device_limit_reached`].
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    /// - `FailedPrecondition` (`USER_LOCKED`): The user is locked. The refusal
    ///   spends an attempt.
    /// - `FailedPrecondition` (`MAX_DEVICES_REACHED`): The user already has 3
    ///   active devices; `is_device_limit_reached()` is true. No invite was
    ///   issued, and an attempt was spent. The user's devices are listed, the
    ///   user (once authenticated) chooses one to remove, it is revoked, and
    ///   the invite is issued again.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): The TTL or the context is out
    ///   of bounds.
    /// - `ResourceExhausted` (`RATE_LIMIT_EXCEEDED`): The user's invite
    ///   attempts are spent, as the README's Limits section lists.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use ydentifi::InviteRequest;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// let request = InviteRequest::new(opaque_id).ttl(Duration::from_secs(600));
    /// let invite = client.issue_enrollment_invite(request).await?;
    /// // invite.qr_payload is shown as a QR code for the Ydentifi app to scan.
    /// println!("{invite:?}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn issue_enrollment_invite(
        &self,
        request: InviteRequest,
    ) -> Result<EnrollmentInvite, Error> {
        let request = identity::IssueEnrollmentInviteRequest {
            ttl_seconds: convert::ttl_seconds(request.ttl)?,
            opaque_id: request.opaque_id,
            context: request.context,
        };
        let response = self
            .unary(request, |mut s, r| async move {
                s.issue_enrollment_invite(r).await
            })
            .await?;
        convert::enrollment_invite(response)
    }

    /// Revokes every active device of the user and issues an invite to enrol
    /// a new phone. The server takes the call as the authority, so the
    /// relying party authenticates the user out of band first. The revoked
    /// phones keep the TOTP secret until
    /// [`issue_user_totp_enrollment`](Self::issue_user_totp_enrollment)
    /// replaces it.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    /// - `FailedPrecondition` (`USER_LOCKED`): The user is locked. The refusal
    ///   spends an attempt.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): The TTL or the context is out
    ///   of bounds.
    /// - `ResourceExhausted` (`RATE_LIMIT_EXCEEDED`): The user's recovery
    ///   attempts are spent, as the README's Limits section lists.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ydentifi::InviteRequest;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// let invite = client
    ///     .issue_recovery_invite(InviteRequest::new(opaque_id))
    ///     .await?;
    /// println!("{} devices revoked", invite.revoked_device_count);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn issue_recovery_invite(
        &self,
        request: InviteRequest,
    ) -> Result<RecoveryInvite, Error> {
        let request = identity::IssueRecoveryInviteRequest {
            ttl_seconds: convert::ttl_seconds(request.ttl)?,
            opaque_id: request.opaque_id,
            context: request.context,
        };
        let response = self
            .unary(request, |mut s, r| async move {
                s.issue_recovery_invite(r).await
            })
            .await?;
        convert::recovery_invite(response)
    }

    /// Issues a challenge to the user. In the online ceremony the user's
    /// phones receive it; for [`AnswerMode::Offline`](crate::AnswerMode::Offline)
    /// it is not sent to them, and
    /// [`Challenge::offline_targets`](crate::Challenge::offline_targets) holds
    /// a request symbol for each phone that can answer offline.
    ///
    /// # Errors
    ///
    /// - `NotFound` (`USER_NOT_FOUND`): No user of the relying party has that
    ///   opaque ID. `subject()` is the opaque ID sent.
    /// - `NotFound` (`NO_ACTIVE_DEVICE_FOR_USER`): The user has no active
    ///   device.
    /// - `FailedPrecondition` (`USER_LOCKED`): The user is locked.
    /// - `FailedPrecondition` (`NO_OFFLINE_DEVICE_FOR_USER`): The answer mode
    ///   is `Offline`, and none of the user's active devices can answer
    ///   offline. `subject()` is the opaque ID sent. No attempt was spent;
    ///   the user is asked by the online ceremony or by TOTP instead.
    /// - `FailedPrecondition` (`DEVICE_INCAPABLE`): None of the user's active
    ///   devices can meet `min_strength`, according to the capabilities each
    ///   reported within the last 24 hours. A device that reported only
    ///   `biometric` is also refused for `AuthStrength::DeviceAccess`; a device
    ///   whose report is older than 24 hours is never refused.
    /// - `InvalidArgument` (`MIN_STRENGTH_REQUIRED`): `min_strength` is
    ///   `AuthStrength::Unspecified`. `field()` is `min_strength`.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): A field is out of bounds or
    ///   malformed: `context` (described below), the TTL, the match code,
    ///   the geofence, an answer mode the server does not define, or a
    ///   challenge ID that is not an uppercase ULID. For `Offline`, also a
    ///   geofence, a match code other than 0, or a `context` over 160 bytes.
    ///   Or the challenge ID was already used for a different request.
    ///   `field()` names it.
    /// - `AlreadyExists` (`CHALLENGE_ALREADY_EXISTS`): The challenge ID was
    ///   already used for this same request: the repetition found the challenge
    ///   already issued.
    /// - `ResourceExhausted` (`CHALLENGE_TOO_SOON`): The user's newest
    ///   challenge is still open and less than 15 seconds old;
    ///   `is_challenge_too_soon()` is true. No attempt was spent. The call is
    ///   admitted again at `auto_expires_at()`, or once the user answers.
    /// - `ResourceExhausted` (`RATE_LIMIT_EXCEEDED`): The user's challenge
    ///   attempts are spent, as the README's Limits section lists.
    /// - `MalformedResponse`, not a status error: The answer names another
    ///   answer mode than the request's, as a server that does not offer
    ///   offline approval answers a request of `Offline` with an online
    ///   challenge, which then runs to its expiry. Or an answer of `Offline`
    ///   has no target, or a target whose symbol is not `YOC:` followed by
    ///   Base45 characters: the terminal has no symbol it may draw.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ydentifi::{AuthStrength, IssueAuthChallengeRequest};
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let opaque_id = "";
    /// let request = IssueAuthChallengeRequest::new(
    ///     opaque_id,
    ///     "Transfer of 1,000 EUR to ACME Corp",
    ///     AuthStrength::Biometric,
    /// )
    /// .match_code(42);
    /// let challenge = client.issue_auth_challenge(request).await?;
    /// println!("{} expires at {:?}", challenge.challenge_id, challenge.expires_at);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn issue_auth_challenge(
        &self,
        request: IssueAuthChallengeRequest,
    ) -> Result<Challenge, Error> {
        let asked = request.answer_mode;
        let request = identity::IssueAuthChallengeRequest {
            ttl_seconds: convert::ttl_seconds(request.ttl)?,
            opaque_id: request.opaque_id,
            context: request.context,
            location_constraint: request
                .location_constraint
                .map(convert::location_constraint),
            min_strength: i32::from(request.min_strength),
            match_code: request.match_code.unwrap_or(0),
            challenge_id: request.challenge_id.unwrap_or_default(),
            answer_mode: i32::from(request.answer_mode),
        };
        let response = self
            .unary(request, |mut s, r| async move {
                s.issue_auth_challenge(r).await
            })
            .await?;
        convert::challenge(response, asked)
    }

    /// Returns the stream of a challenge's frames. The first frame is the
    /// challenge's state, which may already be its outcome; the server ends
    /// the stream after the first frame whose status
    /// [`is_terminal`](crate::ChallengeStatus::is_terminal). The server holds
    /// the stream open until the challenge is answered, or until 5 seconds
    /// after it expires, and then sends [`ChallengeStatus::Expired`](crate::ChallengeStatus::Expired).
    ///
    /// A frame's signature is the phone's signature over the challenge, which
    /// the server checked before it declared `Approved`; for a challenge of
    /// [`AnswerMode::Offline`](crate::AnswerMode::Offline) it is the 64-byte
    /// signature of an answer symbol, and it is empty for an approval by code
    /// and on `Rejected`.
    ///
    /// # Errors
    ///
    /// The stream ends with an error item in these cases:
    ///
    /// - `NotFound` (`CHALLENGE_NOT_FOUND`): The relying party has no challenge
    ///   with that ID. `subject()` is the ID sent.
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): `challenge_id` is not a ULID.
    ///   `field()` is `challenge_id`.
    /// - `MalformedResponse`, not a status error: A frame's `emitted_at` is
    ///   empty or is not an RFC 3339 time. The frame is not yielded, the
    ///   frames before it stand, and the call is cancelled.
    ///
    /// A call can also return any of the errors listed under [Errors any
    /// call can return](crate#errors-any-call-can-return).
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use futures_util::StreamExt;
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let challenge_id = "";
    /// let mut frames = client
    ///     .with_timeout(Duration::from_secs(70))
    ///     .await_challenge(challenge_id);
    /// while let Some(frame) = frames.next().await {
    ///     let frame = frame?;
    ///     if frame.status.is_terminal() {
    ///         println!("outcome: {}", frame.status);
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn await_challenge(&self, challenge_id: &str) -> Streaming<ChallengeResult> {
        let request = identity::AwaitChallengeRequest {
            challenge_id: challenge_id.to_owned(),
        };
        self.stream(
            request,
            |mut s, r| async move { s.await_challenge(r).await },
            convert::await_frame,
        )
    }

    /// Submits the answer to a challenge of
    /// [`AnswerMode::Offline`](crate::AnswerMode::Offline) that the user
    /// brought back to the terminal, and returns the challenge's status after
    /// the answer is evaluated: `Approved`, `Denied` or `Rejected`. The
    /// evaluated answer ends the challenge, whatever its outcome. Only
    /// `Approved` authorises access; the status is read, not dropped.
    ///
    /// `device_id` names the device whose request symbol the terminal showed,
    /// as [`OfflineTarget::device_id`](crate::OfflineTarget::device_id) named
    /// it.
    ///
    /// The form of the answer is checked before anything is sent. A code that
    /// is not 8 ASCII digits, or an answer text that does not begin `YOA:`, is
    /// not 124 bytes, holds a character outside the Base45 alphabet or does
    /// not decode to 80 bytes, is refused with
    /// [`ErrorKind::InvalidArgument`](crate::ErrorKind::InvalidArgument), and
    /// [`Error::is_malformed_offline_answer`](crate::Error::is_malformed_offline_answer)
    /// is true; the error is not a status error
    /// ([`Error::is_status`](crate::Error::is_status) is false). The challenge
    /// is then left as it was, and the answer may be entered again.
    ///
    /// The terminal's session: each challenge is bound to the terminal
    /// session that issued it. The relying party keeps the challenge ID, and
    /// the device ID of the symbol shown, with that session on its own
    /// server, and submits an answer for that session only. The challenge ID
    /// is printed in the request symbol and is not a secret: an endpoint that
    /// takes a challenge ID and an answer from a browser without that binding
    /// lets anyone end another user's challenge, or guess at its code. When
    /// the session ends or is abandoned, no further answer is taken for its
    /// challenge, which then expires.
    ///
    /// # Errors
    ///
    /// - `InvalidArgument` (`INVALID_ARGUMENT`): `challenge_id` is not a ULID.
    ///   `field()` is `challenge_id`.
    /// - `NotFound` (`CHALLENGE_NOT_FOUND`): The relying party has no
    ///   challenge with that ID. `subject()` is the ID sent.
    /// - `FailedPrecondition` (`ANSWER_MODE_MISMATCH`): The challenge was not
    ///   issued with `AnswerMode::Offline`. `subject()` is the ID sent.
    /// - `FailedPrecondition` (`CHALLENGE_ALREADY_TERMINAL`): The challenge
    ///   has ended, or is past its expiry, which marks it `Expired`.
    ///   `subject()` is the ID sent. A submission that loses the challenge to
    ///   another one at the same moment is answered so as well; the outcome is
    ///   the first frame of [`await_challenge`](Client::await_challenge).
    /// - `FailedPrecondition` (`USER_LOCKED`): The user was locked while the
    ///   call was under way. `subject()` is the user's opaque ID. A lock made
    ///   before the call ends the challenge `Expired` instead, and the call
    ///   is refused `CHALLENGE_ALREADY_TERMINAL`.
    /// - `Unimplemented`: The server does not offer offline approval.
    ///
    /// A refusal evaluates nothing and leaves the challenge as it was. A call
    /// can also return any of the errors listed under [Errors any call can
    /// return](crate#errors-any-call-can-return).
    ///
    /// # Behavior
    ///
    /// - A challenge takes one evaluated answer, and that answer ends it.
    ///   `Approved` is the right code, or an answer symbol that carries a
    ///   verified approval; `Denied` is an answer symbol that carries a
    ///   verified decline. Anything else ends it `Rejected`, with
    ///   `VerificationFailure::WrongOfflineAnswer`: a wrong code, an answer
    ///   symbol whose signature does not verify under the named device's key,
    ///   or a `device_id` that is not a target of the challenge or is not
    ///   active.
    /// - `device_id` is read as a UUID in its 36-character form, with its four
    ///   hyphens, whatever the case of its letters. Any other form, such as a
    ///   UUID in braces, with a `urn:uuid:` prefix or without hyphens, and an
    ///   empty `device_id`, ends the challenge `Rejected` as a wrong answer;
    ///   it is not refused as other calls refuse a malformed device ID.
    /// - After a call that ends without an answer, as at its deadline, the
    ///   challenge's state is read with
    ///   [`await_challenge`](Client::await_challenge) before the answer is
    ///   sent again: a challenge still `Pending` did not receive it.
    ///
    /// # Panics
    ///
    /// On a Tokio runtime without its time driver, a call that sets a timer
    /// panics, as Tokio's timers do; every call with a deadline sets one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ydentifi::{ChallengeStatus, OfflineAnswer};
    /// # async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
    /// # let (challenge_id, device_id) = ("", "");
    /// let code = OfflineAnswer::Code("48151623".to_owned());
    /// let status = client
    ///     .submit_offline_answer(challenge_id, device_id, code)
    ///     .await?;
    /// println!("approved: {}", status == ChallengeStatus::Approved);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn submit_offline_answer(
        &self,
        challenge_id: &str,
        device_id: &str,
        answer: OfflineAnswer,
    ) -> Result<ChallengeStatus, Error> {
        let request = identity::SubmitOfflineAnswerRequest {
            challenge_id: challenge_id.to_owned(),
            device_id: device_id.to_owned(),
            answer: Some(convert::offline_answer(answer)?),
        };
        let response = self
            .unary(request, |mut s, r| async move {
                s.submit_offline_answer(r).await
            })
            .await?;
        Ok(ChallengeStatus::from(response.status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    /// Every call of the server's `IdentityService` has a method of the same
    /// name on `Client`. A call left out on purpose would be listed in
    /// `EXCLUDED`, with the reason.
    #[test]
    fn every_call_of_the_service_has_a_client_method() {
        const EXCLUDED: &[&str] = &[];
        let bindings = include_str!("proto/identity.rs");
        let mut calls: Vec<&str> = bindings
            .split("\"/identity.IdentityService/")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        calls.sort_unstable();
        calls.dedup();
        assert!(!calls.is_empty(), "the bindings name no call");

        let source = include_str!("client.rs");
        let start = source
            .find("\nimpl Client {")
            .expect("client.rs has no impl Client");
        let end = source
            .find("\n#[cfg(test)]\nmod tests")
            .expect("client.rs has no tests");
        let methods = &source[start..end];
        let missing: Vec<&str> = calls
            .into_iter()
            .filter(|call| !EXCLUDED.contains(call))
            .filter(|call| {
                let name = snake_case(call);
                !methods.contains(&format!("pub async fn {name}("))
                    && !methods.contains(&format!("pub fn {name}("))
            })
            .collect();
        assert!(missing.is_empty(), "no Client method for {missing:?}");
    }

    /// `name` in snake case: `GetUser` is `get_user`.
    fn snake_case(name: &str) -> String {
        let mut out = String::new();
        for (i, c) in name.chars().enumerate() {
            if c.is_ascii_uppercase() {
                if i > 0 {
                    out.push('_');
                }
                out.push(c.to_ascii_lowercase());
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn a_timeout_longer_than_grpc_carries_is_the_clients_alone() {
        let far = Instant::now().checked_add(Duration::from_secs(1 << 40));
        let Some(far) = far else { return };
        let request = timed_request((), Some(far)).unwrap();
        assert!(request.metadata().get("grpc-timeout").is_none());
    }

    #[test]
    fn the_builder_shows_files_by_their_base_names() {
        let builder = ClientBuilder::new()
            .cert_files("/secret/dir/rp.crt", "/secret/dir/rp.key")
            .ca_file("/secret/dir/ca.pem");
        let shown = format!("{builder:?}");
        assert!(!shown.contains("/secret/dir"), "{shown}");
        assert!(
            shown.contains("rp.crt") && shown.contains("ca.pem"),
            "{shown}"
        );
    }

    /// A certificate and its key, in PEM, that also serve as the CA bundle.
    fn material() -> (String, String) {
        let m = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        (m.cert.pem(), m.signing_key.serialize_pem())
    }

    /// A builder of a client of 127.0.0.1:1, where nothing listens.
    fn nowhere() -> ClientBuilder {
        let (cert, key) = material();
        ClientBuilder::new()
            .server_addr("127.0.0.1:1")
            .server_name("localhost")
            .cert_pem(cert.clone(), key)
            .ca_pem(cert)
    }

    #[test]
    fn a_user_agent_and_keepalive_are_taken_and_a_bad_agent_refused() {
        assert!(
            nowhere()
                .user_agent("acme-portal/2.1")
                .keepalive(Duration::from_secs(30), Duration::from_secs(10))
                .build_with(&|_| None)
                .is_ok()
        );
        let err = nowhere()
            .user_agent("acme\nportal")
            .build_with(&|_| None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Configuration);
        assert!(err.to_string().contains("the user agent"), "{err}");
    }

    /// A keepalive of any length is taken; one longer than the
    /// timers hold is shortened to 100 years.
    #[test]
    fn a_keepalive_of_any_length_is_taken() {
        let day = Duration::from_secs(24 * 60 * 60);
        for (interval, timeout) in [
            (day, day),
            (Duration::MAX, Duration::from_secs(20)),
            (Duration::from_secs(30), Duration::MAX),
            (day + Duration::from_secs(1), Duration::from_secs(20)),
        ] {
            nowhere()
                .keepalive(interval, timeout)
                .build_with(&|_| None)
                .unwrap_or_else(|e| panic!("{interval:?}, {timeout:?}: {e}"));
        }
        assert_eq!(
            keepalive((Duration::MAX, Duration::MAX)),
            (MAX_KEEPALIVE, MAX_KEEPALIVE)
        );
        assert_eq!(keepalive((day, day)), (day, day));
    }

    #[cfg(unix)]
    #[test]
    fn a_variable_that_is_not_utf8_is_refused_by_its_name() {
        use std::os::unix::ffi::OsStringExt;
        let (cert, key) = material();
        for name in ["YDFI_SERVER_ADDR", "YDFI_SERVER_NAME"] {
            let mut builder = ClientBuilder::new()
                .cert_pem(cert.clone(), key.clone())
                .ca_pem(cert.clone());
            if name == "YDFI_SERVER_NAME" {
                builder = builder.server_addr("auth.example.com:443");
            }
            let env = |n: &str| (n == name).then(|| OsString::from_vec(vec![0xff]));
            let err = builder.build_with(&env).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Configuration);
            assert!(
                err.to_string()
                    .contains(&format!("{name} is not valid UTF-8")),
                "{err}"
            );
        }
    }

    #[test]
    fn a_file_a_variable_names_is_read_and_named_by_its_base_name() {
        let env = |n: &str| match n {
            "YDFI_SERVER_ADDR" => Some(OsString::from("auth.example.com:443")),
            "YDFI_TLS_CERT_PATH" => Some(OsString::from("/nonexistent/tenant-a/rp.crt")),
            "YDFI_TLS_KEY_PATH" => Some(OsString::from("/nonexistent/tenant-a/rp.key")),
            "YDFI_TLS_CA_PATH" => Some(OsString::from("/nonexistent/tenant-a/ca.pem")),
            _ => None,
        };
        let err = ClientBuilder::new().build_with(&env).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Configuration);
        let text = err.to_string();
        assert!(
            text.contains("rp.crt") && !text.contains("/nonexistent"),
            "{text}"
        );
        let (cert, key) = material();
        let err = ClientBuilder::new()
            .cert_pem(cert, key)
            .build_with(&env)
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("read ca.pem: no such file"), "{text}");
    }

    #[test]
    fn certificate_files_that_do_not_parse_are_refused() {
        let dir = std::env::temp_dir().join(format!("ydentifi-client-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("rp.crt"), dir.join("rp.key"));
        std::fs::write(&cert, "not a certificate").unwrap();
        std::fs::write(&key, "not a key").unwrap();
        let (ca, _) = material();
        let built = ClientBuilder::new()
            .server_addr("auth.example.com:443")
            .cert_files(&cert, &key)
            .ca_pem(ca)
            .build_with(&|_| None);
        std::fs::remove_dir_all(&dir).unwrap();
        let err = built.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Configuration);
        assert!(err.to_string().contains("parse"), "{err}");
    }

    /// The connection fails before any socket is opened: TLS cannot take
    /// the name derived from the host.
    #[tokio::test]
    async fn a_call_with_no_timeout_ends_with_its_transport() {
        let client = nowhere()
            .server_addr("a!b:443")
            .server_name("")
            .timeout(None)
            .build_with(&|_| None)
            .unwrap();
        let err = client.get_user(&"0".repeat(64)).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unavailable, "{err}");
    }

    /// A server name given that is not a DNS name or an IP
    /// address is refused by `build`, not at each call.
    #[test]
    fn a_server_name_that_is_not_a_name_is_refused_by_build() {
        let err = nowhere()
            .server_name("exa mple")
            .build_with(&|_| None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Configuration, "{err}");
        assert!(!err.is_status());
        assert!(
            err.to_string()
                .contains("is not a DNS name or an IP address"),
            "{err}"
        );
        let env = |n: &str| (n == "YDFI_SERVER_NAME").then(|| OsString::from("auth_example.com"));
        let err = nowhere().server_name("").build_with(&env).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Configuration, "{err}");
    }

    /// The server name given to the builder takes precedence over
    /// `YDFI_SERVER_NAME`; an empty one is the same as none, so the variable
    /// is then read, and without it the name is the host in lower case.
    #[test]
    fn the_builders_server_name_precedes_the_variable_unless_it_is_empty() {
        let env = |n: &str| (n == "YDFI_SERVER_NAME").then(|| OsString::from("env.example.com"));
        let verified = |builder: ClientBuilder, env: &dyn Fn(&str) -> Option<OsString>| {
            builder
                .server_addr("Auth.Example.COM:443")
                .build_with(env)
                .unwrap()
                .verification_name()
                .to_owned()
        };
        assert_eq!(
            verified(nowhere().server_name("builder.example.com"), &env),
            "builder.example.com"
        );
        assert_eq!(verified(nowhere().server_name(""), &env), "env.example.com");
        assert_eq!(
            verified(nowhere().server_name(""), &|_| None),
            "auth.example.com"
        );
    }

    /// Each call's `:authority` is the verification name, with
    /// no port, and an IPv6 address in brackets.
    #[test]
    fn the_authority_is_the_verification_name() {
        let authority = |name: &str| {
            server_uri(name)
                .uri()
                .authority()
                .map(|a| a.as_str().to_owned())
        };
        for (name, want) in [
            ("auth.example.com", "auth.example.com"),
            ("Auth.Example.COM", "Auth.Example.COM"),
            ("auth.example.com.", "auth.example.com."),
            ("127.0.0.1", "127.0.0.1"),
            ("2001:db8::1", "[2001:db8::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
            ("b\u{fc}cher.example", "invalid."),
        ] {
            assert_eq!(authority(name).as_deref(), Some(want), "{name}");
        }
        let client = nowhere().build_with(&|_| None).unwrap();
        assert_eq!(
            client.shared.endpoint.uri().authority().map(|a| a.as_str()),
            Some("localhost")
        );
    }

    /// A user agent with a character outside printable ASCII
    /// is refused, after the CA bundle is read; every printable character
    /// is taken.
    #[test]
    fn a_user_agent_is_printable_ascii() {
        let printable: String = (' '..='~').collect();
        nowhere()
            .user_agent(printable)
            .build_with(&|_| None)
            .expect("printable ASCII");
        for agent in [
            "acme\tportal",
            "acme\u{7f}",
            "acm\u{e9}/1.0",
            "acme\u{2028}",
        ] {
            let err = nowhere()
                .user_agent(agent)
                .build_with(&|_| None)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Configuration, "{agent:?}");
            assert_eq!(
                err.message(),
                format!("the user agent {agent:?} holds a character outside U+0020 to U+007E")
            );
        }
        let err = nowhere()
            .ca_pem("")
            .user_agent("acme\tportal")
            .build_with(&|_| None)
            .unwrap_err();
        assert!(err.message().contains("CA bundle"), "{err}");
    }

    /// An empty certificate path, or an empty CA path, is no
    /// path: the variables are read, and the PEM given beside it is no
    /// conflict. A certificate path with an empty key path is half a pair,
    /// refused once the certificate file is read.
    #[test]
    fn an_empty_path_is_no_path() {
        let (cert, key) = material();
        let env = |n: &str| match n {
            "YDFI_TLS_CERT_PATH" => Some(OsString::from("/nonexistent/env/env-rp.crt")),
            "YDFI_TLS_KEY_PATH" => Some(OsString::from("/nonexistent/env/env-rp.key")),
            "YDFI_TLS_CA_PATH" => Some(OsString::from("/nonexistent/env/env-ca.pem")),
            _ => None,
        };
        let base = || ClientBuilder::new().server_addr("auth.example.com:443");
        let err = base()
            .cert_files("", "rp.key")
            .ca_pem(cert.clone())
            .build_with(&env)
            .unwrap_err();
        assert!(err.message().contains("read env-rp.crt"), "{err}");
        let err = base()
            .cert_pem(cert.clone(), key.clone())
            .ca_file("")
            .build_with(&env)
            .unwrap_err();
        assert!(err.message().contains("read env-ca.pem"), "{err}");
        base()
            .cert_files("", "rp.key")
            .cert_pem(cert.clone(), key.clone())
            .ca_file("")
            .ca_pem(cert.clone())
            .build_with(&env)
            .expect("an empty path beside PEM is no conflict");
        let err = base()
            .cert_files("/nonexistent/tenant-a/rp.crt", "")
            .ca_pem(cert)
            .build_with(&|_| None)
            .unwrap_err();
        assert_eq!(err.message(), "read rp.crt: no such file or directory");
    }

    /// The calls that wait for a connection attempt end with
    /// its failure, and the next call makes a new attempt on a new channel.
    /// The attempt fails before any socket is opened: TLS cannot take the
    /// name derived from the host.
    #[tokio::test]
    async fn the_calls_that_wait_for_a_failed_attempt_end_with_its_failure() {
        let client = nowhere()
            .server_addr("a!b:443")
            .server_name("")
            .build_with(&|_| None)
            .unwrap();
        let user = "0".repeat(64);
        let (first, second) = tokio::join!(client.get_user(&user), client.get_user(&user));
        let (first, second) = (first.unwrap_err(), second.unwrap_err());
        for err in [&first, &second] {
            assert_eq!(err.kind(), ErrorKind::Unavailable, "{err}");
            assert!(
                err.message().contains("is not a DNS name or an IP address"),
                "{err}"
            );
        }
        assert_eq!(first.message(), second.message());
        let (_, channel) = client.service(None).unwrap();
        assert_eq!(channel, 1, "a call after the failure has a new channel");
        let (_, again) = client.service(None).unwrap();
        assert_eq!(again, 1, "a channel that has not failed is kept");
    }

    /// The state that a caller left poisoned, by a panic while it held the
    /// lock, is taken as it is: `close` closes the client, and a call after
    /// it finds the client closed.
    #[tokio::test]
    async fn a_client_whose_state_a_panic_left_poisoned_closes() {
        let client = Client::for_tests();
        let shared = client.shared.clone();
        let held = std::thread::spawn(move || {
            let _state = shared.state.lock().unwrap();
            panic!("a caller panics while it holds the state");
        });
        assert!(held.join().is_err(), "the caller did not panic");
        assert!(client.shared.state.is_poisoned());
        client.close();
        let err = client.service(None).map(drop).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Cancelled, "{err}");
    }

    /// A connector of one in-memory connection, the near end of a pipe; a
    /// second connection is refused.
    struct Pipe(Option<tokio::io::DuplexStream>);

    impl tower_service::Service<tonic::transport::Uri> for Pipe {
        type Response = hyper_util::rt::TokioIo<tokio::io::DuplexStream>;
        type Error = std::io::Error;
        type Future = std::future::Ready<Result<Self::Response, std::io::Error>>;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: tonic::transport::Uri) -> Self::Future {
            std::future::ready(
                self.0
                    .take()
                    .map(hyper_util::rt::TokioIo::new)
                    .ok_or_else(|| std::io::Error::other("the pipe has been taken")),
            )
        }
    }

    /// A call whose stream the server refused alone, with `RST_STREAM` and
    /// `REFUSED_STREAM`, is sent once more on its channel and connection:
    /// the server's answer to the second stream, `NOT_FOUND`, is the call's,
    /// and the client makes no other channel. The server is an HTTP/2
    /// server over an in-memory pipe that refuses the first stream. Another
    /// channel of the client would fail before any socket is opened: TLS
    /// cannot take the name derived from the host.
    #[tokio::test]
    async fn a_call_whose_stream_the_server_refused_is_sent_again_on_its_channel() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tonic::codegen::http;

        let (near, far) = tokio::io::duplex(1 << 16);
        let streams = Arc::new(AtomicUsize::new(0));
        let accepted = streams.clone();
        tokio::spawn(async move {
            let mut connection = h2::server::handshake(far).await.unwrap();
            while let Some(Ok((_, mut respond))) = connection.accept().await {
                if accepted.fetch_add(1, Ordering::SeqCst) == 0 {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                } else {
                    let answer = http::Response::builder()
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "5")
                        .body(())
                        .unwrap();
                    respond.send_response(answer, true).unwrap();
                }
            }
        });
        let channel = Endpoint::from_static("http://in-memory.invalid")
            .connect_with_connector_lazy(Pipe(Some(near)));
        let client = nowhere()
            .server_addr("a!b:443")
            .server_name("")
            .build_with(&|_| None)
            .unwrap();
        let (_, number) = client.service(None).unwrap();
        let message = identity::GetUserRequest {
            opaque_id: "0".repeat(64),
        };
        let request = timed_request(message.clone(), None).unwrap();
        let err = client
            .send(
                message,
                None,
                (IdentityServiceClient::new(channel), number),
                request,
                |mut s, r| async move { s.get_user(r).await },
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound, "{err}");
        assert_eq!(streams.load(Ordering::SeqCst), 2);
        let (_, again) = client.service(None).unwrap();
        assert_eq!(again, number, "another channel was made");
    }

    #[test]
    fn the_builder_shows_the_timeout_the_client_will_use() {
        let shown = |b: ClientBuilder| format!("{b:?}");
        assert!(shown(ClientBuilder::new()).contains("timeout: Some(30s)"));
        assert!(shown(ClientBuilder::new().timeout(None)).contains("timeout: None"));
        assert!(
            shown(ClientBuilder::new().timeout(Some(Duration::from_secs(5))))
                .contains("timeout: Some(5s)")
        );
    }

    #[test]
    fn the_user_agent_and_keepalive_are_what_the_docs_say() {
        assert_eq!(
            user_agent(None),
            format!("ydentifi-rust/{}", crate::VERSION)
        );
        assert_eq!(
            user_agent(Some(String::new())),
            format!("ydentifi-rust/{}", crate::VERSION)
        );
        assert_eq!(user_agent(Some("acme/1.0".into())), "acme/1.0");
        let s = Duration::from_secs;
        assert_eq!(keepalive((s(1), s(5))), (s(10), s(5)));
        assert_eq!(keepalive((s(0), s(0))), (s(10), s(20)));
        assert_eq!(keepalive((s(300), s(30))), (s(300), s(30)));
    }

    #[test]
    fn the_builder_never_prints_the_key() {
        let key = "-----BEGIN PRIVATE KEY-----\nc2VjcmV0LWtleQ==\n-----END PRIVATE KEY-----\n";
        let builder = ClientBuilder::new().cert_pem("cert", key).ca_pem("ca");
        let shown = format!("{builder:?} {builder:#?}");
        assert!(
            !shown.contains("c2VjcmV0LWtleQ") && !shown.contains("PRIVATE KEY"),
            "{shown}"
        );
        assert!(
            !shown.contains("99, 50, 86"),
            "the key's bytes are printed: {shown}"
        );
        assert!(shown.contains(&format!("<{} bytes>", key.len())), "{shown}");
    }

    #[test]
    fn a_call_carries_its_deadline_to_the_server_and_a_past_one_ends_it() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let request = timed_request((), Some(deadline)).unwrap();
        let header = request
            .metadata()
            .get("grpc-timeout")
            .expect("no grpc-timeout");
        let value = header.to_str().unwrap();
        assert!(
            value.ends_with('n') || value.ends_with('u') || value.ends_with('m'),
            "{value}"
        );
        assert!(
            timed_request((), None)
                .unwrap()
                .metadata()
                .get("grpc-timeout")
                .is_none()
        );
        let past = Instant::now() - Duration::from_millis(1);
        assert_eq!(
            timed_request((), Some(past)).unwrap_err().kind(),
            ErrorKind::DeadlineExceeded
        );
    }

    #[test]
    fn a_unary_call_has_30_seconds_unless_set_and_a_timeout_too_long_for_the_clock_has_none() {
        let client = Client::for_tests();
        let deadline = client.call_deadline(false).unwrap();
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            left > Duration::from_secs(29) && left <= Duration::from_secs(30),
            "{left:?}"
        );
        assert_eq!(
            client.call_deadline(true),
            None,
            "a stream has no default limit"
        );
        assert_eq!(
            client.with_timeout(Duration::MAX).call_deadline(false),
            None
        );
        assert_eq!(client.with_timeout(Duration::MAX).call_deadline(true), None);
    }

    /// A unary call that has no answer by its deadline is ended by the
    /// client's own timer, with `DeadlineExceeded`. The call never uses its
    /// channel, so no connection is opened; the clock is Tokio's paused
    /// clock.
    #[tokio::test(start_paused = true)]
    async fn a_call_with_no_answer_by_its_deadline_is_ended_by_the_client() {
        let client = Client::for_tests().with_timeout(Duration::from_secs(5));
        let err = client
            .unary((), |_, _| {
                std::future::pending::<Result<tonic::Response<()>, tonic::Status>>()
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DeadlineExceeded, "{err}");
    }

    #[test]
    fn clients_cross_threads() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<Client>();
        assert_send_sync::<ClientBuilder>();
    }
}

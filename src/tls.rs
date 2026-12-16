//! The client's connections: TCP to each address the host resolves to, then
//! TLS 1.3 with the relying party's certificate, verified against the
//! deployment's CA and the server's Ydentifi identity.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use hyper_util::rt::TokioIo;
use rustls::client::ResolvesClientCert;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tonic::transport::Uri;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::{self, Identity};
use crate::types::Rfc3339Time;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Where the client certificate comes from.
pub(crate) enum ClientIdentity {
    /// Given as PEM, used for the client's lifetime.
    Fixed(Arc<CertifiedKey>),
    /// Read from files at each new connection.
    Files(Box<CertFiles>),
}

/// A certificate read from files: the pair in use, and the reason the files
/// were last refused for, so that each problem is logged once while it
/// lasts.
pub(crate) struct CertFiles {
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) state: Mutex<FilesState>,
}

pub(crate) struct FilesState {
    pub(crate) current: Arc<CertifiedKey>,
    pub(crate) refused: Option<String>,
}

impl CertFiles {
    /// Reads the files again. A pair that parses and is within its validity
    /// period replaces the pair in use; otherwise the pair in use is kept,
    /// and the refusal is logged unless its reason is the one logged last.
    async fn current(&self, provider: &CryptoProvider) -> Arc<CertifiedKey> {
        let read = async {
            let cert = config::read_file_async(&self.cert).await?;
            let key = config::read_file_async(&self.key).await?;
            let identity = config::parse_identity(&cert, &key, provider)?;
            check_dates(&identity, &config::base_name(&self.cert))?;
            Ok::<_, String>(identity.key)
        };
        let result = read.await;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match result {
            Ok(key) => {
                state.refused = None;
                state.current = key.clone();
                key
            }
            Err(reason) => {
                if state.refused.as_deref() != Some(reason.as_str()) {
                    tracing::warn!(
                        cert = %config::base_name(&self.cert),
                        key = %config::base_name(&self.key),
                        error = %reason,
                        "certificate files not used; the certificate in use is presented again"
                    );
                    state.refused = Some(reason);
                }
                state.current.clone()
            }
        }
    }
}

/// Refuses a certificate outside its validity period.
fn check_dates(identity: &Identity, name: &str) -> Result<(), String> {
    let now = SystemTime::now();
    if now < identity.not_before {
        return Err(format!(
            "{name} is not valid until {:?}",
            Rfc3339Time(identity.not_before)
        ));
    }
    if now > identity.not_after {
        return Err(format!(
            "{name} expired at {:?}",
            Rfc3339Time(identity.not_after)
        ));
    }
    Ok(())
}

/// Presents one certificate whatever the server asks.
#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesClientCert for OneCert {
    fn resolve(
        &self,
        _root_hints: &[&[u8]],
        _schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Verifies the server's chain and name against the deployment's CA, then
/// that its certificate names it a Ydentifi server.
#[derive(Debug)]
pub(crate) struct ServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerVerifier {
    pub(crate) fn new(roots: RootCertStore, provider: Arc<CryptoProvider>) -> Result<Self, String> {
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| format!("the CA bundle cannot verify a server: {e}"))?;
        Ok(ServerVerifier { inner })
    }
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if !names_a_ydentifi_server(end_entity) {
            return Err(rustls::Error::General(
                "the server's certificate does not name a Ydentifi server (spiffe://<trust domain>/server/<name>)".into(),
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Reports whether a certificate's only URI name is
/// `spiffe://<trust domain>/server/<name>`.
fn names_a_ydentifi_server(der: &CertificateDer<'_>) -> bool {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    let mut uris = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    matches!((uris.next(), uris.next()), (Some(uri), None) if is_server_id(uri))
}

/// Reports whether a URI is `spiffe://<trust domain>/server/<name>` under the
/// SPIFFE ID character rules: a trust domain of lowercase letters, digits,
/// dots, dashes and underscores; a name of one segment of letters, digits,
/// dots, dashes and underscores, other than `.` and `..`; and nothing else,
/// so a port, userinfo, a query, a fragment and percent-encoding are refused.
/// The scheme is matched without regard to case and an empty fragment is
/// dropped, as a URL parser reads them. Any trust domain is accepted: the CA
/// bundle and the host name tell deployments apart.
pub(crate) fn is_server_id(uri: &str) -> bool {
    const SCHEME: &str = "spiffe://";
    let uri = uri.strip_suffix('#').unwrap_or(uri);
    let Some(scheme) = uri.get(..SCHEME.len()) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return false;
    }
    let Some((trust_domain, name)) = uri[SCHEME.len()..].split_once("/server/") else {
        return false;
    };
    spiffe_chars(trust_domain, false) && spiffe_chars(name, true) && name != "." && name != ".."
}

/// Reports whether s is non-empty and made of letters, digits, dots, dashes
/// and underscores, its letters lowercase unless `upper` is set.
fn spiffe_chars(s: &str, upper: bool) -> bool {
    !s.is_empty()
        && s.bytes().all(|c| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, b'.' | b'-' | b'_')
                || (upper && c.is_ascii_uppercase())
        })
}

/// How long a connection to the server may take to open, TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Makes the connection of one gRPC channel.
///
/// A channel connects again on its own after its connection fails or ends,
/// and hands the failure of an attempt to one call only, so that each call
/// that waited behind it would wait for an attempt of its own. A channel's
/// connector therefore makes one attempt. When the attempt fails, every
/// call that waits on the channel ends with that failure at once, and the
/// client gives the next call a new channel. When a channel's connection has
/// ended, a call that reaches it fails with [`ConnectionClosed`] before it
/// is written, and the client sends it on a new channel.
#[derive(Clone)]
pub(crate) struct Connector {
    inner: Arc<ConnectorInner>,
    attempt: Arc<Mutex<Attempt>>,
}

/// The connection attempt of a channel.
enum Attempt {
    NotMade,
    /// The attempt connected, or is connecting.
    Made,
    Failed(Arc<dyn std::error::Error + Send + Sync>),
}

/// The failure of a channel whose connection has ended: the call was never
/// written, and is sent again on a new channel.
#[derive(Debug)]
pub(crate) struct ConnectionClosed;

impl std::fmt::Display for ConnectionClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the connection to the server has closed")
    }
}

impl std::error::Error for ConnectionClosed {}

struct ConnectorInner {
    host: String,
    port: u16,
    /// The name the server's certificate is verified against. A name given
    /// is checked when the client is built; a name derived from the host is
    /// not, and one that TLS cannot take is refused at each connection.
    server_name: String,
    verifier: Arc<ServerVerifier>,
    provider: Arc<CryptoProvider>,
    identity: ClientIdentity,
    /// Whether the client is closed; a connection ends when it is.
    closed: watch::Receiver<bool>,
}

impl Connector {
    pub(crate) fn new(
        host: String,
        port: u16,
        server_name: String,
        verifier: Arc<ServerVerifier>,
        provider: Arc<CryptoProvider>,
        identity: ClientIdentity,
        closed: watch::Receiver<bool>,
    ) -> Self {
        Connector {
            inner: Arc::new(ConnectorInner {
                host,
                port,
                server_name,
                verifier,
                provider,
                identity,
                closed,
            }),
            attempt: Arc::new(Mutex::new(Attempt::NotMade)),
        }
    }

    /// Returns the connector of a new channel, which has made no attempt.
    pub(crate) fn for_channel(&self) -> Connector {
        Connector {
            inner: self.inner.clone(),
            attempt: Arc::new(Mutex::new(Attempt::NotMade)),
        }
    }

    /// Reports whether the channel's connection attempt failed.
    pub(crate) fn failed(&self) -> bool {
        let attempt = self
            .attempt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        matches!(*attempt, Attempt::Failed(_))
    }

    /// Makes the channel's one connection attempt, within 20 seconds. A
    /// later request of a connection gets the attempt's failure, or
    /// [`ConnectionClosed`] once the attempt has connected.
    async fn connect(self) -> Result<Connection, BoxError> {
        {
            let mut attempt = self
                .attempt
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match &*attempt {
                Attempt::NotMade => {}
                Attempt::Made => return Err(Box::new(ConnectionClosed) as BoxError),
                Attempt::Failed(err) => return Err(Box::new(err.clone()) as BoxError),
            }
            *attempt = Attempt::Made;
        }
        let opened = tokio::time::timeout(CONNECT_TIMEOUT, self.open())
            .await
            .unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "no connection to the server within {} seconds",
                        CONNECT_TIMEOUT.as_secs()
                    ),
                )
                .into())
            });
        opened.map_err(|err| {
            let err: Arc<dyn std::error::Error + Send + Sync> = Arc::from(err);
            *self
                .attempt
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Attempt::Failed(err.clone());
            Box::new(err) as BoxError
        })
    }

    /// Opens a connection: TCP, then the TLS handshake.
    async fn open(&self) -> Result<Connection, BoxError> {
        let inner = &self.inner;
        let key = match &inner.identity {
            ClientIdentity::Fixed(key) => key.clone(),
            ClientIdentity::Files(files) => files.current(&inner.provider).await,
        };
        let config = client_config(&inner.provider, inner.verifier.clone(), key)?;
        let server_name = tls_server_name(&inner.server_name)?;
        let tcp = connect_tcp(&inner.host, inner.port).await?;
        let peer = tcp.peer_addr()?;
        let tls = TlsConnector::from(Arc::new(config))
            .connect(server_name, tcp)
            .await?;
        let (_, session) = tls.get_ref();
        check_alpn(session.alpn_protocol())?;
        tracing::debug!(
            %peer,
            key_exchange = ?session.negotiated_key_exchange_group().map(|group| group.name()),
            "connected"
        );
        Ok(TokioIo::new(ClosableIo::new(
            tls,
            self.inner.closed.clone(),
        )))
    }
}

/// A connection to the server, as the gRPC channel reads and writes it.
pub(crate) type Connection = TokioIo<ClosableIo<TlsStream<TcpStream>>>;

/// A connection's I/O that fails as soon as the client is closed, or every
/// handle of it is dropped, so that the connection ends then even while a
/// stream the caller holds is not being read.
pub(crate) struct ClosableIo<T> {
    io: T,
    /// Completes when the client closes; `None` once it has, so that it is
    /// never polled again.
    closed: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl<T> ClosableIo<T> {
    fn new(io: T, mut closed: watch::Receiver<bool>) -> Self {
        let closed = Box::pin(async move {
            // An error means the client is gone: the connection ends too.
            let _ = closed.wait_for(|closed| *closed).await;
        });
        ClosableIo {
            io,
            closed: Some(closed),
        }
    }

    /// Returns the error of an operation once the client is closed, on that
    /// operation and every one after it.
    fn check(&mut self, cx: &mut Context<'_>) -> Option<std::io::Error> {
        if let Some(closed) = &mut self.closed
            && closed.as_mut().poll(cx).is_ready()
        {
            self.closed = None;
        }
        self.closed.is_none().then(|| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "the client is closed",
            )
        })
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ClosableIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(err) = self.check(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ClosableIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Some(err) = self.check(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(err) = self.check(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The TLS configuration of a connection: TLS 1.3 only, the server verified
/// by `verifier`, the relying party's certificate `key`, and HTTP/2.
fn client_config(
    provider: &Arc<CryptoProvider>,
    verifier: Arc<ServerVerifier>,
    key: Arc<CertifiedKey>,
) -> Result<ClientConfig, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(OneCert(key)));
    config.alpn_protocols = vec![b"h2".to_vec()];
    // Every connection verifies the server in full: no session is resumed.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// The TLS server name of a verification name. An IPv6 address may be given
/// in brackets; TLS takes the address alone, and compares it with the
/// certificate's IP addresses.
fn tls_server_name(name: &str) -> Result<ServerName<'static>, String> {
    let unbracketed = name
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .filter(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
        .unwrap_or(name);
    ServerName::try_from(unbracketed.to_owned())
        .map_err(|_| format!("the server name {name:?} is not a DNS name or an IP address"))
}

/// Refuses a handshake in which the server selected no ALPN protocol: gRPC
/// runs over HTTP/2 alone. The client offers `h2` only, and TLS refuses a
/// server that selects a protocol not offered.
fn check_alpn(selected: Option<&[u8]>) -> Result<(), String> {
    if selected == Some(b"h2".as_slice()) {
        Ok(())
    } else {
        Err("the server selected no ALPN protocol; HTTP/2 (h2) is required".to_owned())
    }
}

/// How long an attempt to connect to one address has before the next
/// address is tried beside it (RFC 8305, Happy Eyeballs).
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Connects to the addresses the host resolves to, in order: each address
/// has 250 milliseconds before the next is tried beside it, and the next is
/// tried at once when one fails. The first connection made is returned, and
/// the other attempts are abandoned; when none connects, the error names the
/// last address that failed.
///
/// hyper-util's `HttpConnector`, which tonic builds as well, is not used: it
/// tries the addresses of one family one after another, each for its share of
/// the connect timeout, and the other family only after a delay, so an
/// address that drops packets holds up the addresses after it in its family
/// for that share. Here each address starts 250 milliseconds after the one
/// before it, whatever its family: the connection attempt delay of RFC 8305,
/// without its interleaving of the families.
async fn connect_tcp(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut addrs = tokio::net::lookup_host((host, port)).await?.peekable();
    if addrs.peek().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{host} resolves to no address"),
        ));
    }
    let mut attempts = JoinSet::new();
    let mut last = None;
    loop {
        if let Some(addr) = addrs.next() {
            attempts.spawn(async move { (addr, TcpStream::connect(addr).await) });
        }
        let more = addrs.peek().is_some();
        tokio::select! {
            joined = attempts.join_next() => match joined {
                Some(Ok((_, Ok(stream)))) => {
                    stream.set_nodelay(true)?;
                    return Ok(stream);
                }
                Some(Ok((addr, Err(err)))) => {
                    last = Some(std::io::Error::new(err.kind(), format!("connect to {addr}: {err}")));
                }
                Some(Err(join)) => last = Some(std::io::Error::other(join)),
                None => {}
            },
            () = tokio::time::sleep(ATTEMPT_DELAY), if more => {}
        }
        if attempts.is_empty() && addrs.peek().is_none() {
            return Err(last.unwrap_or_else(|| std::io::Error::other("no address connected")));
        }
    }
}

impl tower_service::Service<Uri> for Connector {
    type Response = Connection;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        Box::pin(self.clone().connect())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
    use rustls::pki_types::CertificateDer;

    use super::{
        Attempt, CertFiles, ClientIdentity, ConnectionClosed, Connector, FilesState, check_alpn,
        client_config, is_server_id, names_a_ydentifi_server, tls_server_name,
    };
    use crate::config;

    fn cert_with_uris(uris: &[&str]) -> CertificateDer<'static> {
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().unwrap()));
        }
        let cert = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        cert.der().clone()
    }

    /// A server certificate names exactly one Ydentifi server.
    #[test]
    fn sdk_022_the_server_certificate_names_exactly_one_ydentifi_server() {
        assert!(names_a_ydentifi_server(&cert_with_uris(&[
            "spiffe://ydentifi.local/server/main"
        ])));
        assert!(!names_a_ydentifi_server(&cert_with_uris(&[])));
        assert!(!names_a_ydentifi_server(&cert_with_uris(&[
            "spiffe://ydentifi.local/rp/local-rp"
        ])));
        assert!(!names_a_ydentifi_server(&cert_with_uris(&[
            "spiffe://ydentifi.local/server/main",
            "spiffe://ydentifi.local/server/other",
        ])));
        assert!(!names_a_ydentifi_server(&CertificateDer::from(vec![
            0x30, 0x00
        ])));
        let unnamed = CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap();
        assert!(!names_a_ydentifi_server(unnamed.der()));
    }

    /// A server certificate issued by `issuer` for localhost, with the URIs
    /// given and the server-authentication usage.
    fn server_cert(issuer: &rcgen::Issuer<'_, KeyPair>, uris: &[&str]) -> CertificateDer<'static> {
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().unwrap()));
        }
        params
            .signed_by(&KeyPair::generate().unwrap(), issuer)
            .unwrap()
            .der()
            .clone()
    }

    /// The verifier refuses at the handshake a chain the CA bundle
    /// verifies whose certificate names no Ydentifi server.
    #[test]
    fn sdk_022_the_verifier_refuses_a_valid_chain_that_names_no_ydentifi_server() {
        use rustls::client::danger::ServerCertVerifier;

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = config::parse_ca_bundle(ca.pem().as_bytes()).unwrap();
        let verifier = super::ServerVerifier::new(roots, provider).unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let verify =
            |cert: &CertificateDer<'_>| verifier.verify_server_cert(cert, &[], &name, &[], now);

        verify(&server_cert(
            &issuer,
            &["spiffe://ydentifi.local/server/main"],
        ))
        .expect("a Ydentifi server");
        for uris in [
            &[][..],
            &["spiffe://ydentifi.local/rp/local-rp"][..],
            &["spiffe://a/server/x", "spiffe://a/server/y"][..],
        ] {
            let err = verify(&server_cert(&issuer, uris)).expect_err("not a Ydentifi server");
            assert!(
                err.to_string().contains("does not name a Ydentifi server"),
                "{uris:?}: {err}"
            );
        }
        let other = rustls::pki_types::ServerName::try_from("other.example").unwrap();
        let cert = server_cert(&issuer, &["spiffe://ydentifi.local/server/main"]);
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &other, &[], now)
                .is_err(),
            "a wrong name passed"
        );
    }

    /// A store without a trust anchor cannot verify a server.
    #[test]
    fn an_empty_ca_store_cannot_verify_a_server() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let err = super::ServerVerifier::new(rustls::RootCertStore::empty(), provider).unwrap_err();
        assert!(
            err.starts_with("the CA bundle cannot verify a server: "),
            "{err}"
        );
    }

    #[tokio::test]
    async fn each_connection_reads_the_certificate_files_again() {
        let log = Captured::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let material = Material::new(Duration::from_secs(3600));
        let current =
            config::parse_identity(material.cert.as_bytes(), material.key.as_bytes(), &provider)
                .unwrap()
                .key;
        let dir = std::env::temp_dir().join(format!("ydentifi-connect-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("rp.crt"), dir.join("rp.key"));
        std::fs::write(&cert, "not a pem").unwrap();
        std::fs::write(&key, "not a pem").unwrap();
        let roots = config::parse_ca_bundle(material.ca.as_bytes()).unwrap();
        let verifier = Arc::new(super::ServerVerifier::new(roots, provider.clone()).unwrap());
        let files = CertFiles {
            cert,
            key,
            state: Mutex::new(FilesState {
                current,
                refused: None,
            }),
        };
        let (_closed, closed) = tokio::sync::watch::channel(false);
        let connector = super::Connector::new(
            "localhost".to_owned(),
            1,
            "a!b".to_owned(),
            verifier,
            provider,
            super::ClientIdentity::Files(Box::new(files)),
            closed,
        );
        // TLS cannot take the server name: the connection fails after the
        // files are read and before any socket is opened.
        let err = connector.connect().await.map(drop).unwrap_err();
        assert!(
            err.to_string()
                .contains("is not a DNS name or an IP address"),
            "{err}"
        );
        let lines = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(
            lines.contains("certificate files not used"),
            "the connection did not read the files: {lines}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_connection_offers_tls_1_3_only_and_http_2() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let material = Material::new(Duration::from_secs(3600));
        let identity =
            config::parse_identity(material.cert.as_bytes(), material.key.as_bytes(), &provider)
                .unwrap();
        let roots = config::parse_ca_bundle(material.ca.as_bytes()).unwrap();
        let verifier = Arc::new(super::ServerVerifier::new(roots, provider.clone()).unwrap());
        let config = client_config(&provider, verifier, identity.key).unwrap();
        let shown = format!("{config:?}");
        assert!(shown.contains("versions: [TLSv1_3]"), "{shown}");
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "the hybrid post-quantum group is not offered first"
        );
        assert!(
            shown.contains("store: NoClientSessionStorage"),
            "a session can be resumed: {shown}"
        );
        assert_eq!(config.alpn_protocols, [b"h2".to_vec()]);
    }

    /// A server that selects no ALPN protocol is refused.
    #[test]
    fn a_handshake_without_h2_is_refused() {
        assert!(check_alpn(Some(b"h2".as_slice())).is_ok());
        let err = check_alpn(None).unwrap_err();
        assert!(err.contains("selected no ALPN protocol"), "{err}");
        assert!(check_alpn(Some(b"http/1.1".as_slice())).is_err());
    }

    /// An IPv6 verification name in brackets is an IP address,
    /// as it is without them; a name TLS cannot take is refused.
    #[test]
    fn a_bracketed_ipv6_name_is_an_ip_address() {
        use rustls::pki_types::ServerName;

        for name in ["[2001:db8::1]", "2001:db8::1", "[2001:DB8::1]"] {
            assert!(
                matches!(tls_server_name(name), Ok(ServerName::IpAddress(_))),
                "{name}"
            );
        }
        assert!(matches!(
            tls_server_name("auth.example.com"),
            Ok(ServerName::DnsName(_))
        ));
        for name in ["a!b", "[auth.example.com]", "exa mple"] {
            let err = tls_server_name(name).map(drop).unwrap_err();
            assert!(
                err.contains("is not a DNS name or an IP address"),
                "{name}: {err}"
            );
        }
    }

    /// A channel makes one connection attempt. Its failure is
    /// the failure of every later request of a connection on the channel,
    /// at once and without another attempt; once the attempt has connected,
    /// a later request finds the connection closed. A new channel makes an
    /// attempt of its own. The attempt here fails before any socket is
    /// opened: TLS cannot take its server name.
    #[tokio::test]
    async fn a_channel_makes_one_connection_attempt() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let material = Material::new(Duration::from_secs(3600));
        let identity =
            config::parse_identity(material.cert.as_bytes(), material.key.as_bytes(), &provider)
                .unwrap();
        let roots = config::parse_ca_bundle(material.ca.as_bytes()).unwrap();
        let verifier = Arc::new(super::ServerVerifier::new(roots, provider.clone()).unwrap());
        let (_closed, closed) = tokio::sync::watch::channel(false);
        let connector = Connector::new(
            "localhost".to_owned(),
            1,
            "a!b".to_owned(),
            verifier,
            provider,
            ClientIdentity::Fixed(identity.key),
            closed,
        );

        let channel = connector.for_channel();
        assert!(!channel.failed());
        let first = channel.clone().connect().await.map(drop).unwrap_err();
        assert!(
            first
                .to_string()
                .contains("is not a DNS name or an IP address"),
            "{first}"
        );
        assert!(channel.failed());
        let again = channel.clone().connect().await.map(drop).unwrap_err();
        type Shared = Arc<dyn std::error::Error + Send + Sync>;
        let (first, again) = (
            first
                .downcast_ref::<Shared>()
                .expect("the attempt's failure"),
            again
                .downcast_ref::<Shared>()
                .expect("the attempt's failure"),
        );
        assert!(Arc::ptr_eq(first, again), "a second attempt was made");
        assert!(!connector.for_channel().failed());

        let connected = connector.for_channel();
        *connected.attempt.lock().unwrap() = Attempt::Made;
        let closed = connected.clone().connect().await.map(drop).unwrap_err();
        assert!(
            closed.downcast_ref::<ConnectionClosed>().is_some(),
            "{closed}"
        );
        assert!(!connected.failed());
    }

    /// A lock that a thread left poisoned, by a panic while it held it, is
    /// taken as it is: the certificate files are read again, and the
    /// channel's attempt is made, and its failure reported. The files do not
    /// exist, and the attempt fails before any socket is opened: TLS cannot
    /// take its server name.
    #[tokio::test]
    async fn a_lock_left_poisoned_by_a_panic_is_taken_as_it_is() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let material = Material::new(Duration::from_secs(3600));
        let identity =
            config::parse_identity(material.cert.as_bytes(), material.key.as_bytes(), &provider)
                .unwrap();
        let roots = config::parse_ca_bundle(material.ca.as_bytes()).unwrap();
        let verifier = Arc::new(super::ServerVerifier::new(roots, provider.clone()).unwrap());
        let files = CertFiles {
            cert: "/nonexistent/tenant-a/rp.crt".into(),
            key: "/nonexistent/tenant-a/rp.key".into(),
            state: Mutex::new(FilesState {
                current: identity.key,
                refused: None,
            }),
        };
        let (_closed, closed) = tokio::sync::watch::channel(false);
        let connector = Connector::new(
            "localhost".to_owned(),
            1,
            "a!b".to_owned(),
            verifier,
            provider,
            ClientIdentity::Files(Box::new(files)),
            closed,
        )
        .for_channel();
        let ClientIdentity::Files(files) = &connector.inner.identity else {
            panic!("the identity is read from files");
        };
        std::thread::scope(|s| {
            let held = s.spawn(|| {
                let _state = files.state.lock().unwrap();
                let _attempt = connector.attempt.lock().unwrap();
                panic!("a thread panics while it holds the locks");
            });
            assert!(held.join().is_err(), "the thread did not panic");
        });
        assert!(files.state.is_poisoned() && connector.attempt.is_poisoned());

        assert!(!connector.failed());
        let err = connector.clone().connect().await.map(drop).unwrap_err();
        assert!(
            err.to_string()
                .contains("is not a DNS name or an IP address"),
            "{err}"
        );
        assert!(connector.failed());
        let state = files
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            state
                .refused
                .as_deref()
                .is_some_and(|reason| reason.starts_with("read rp.crt: ")),
            "{:?}",
            state.refused
        );
    }

    /// A CA and a client certificate it issued, valid for `life` from a
    /// minute ago (or expired, for a life of zero).
    struct Material {
        ca: String,
        cert: String,
        key: String,
    }

    impl Material {
        fn new(life: Duration) -> Self {
            let now = time::OffsetDateTime::now_utc();
            let until = if life.is_zero() {
                now - time::Duration::hours(1)
            } else {
                now + time::Duration::try_from(life).unwrap()
            };
            Self::dated(now - time::Duration::hours(2), until)
        }

        /// A pair valid from an hour from now.
        fn not_yet_valid() -> Self {
            let now = time::OffsetDateTime::now_utc();
            Self::dated(
                now + time::Duration::hours(1),
                now + time::Duration::hours(2),
            )
        }

        fn dated(from: time::OffsetDateTime, until: time::OffsetDateTime) -> Self {
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca = ca_params.self_signed(&ca_key).unwrap();
            let issuer = rcgen::Issuer::new(ca_params, ca_key);
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.not_before = from;
            params.not_after = until;
            let cert = params.signed_by(&key, &issuer).unwrap();
            Material {
                ca: ca.pem(),
                cert: cert.pem(),
                key: key.serialize_pem(),
            }
        }
    }

    /// A writer the log lines of a test go to.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn renewed_files_replace_the_pair_and_an_unusable_pair_is_logged_once() {
        let log = Captured::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let dir = std::env::temp_dir().join(format!("ydentifi-renewal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("rp.crt"), dir.join("rp.key"));
        let write = |m: &Material| {
            std::fs::write(&cert, &m.cert).unwrap();
            std::fs::write(&key, &m.key).unwrap();
        };
        let first = Material::new(Duration::from_secs(3600));
        write(&first);
        let current =
            config::parse_identity(first.cert.as_bytes(), first.key.as_bytes(), &provider)
                .unwrap()
                .key;
        let files = CertFiles {
            cert: cert.clone(),
            key: key.clone(),
            state: Mutex::new(FilesState {
                current: current.clone(),
                refused: None,
            }),
        };

        // An expired pair is not used, and is logged once while it lasts.
        write(&Material::new(Duration::ZERO));
        for _ in 0..3 {
            assert!(Arc::ptr_eq(&files.current(&provider).await, &current));
        }
        let lines = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            lines.matches("certificate files not used").count(),
            1,
            "{lines}"
        );
        assert!(lines.contains("rp.crt expired at"), "{lines}");
        assert!(
            !lines.contains(&dir.display().to_string()),
            "a directory reached the log: {lines}"
        );

        // A pair not valid yet is not used either.
        write(&Material::not_yet_valid());
        assert!(Arc::ptr_eq(&files.current(&provider).await, &current));
        let lines = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(lines.contains("rp.crt is not valid until"), "{lines}");

        // A pair that does not parse is another problem, logged once more.
        std::fs::write(&cert, "not a pem").unwrap();
        assert!(Arc::ptr_eq(&files.current(&provider).await, &current));
        let lines = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            lines.matches("certificate files not used").count(),
            3,
            "{lines}"
        );

        // A valid renewed pair replaces the one in use.
        let renewed = Material::new(Duration::from_secs(7200));
        write(&renewed);
        let used = files.current(&provider).await;
        assert!(!Arc::ptr_eq(&used, &current));
        let renewed_der =
            rustls::pki_types::pem::PemObject::from_pem_slice(renewed.cert.as_bytes()).unwrap();
        let renewed_der: CertificateDer<'_> = renewed_der;
        assert_eq!(used.cert[0], renewed_der);
        assert!(files.state.lock().unwrap().refused.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_closed_connection_fails_every_operation_after_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (closer, closed) = tokio::sync::watch::channel(false);
        let (near, mut far) = tokio::io::duplex(64);
        let mut io = super::ClosableIo::new(near, closed);
        far.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        io.read_exact(&mut buf).await.unwrap();
        closer.send_replace(true);
        for _ in 0..3 {
            let err = io.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
            let err = io.write(b"y").await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
        }
    }

    /// The forms of a server ID.
    #[test]
    fn sdk_022_a_server_id_is_one_spiffe_server_segment() {
        for (uri, want) in [
            ("spiffe://example.org/server/main", true),
            ("spiffe://ydentifi.local/server/Server_1.a-b", true),
            ("SPIFFE://example.org/server/x", true),
            ("spiffe://example.org/server/x#", true),
            ("spiffe://example.org/server/", false),
            ("spiffe://example.org/server/.", false),
            ("spiffe://example.org/server/..", false),
            ("spiffe://example.org/server/a/b", false),
            ("spiffe://example.org/rp/x", false),
            ("spiffe://Example.org/server/x", false),
            ("spiffe://example.org:443/server/x", false),
            ("spiffe://user@example.org/server/x", false),
            ("spiffe://example.org/server/x?q", false),
            ("spiffe://example.org/server/x#f", false),
            ("spiffe://example.org/server/%41", false),
            ("https://example.org/server/x", false),
            ("spiffe:/", false),
            ("", false),
        ] {
            assert_eq!(is_server_id(uri), want, "{uri}");
        }
    }
}

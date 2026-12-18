//! The client's behaviour that needs no server: the configuration a client
//! is built from, the address rule, and the numbers the wire cannot hold.
//! The variables a case reads come from the case itself, never from the
//! process.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::client::{Client, ClientBuilder};
use crate::error::{Error, ErrorKind};
use crate::types::{AuthStrength, InviteRequest, IssueAuthChallengeRequest};

/// An address where nothing listens: a call there could only end
/// `Unavailable`.
const CLOSED_ADDR: &str = "localhost:1";

/// How soon a local refusal comes.
const LOCAL_REFUSAL: Duration = Duration::from_millis(100);

/// A user's opaque ID, well formed.
const USER: &str = "00000000000000000000000000000000000000000000000000000000000000ff";

/// The environment a case gives.
fn env(vars: &[(&str, &Path)]) -> impl Fn(&str) -> Option<OsString> {
    let vars: HashMap<String, OsString> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.as_os_str().to_owned()))
        .collect();
    move |name| vars.get(name).cloned()
}

/// Builds with the given variables alone.
fn build(builder: ClientBuilder, vars: &[(&str, &Path)]) -> Result<Client, Error> {
    builder.build_with(&env(vars))
}

fn want_configuration(what: &str, result: Result<Client, Error>) -> Error {
    match result {
        Ok(_) => panic!("{what}: a client was built; want Configuration"),
        Err(err) => {
            assert_eq!(err.kind(), ErrorKind::Configuration, "{what}: {err}");
            err
        }
    }
}

/// A certificate for localhost with its key, the certificate also serving
/// as the CA bundle, and another key; PEM.
struct Material {
    cert: String,
    key: String,
    other_key: String,
}

impl Material {
    fn new() -> Self {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        Material {
            cert: made.cert.pem(),
            key: made.signing_key.serialize_pem(),
            other_key: rcgen::KeyPair::generate().unwrap().serialize_pem(),
        }
    }

    /// A builder for the closed address with the material as PEM.
    fn builder(&self) -> ClientBuilder {
        Client::builder()
            .server_addr(CLOSED_ADDR)
            .cert_pem(self.cert.as_str(), self.key.as_str())
            .ca_pem(self.cert.as_str())
    }
}

/// A directory of the case's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(case: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ydentifi-{case}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, data: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, data).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A case of a builder and the variables it is built with.
type Case<'a> = (&'a str, ClientBuilder, Vec<(&'a str, &'a Path)>);

/// An address, a certificate, a key and a CA bundle are required.
/// Each missing one is refused by `build`, which returns no client and so
/// opens no connection.
#[test]
fn sdk_005_missing_required_material() {
    let m = Material::new();
    let dir = Dir::new("sdk005");
    let (cert, key, ca) = (
        dir.write("rp.crt", &m.cert),
        dir.write("rp.key", &m.key),
        dir.write("ca.pem", &m.cert),
    );
    let closed = PathBuf::from(CLOSED_ADDR);
    let cases: [Case<'_>; 7] = [
        (
            "no address, the material as settings",
            Client::builder()
                .cert_pem(m.cert.as_str(), m.key.as_str())
                .ca_pem(m.cert.as_str()),
            vec![],
        ),
        (
            "no address, the material from the environment",
            Client::builder(),
            vec![
                ("YDFI_TLS_CERT_PATH", &cert),
                ("YDFI_TLS_KEY_PATH", &key),
                ("YDFI_TLS_CA_PATH", &ca),
            ],
        ),
        (
            "no certificate, as settings",
            Client::builder()
                .server_addr(CLOSED_ADDR)
                .ca_pem(m.cert.as_str()),
            vec![],
        ),
        (
            "no certificate, from the environment",
            Client::builder(),
            vec![
                ("YDFI_SERVER_ADDR", &closed),
                ("YDFI_TLS_KEY_PATH", &key),
                ("YDFI_TLS_CA_PATH", &ca),
            ],
        ),
        (
            "no key, from the environment",
            Client::builder(),
            vec![
                ("YDFI_SERVER_ADDR", &closed),
                ("YDFI_TLS_CERT_PATH", &cert),
                ("YDFI_TLS_CA_PATH", &ca),
            ],
        ),
        (
            "no CA bundle, as settings",
            Client::builder()
                .server_addr(CLOSED_ADDR)
                .cert_pem(m.cert.as_str(), m.key.as_str()),
            vec![],
        ),
        (
            "no CA bundle, from the environment",
            Client::builder(),
            vec![
                ("YDFI_SERVER_ADDR", &closed),
                ("YDFI_TLS_CERT_PATH", &cert),
                ("YDFI_TLS_KEY_PATH", &key),
            ],
        ),
    ];
    for (what, builder, vars) in cases {
        want_configuration(what, build(builder, &vars));
    }
}

/// Half a pair is refused, as such. The settings take the
/// certificate and its key together, so half a pair is a key path or key
/// bytes left empty; in the environment, one of the two paths without the
/// other.
#[test]
fn sdk_006_half_a_pair() {
    let m = Material::new();
    let dir = Dir::new("sdk006");
    let cert = dir.write("rp.crt", &m.cert);
    let closed = PathBuf::from(CLOSED_ADDR);
    let half = [
        (
            "a certificate file without a key file",
            Client::builder()
                .server_addr(CLOSED_ADDR)
                .cert_files(&cert, "")
                .ca_pem(m.cert.as_str()),
            vec![],
            "cert_files needs both a certificate path and a key path",
        ),
        (
            "a certificate as bytes without a key",
            Client::builder()
                .server_addr(CLOSED_ADDR)
                .cert_pem(m.cert.as_str(), "")
                .ca_pem(m.cert.as_str()),
            vec![],
            "cert_pem needs both a certificate and a key",
        ),
        (
            "a certificate path without a key path in the environment",
            Client::builder().ca_pem(m.cert.as_str()),
            vec![
                ("YDFI_SERVER_ADDR", closed.as_path()),
                ("YDFI_TLS_CERT_PATH", cert.as_path()),
            ],
            "a certificate and key are required: YDFI_TLS_CERT_PATH is set without YDFI_TLS_KEY_PATH, and the two are used together",
        ),
        (
            "a key path without a certificate path in the environment",
            Client::builder().ca_pem(m.cert.as_str()),
            vec![
                ("YDFI_SERVER_ADDR", closed.as_path()),
                ("YDFI_TLS_KEY_PATH", cert.as_path()),
            ],
            "a certificate and key are required: YDFI_TLS_KEY_PATH is set without YDFI_TLS_CERT_PATH, and the two are used together",
        ),
    ];
    for (what, builder, vars, names) in half {
        let err = want_configuration(what, build(builder, &vars));
        assert!(
            err.message().starts_with(names),
            "{what}: {err}; want the half pair named"
        );
    }
}

/// The same material given twice, by file and as PEM, is refused
/// before any file is read, in either order. A setting given twice is not
/// an error: the last value given is used.
#[test]
fn sdk_007_the_same_material_twice() {
    let m = Material::new();
    let conflicts = [
        (
            "the certificate as PEM, then by file",
            m.builder()
                .cert_pem("c", "k")
                .cert_files("/nonexistent/c.pem", "/nonexistent/k.pem"),
        ),
        (
            "the certificate by file, then as PEM",
            m.builder()
                .cert_files("/nonexistent/c.pem", "/nonexistent/k.pem")
                .cert_pem("c", "k"),
        ),
        (
            "the CA as PEM, then by file",
            m.builder().ca_pem("ca").ca_file("/nonexistent/ca.pem"),
        ),
        (
            "the CA by file, then as PEM",
            m.builder().ca_file("/nonexistent/ca.pem").ca_pem("ca"),
        ),
    ];
    for (what, builder) in conflicts {
        let err = want_configuration(what, build(builder, &[]));
        assert!(
            err.message().contains("both") && !err.message().contains("nonexistent"),
            "{what}: {err}; want the conflict refused before any file is read"
        );
    }
    // Port 0 is refused, so each pair of values builds a client only when
    // the last one is used.
    let (cert, key) = (m.cert.as_str(), m.key.as_str());
    for (what, builder) in [
        (
            "server_addr, a refused address and then a valid one",
            m.builder()
                .server_addr("localhost:0")
                .server_addr(CLOSED_ADDR),
        ),
        (
            "cert_pem, a refused pair and then a valid one",
            m.builder().cert_pem("c", "k").cert_pem(cert, key),
        ),
        (
            "cert_pem, the same pair twice",
            m.builder().cert_pem(cert, key).cert_pem(cert, key),
        ),
    ] {
        build(builder, &[]).unwrap_or_else(|e| panic!("{what}: {e}; want a client"));
    }
    for (what, builder) in [
        (
            "server_addr, a valid address and then a refused one",
            m.builder()
                .server_addr(CLOSED_ADDR)
                .server_addr("localhost:0"),
        ),
        (
            "cert_pem, a valid pair and then a refused one",
            m.builder().cert_pem(cert, key).cert_pem("c", "k"),
        ),
    ] {
        want_configuration(what, build(builder, &[]));
    }
}

/// A certificate, key or CA file that cannot be used is refused by
/// `build`, which names it by its base name only, and returns at once on a
/// FIFO.
#[cfg(unix)]
#[test]
fn sdk_008_files_that_cannot_be_used() {
    use std::os::unix::fs::PermissionsExt;

    let m = Material::new();
    let dir = Dir::new("sdk008");
    let (cert, key) = (dir.write("rp.crt", &m.cert), dir.write("rp.key", &m.key));
    let tenant = dir.0.join("tenant-a");
    std::fs::create_dir(&tenant).unwrap();
    type Make = fn(&Path, &str);
    let kinds: [(&str, Make); 4] = [
        ("a path that does not exist", |_, _| {}),
        ("a directory", |path, _| std::fs::create_dir(path).unwrap()),
        ("a FIFO", |path, _| {
            let made = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .unwrap();
            assert!(made.success(), "mkfifo failed");
        }),
        ("a file without read permission", |path, data| {
            std::fs::write(path, data).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }),
    ];
    for (i, (kind, make)) in kinds.into_iter().enumerate() {
        for role in ["cert", "key", "ca"] {
            let path = tenant.join(format!("{role}-{i}.pem"));
            make(&path, &m.cert);
            if kind == "a file without read permission" {
                // The superuser reads a file whatever its permission bits,
                // unless it lacks CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH;
                // the case runs only where such a file cannot be read, and
                // says so.
                assert!(
                    std::fs::File::open(&path).is_err(),
                    "{role}: a file without read permission was read: run the tests as a user other than root, or as root without CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH"
                );
            }
            let builder = Client::builder().server_addr(CLOSED_ADDR);
            let builder = match role {
                "cert" => builder.cert_files(&path, &key).ca_pem(m.cert.as_str()),
                "key" => builder.cert_files(&cert, &path).ca_pem(m.cert.as_str()),
                _ => builder.cert_files(&cert, &key).ca_file(&path),
            };
            // A build that opened the FIFO would wait for a writer.
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(build(builder, &[]).map(drop)));
            let result = rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or_else(|_| panic!("{kind} as the {role}: build waited"));
            let what = format!("{kind} as the {role}");
            let err = match result {
                Ok(()) => panic!("{what}: a client was built"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::Configuration, "{what}: {err}");
            let base = path.file_name().unwrap().to_str().unwrap();
            assert!(
                err.message().contains(base) && !err.message().contains("tenant-a"),
                "{what}: {err}; want the file named by its base name {base} only"
            );
        }
    }
}

/// Material that does not parse is refused by `build`.
#[test]
fn sdk_009_material_that_does_not_parse() {
    let m = Material::new();
    let corrupt = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let chain = format!("{}{corrupt}", m.cert);
    let bad_bundle = format!("{corrupt}{}", m.cert);
    for (what, builder) in [
        (
            "a certificate that is not PEM",
            m.builder().cert_pem("not a pem", m.key.as_str()),
        ),
        (
            "a key that is not PEM",
            m.builder().cert_pem(m.cert.as_str(), "not a pem"),
        ),
        (
            "a key that is not the certificate's",
            m.builder().cert_pem(m.cert.as_str(), m.other_key.as_str()),
        ),
        (
            "a chain whose second certificate does not parse",
            m.builder().cert_pem(chain.as_str(), m.key.as_str()),
        ),
        (
            "a CA bundle that does not parse",
            m.builder().ca_pem(bad_bundle.as_str()),
        ),
        ("a CA bundle that is empty", m.builder().ca_pem("")),
    ] {
        want_configuration(what, build(builder, &[]));
    }
}

/// A bare host with no port, which the address rule admits, builds
/// a client whose verification name is the host. No call is made.
#[test]
fn sdk_010_a_bare_host_with_no_port() {
    let m = Material::new();
    let client =
        build(m.builder().server_addr("localhost"), &[]).expect("a client for a bare host");
    assert_eq!(client.verification_name(), "localhost");
}

/// An address that is not a bare host and port is refused.
#[test]
fn sdk_011_an_address_that_is_not_a_bare_host_and_port() {
    let m = Material::new();
    for addr in [
        "dns:///localhost:443",
        "localhost:443/x",
        "::1:443",
        "[localhost]:443",
    ] {
        want_configuration(addr, build(m.builder().server_addr(addr), &[]));
    }
}

/// An address with no host is refused, with a verification name
/// and without one.
#[test]
fn sdk_012_no_host() {
    let m = Material::new();
    for name in ["", "localhost"] {
        want_configuration(
            &format!(":443 with the verification name {name:?}"),
            build(m.builder().server_addr(":443").server_name(name), &[]),
        );
    }
}

/// The ports 1 and 65535 are accepted; 0, 65536 and abc are
/// refused, with a verification name and without one.
#[test]
fn sdk_013_the_ports_bounds() {
    let m = Material::new();
    for name in ["", "localhost"] {
        for port in ["1", "65535"] {
            let builder = m
                .builder()
                .server_addr(format!("localhost:{port}"))
                .server_name(name);
            build(builder, &[])
                .unwrap_or_else(|e| panic!("port {port}, verification name {name:?}: {e}"));
        }
        for port in ["0", "65536", "abc"] {
            let builder = m
                .builder()
                .server_addr(format!("localhost:{port}"))
                .server_name(name);
            want_configuration(
                &format!("port {port}, verification name {name:?}"),
                build(builder, &[]),
            );
        }
    }
}

/// `unix:443` names the host unix and the port 443, never a local socket:
/// the address parses to that host and port, and the client built for it
/// takes the host as its verification name.
#[test]
fn sdk_016_the_address_is_resolved_through_dns() {
    let address = crate::config::parse_address("unix:443", None).unwrap();
    assert_eq!((address.host.as_str(), address.port), ("unix", 443));
    let m = Material::new();
    let client = build(m.builder().server_addr("unix:443"), &[]).expect("a client for unix:443");
    assert_eq!(client.verification_name(), "unix");
}

/// An address given as the empty string is refused, though
/// YDFI_SERVER_ADDR names a server: an empty setting is a mistake, not a
/// request for the environment's address.
#[test]
fn sdk_017_an_empty_address_given_as_a_setting() {
    let m = Material::new();
    let closed = PathBuf::from(CLOSED_ADDR);
    let err = want_configuration(
        "an empty address",
        build(
            m.builder().server_addr(""),
            &[("YDFI_SERVER_ADDR", &closed)],
        ),
    );
    assert_eq!(err.message(), "server_addr was given an empty address");
}

/// A TTL that the 32-bit field `ttl_seconds` cannot carry, 2^32
/// seconds or more, is refused at once by each call that takes one, before
/// any request is sent: at the closed address, a request sent would end
/// `Unavailable`. A `Duration` is never below zero, and the count of
/// `bulk_create_users` and the match code are `u32`, as on the wire, so no
/// other number can be out of range.
#[tokio::test]
async fn sdk_061_a_number_the_wire_type_cannot_hold() {
    let _count: fn(&Client, u32, &str) -> crate::Streaming<String> = Client::bulk_create_users;
    let _match_code: fn(IssueAuthChallengeRequest, u32) -> IssueAuthChallengeRequest =
        IssueAuthChallengeRequest::match_code;
    let client = build(Material::new().builder(), &[]).unwrap();
    for ttl in [Duration::from_secs(1 << 32), Duration::from_secs(u64::MAX)] {
        let challenge =
            IssueAuthChallengeRequest::new(USER, "", AuthStrength::DeviceAccess).ttl(ttl);
        let invite = InviteRequest::new(USER).ttl(ttl);
        let started = Instant::now();
        let errors = [
            (
                "issue_auth_challenge",
                client.issue_auth_challenge(challenge).await.map(drop),
            ),
            (
                "issue_enrollment_invite",
                client
                    .issue_enrollment_invite(invite.clone())
                    .await
                    .map(drop),
            ),
            (
                "issue_recovery_invite",
                client.issue_recovery_invite(invite).await.map(drop),
            ),
        ];
        let took = started.elapsed();
        for (call, result) in errors {
            let err = result.expect_err(call);
            assert_eq!(
                err.kind(),
                ErrorKind::InvalidArgument,
                "{call} with {ttl:?}: {err}"
            );
            assert!(
                !err.is_status() && err.message().contains("TTL"),
                "{call} with {ttl:?}: {err}; want the local refusal"
            );
        }
        assert!(took < LOCAL_REFUSAL * 3, "the refusals took {took:?}");
    }
}

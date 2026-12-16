//! The rules of a client's configuration: the server address and the TLS
//! verification name derived from it, and the TLS material.

use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::error::Error;

/// The port of an address that names none.
const DEFAULT_PORT: u16 = 443;

/// A server address, checked and split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    /// The host, without brackets: a name, an IPv4 address, or an IPv6
    /// address with an optional zone.
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The name the server's certificate is verified against, also sent as
    /// the TLS server name.
    pub(crate) verification_name: String,
}

/// Checks a server address and derives the TLS verification name.
///
/// The address is refused when it is empty or holds any of `/ ? # @` or
/// whitespace. It is split into a host and a port in one of three shapes
/// only: `[v6]:port`, `host:port` with one colon, or a host with no colon. A
/// port is ASCII decimal digits with a value from 1 to 65535. A host that is
/// an IP address requires `server_name`, which is then the name; for any
/// other host the name is `server_name` when one is given, or else the host
/// in lower case. A `server_name` given must be a DNS name or an IP address,
/// as `valid_server_name` checks. The checks are made in this order: the
/// characters, the shape, the port, a bracketed host's IPv6 address, the
/// empty host and stray brackets, the server name an IP address requires,
/// and the form of the server name given.
pub(crate) fn parse_address(addr: &str, server_name: Option<&str>) -> Result<Address, Error> {
    let not_host_port = || {
        Error::configuration(format!(
            "the server address {addr:?} is not a host with an optional port"
        ))
    };
    if addr.is_empty() || addr.contains(['/', '?', '#', '@']) || addr.contains(char::is_whitespace)
    {
        return Err(not_host_port());
    }
    let (host, port, bracketed) = if let Some(rest) = addr.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or_else(not_host_port)?;
        let port = after.strip_prefix(':').ok_or_else(not_host_port)?;
        (inside, Some(port), true)
    } else if let Some((host, port)) = addr.split_once(':') {
        if port.contains(':') {
            return Err(not_host_port());
        }
        (host, Some(port), false)
    } else {
        (addr, None, false)
    };
    let port = match port {
        None => DEFAULT_PORT,
        Some(p) => parse_port(p).ok_or_else(|| {
            Error::configuration(format!(
                "the server address {addr:?} has the port {p:?}; a port is a number from 1 to 65535"
            ))
        })?,
    };
    if bracketed && parse_ipv6_with_zone(host).is_none() {
        return Err(Error::configuration(format!(
            "the server address {addr:?} holds {host:?} in brackets, which is not an IPv6 address"
        )));
    }
    if host.is_empty() || (!bracketed && host.contains(['[', ']'])) {
        return Err(Error::configuration(format!(
            "the server address {addr:?} names no host"
        )));
    }
    let is_ip = bracketed || host.parse::<IpAddr>().is_ok();
    let verification_name = match server_name.filter(|n| !n.is_empty()) {
        None if is_ip => {
            return Err(Error::configuration(format!(
                "the server address {addr:?} is an IP address; a server name is required (YDFI_SERVER_NAME or server_name)"
            )));
        }
        Some(name) if !valid_server_name(name) => {
            return Err(Error::configuration(format!(
                "the server name {name:?} is not a DNS name or an IP address"
            )));
        }
        Some(name) => name.to_owned(),
        None => lower_case(host),
    };
    Ok(Address {
        host: host.to_owned(),
        port,
        verification_name,
    })
}

/// Reports whether a server name given is a DNS name, an IPv4 address in
/// dotted-decimal form without leading zeros, or an IPv6 address without a
/// zone, in brackets or not. The name is checked as given.
fn valid_server_name(name: &str) -> bool {
    if let Some(inside) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        return inside.parse::<Ipv6Addr>().is_ok();
    }
    name.parse::<IpAddr>().is_ok() || is_dns_name(name)
}

/// Reports whether a name is a DNS name: labels of 1 to 63 ASCII letters,
/// digits and hyphens, none beginning or ending with a hyphen, separated by
/// dots, with one trailing dot allowed; at most 253 bytes, the trailing dot
/// included; and a last label that is neither all digits nor `0x` or `0X`
/// followed by hexadecimal digits only, so that no form of an IPv4 address
/// is taken as a name.
fn is_dns_name(name: &str) -> bool {
    if name.len() > 253 {
        return false;
    }
    let labels = name.strip_suffix('.').unwrap_or(name);
    let mut last = "";
    for label in labels.split('.') {
        let valid = (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !valid {
            return false;
        }
        last = label;
    }
    let hexadecimal = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    !(hexadecimal || last.bytes().all(|b| b.is_ascii_digit()))
}

/// A host in lower case, by the Unicode simple lowercase mapping, which maps
/// each character to one. Rust's full mapping differs from it at U+0130
/// alone, which it maps to U+0069 U+0307; the first of them is the simple
/// mapping. A character without a lowercase mapping is kept.
fn lower_case(host: &str) -> String {
    host.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// Parses an IPv6 address with an optional zone, such as `fe80::1%eth0`.
fn parse_ipv6_with_zone(s: &str) -> Option<Ipv6Addr> {
    let addr = match s.split_once('%') {
        Some((addr, zone)) if !zone.is_empty() => addr,
        Some(_) => return None,
        None => s,
    };
    addr.parse().ok()
}

/// Parses a port: ASCII decimal digits, leading zeros allowed, with a value
/// from 1 to 65535.
fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = s.trim_start_matches('0');
    if digits.len() > 5 {
        return None;
    }
    match digits.parse::<u32>().unwrap_or(0) {
        0 => None,
        n => u16::try_from(n).ok(),
    }
}

/// Reads a regular file. A path that names anything else, such as a FIFO or
/// a directory, is refused before it is opened, since the read of a FIFO
/// waits for a writer. A symbolic link is followed. An error names the file
/// by its base name only.
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let name = base_name(path);
    let meta = std::fs::metadata(path).map_err(|e| format!("read {name}: {}", os_reason(&e)))?;
    if !meta.is_file() {
        return Err(format!("read {name}: not a regular file"));
    }
    std::fs::read(path).map_err(|e| format!("read {name}: {}", os_reason(&e)))
}

/// Reads a regular file as `read_file` does, without blocking the runtime.
pub(crate) async fn read_file_async(path: &Path) -> Result<Vec<u8>, String> {
    let name = base_name(path);
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("read {name}: {}", os_reason(&e)))?;
    if !meta.is_file() {
        return Err(format!("read {name}: not a regular file"));
    }
    tokio::fs::read(path)
        .await
        .map_err(|e| format!("read {name}: {}", os_reason(&e)))
}

/// The last element of a path, after its trailing separators are removed,
/// so that no directory reaches an error or a log. The path is read as it
/// is written: `/etc/ydentifi/.` gives `.`. An empty path gives `.`, and a
/// path of separators only gives one separator.
pub(crate) fn base_name(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text.is_empty() {
        return ".".to_owned();
    }
    let trimmed = text.trim_end_matches(std::path::is_separator);
    if trimmed.is_empty() {
        return std::path::MAIN_SEPARATOR.to_string();
    }
    match trimmed.rfind(std::path::is_separator) {
        // A separator is one ASCII byte.
        Some(at) => trimmed[at + 1..].to_owned(),
        None => trimmed.to_owned(),
    }
}

/// The operating system's reason for an I/O error, without the path.
fn os_reason(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".to_owned(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
        _ => err.to_string(),
    }
}

/// A client certificate with its key, and the dates of its leaf.
#[derive(Debug)]
pub(crate) struct Identity {
    pub(crate) key: Arc<CertifiedKey>,
    pub(crate) not_before: SystemTime,
    pub(crate) not_after: SystemTime,
}

/// Parses a PEM certificate chain and its key. Every certificate of the
/// chain is parsed, because a chain the server cannot parse fails every
/// handshake, and the key must be the leaf's.
///
/// Every refusal is a fixed text: a parser's own error can carry the bytes
/// it stopped at, which in a key file are the key.
pub(crate) fn parse_identity(
    cert_pem: &[u8],
    key_pem: &[u8],
    provider: &CryptoProvider,
) -> Result<Identity, String> {
    let chain = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "parse the certificate: the file is not PEM".to_owned())?;
    if chain.is_empty() {
        return Err("parse the certificate: no certificate found".to_owned());
    }
    let mut dates = None;
    for (i, der) in chain.iter().enumerate() {
        let cert = parse_certificate(der)
            .map_err(|e| format!("parse certificate {} of the chain: {e}", i + 1))?;
        if i == 0 {
            check_leaf_key(&cert)?;
            let validity = cert.validity();
            dates = Some((
                system_time(validity.not_before.to_datetime()),
                system_time(validity.not_after.to_datetime()),
            ));
        }
    }
    let (not_before, not_after) = dates.expect("the chain is not empty");
    let key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| "parse the key: the file holds no PEM private key".to_owned())?;
    let key = CertifiedKey::from_der(chain, key_der, provider).map_err(|e| match e {
        rustls::Error::InconsistentKeys(_) => "the key is not the certificate's".to_owned(),
        _ => "parse the key: a key of a type this SDK cannot use".to_owned(),
    })?;
    Ok(Identity {
        key: Arc::new(key),
        not_before,
        not_after,
    })
}

/// Refuses a leaf whose public key is not RSA, ECDSA or Ed25519, the key
/// types a relying party's certificate may have; the TLS library would also
/// load others, such as ML-DSA.
fn check_leaf_key(leaf: &X509Certificate<'_>) -> Result<(), String> {
    use x509_parser::oid_registry::{
        OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION, OID_SIG_ED25519,
    };
    let algorithm = &leaf.public_key().algorithm.algorithm;
    if *algorithm == OID_PKCS1_RSAENCRYPTION
        || *algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
        || *algorithm == OID_SIG_ED25519
    {
        Ok(())
    } else {
        Err("parse the certificate: its public key is not RSA, ECDSA or Ed25519".to_owned())
    }
}

/// Parses one DER certificate, refusing bytes after it.
pub(crate) fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, String> {
    match X509Certificate::from_der(der) {
        Ok(([], cert)) => Ok(cert),
        Ok((rest, _)) => Err(format!("{} bytes follow the certificate", rest.len())),
        Err(_) => Err("not an X.509 certificate".to_owned()),
    }
}

/// Converts a certificate's date to the system's clock. A date the clock
/// cannot hold, as before 1601 on some systems, is clamped: one before the
/// Unix epoch to the epoch, one after it to the end of 9999, the last date a
/// certificate can carry. A certificate's validity is compared with these
/// bounds only.
pub(crate) fn system_time(t: time::OffsetDateTime) -> SystemTime {
    /// 9999-12-31T23:59:59Z.
    const LAST_DATE: u64 = 253_402_300_799;
    if t.unix_timestamp() < 0 {
        return SystemTime::UNIX_EPOCH;
    }
    crate::convert::to_system_time(t)
        .unwrap_or(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(LAST_DATE))
}

/// Returns the store of the certificates of a PEM bundle. Every CERTIFICATE
/// block must parse; blocks of other types are skipped. A bundle without a
/// certificate is refused, so that a truncated file never selects another
/// trust store.
pub(crate) fn parse_ca_bundle(bundle: &[u8]) -> Result<RootCertStore, String> {
    let certs = CertificateDer::pem_slice_iter(bundle)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "parse the CA bundle: the file is not PEM".to_owned())?;
    if certs.is_empty() {
        return Err("the CA bundle holds no certificate".to_owned());
    }
    let mut store = RootCertStore::empty();
    for der in certs {
        parse_certificate(&der).map_err(|e| format!("parse the CA bundle: {e}"))?;
        store.add(der).map_err(|_| {
            "parse the CA bundle: a certificate that cannot be a trust anchor".to_owned()
        })?;
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key as secret stores and environment variables often hold it: its
    /// line breaks written as the two characters `\n`, or as spaces.
    fn mangled_keys() -> (String, Vec<String>) {
        let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let body: String = key.lines().filter(|l| !l.starts_with("-----")).collect();
        let forms = vec![
            key.replace('\n', "\\n"),
            key.replace('\n', " "),
            key.replace('\n', ""),
            body.clone(),
        ];
        (body, forms)
    }

    #[test]
    fn a_key_file_that_is_not_pem_is_refused_without_its_contents() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["rp.example".to_owned()])
            .unwrap()
            .cert
            .pem();
        let (body, forms) = mangled_keys();
        let chunk = &body[10..40];
        for (i, form) in forms.iter().enumerate() {
            for err in [
                parse_identity(cert.as_bytes(), form.as_bytes(), &provider).unwrap_err(),
                parse_identity(form.as_bytes(), form.as_bytes(), &provider).unwrap_err(),
                parse_ca_bundle(form.as_bytes()).map(|_| ()).unwrap_err(),
            ] {
                assert!(!err.contains(chunk), "form {i} leaks the key: {err}");
                assert!(
                    !err.contains('[') && err.chars().filter(char::is_ascii_digit).count() <= 8,
                    "form {i} prints bytes: {err}"
                );
            }
        }
    }

    #[test]
    fn an_address_is_split_and_named() {
        let a = parse_address("Auth.Example.COM:0443", None).unwrap();
        assert_eq!(
            a,
            Address {
                host: "Auth.Example.COM".into(),
                port: 443,
                verification_name: "auth.example.com".into()
            }
        );
        let a = parse_address("auth.example.com", None).unwrap();
        assert_eq!(a.port, 443);
        let a = parse_address("[fe80::1%eth0]:8443", Some("auth.example.com")).unwrap();
        assert_eq!(
            (a.host.as_str(), a.port, a.verification_name.as_str()),
            ("fe80::1%eth0", 8443, "auth.example.com")
        );
        assert!(parse_address("10.0.0.5", None).is_err());
        assert_eq!(
            parse_address("127.000.0.1:443", None)
                .unwrap()
                .verification_name,
            "127.000.0.1"
        );
        assert!(parse_address("[fe80::1%]:443", Some("x")).is_err());
    }

    #[test]
    fn a_port_is_ascii_digits_from_1_to_65535() {
        for (port, want) in [
            ("1", Some(1)),
            ("65535", Some(65535)),
            ("0443", Some(443)),
            ("044300", Some(44300)),
            ("000000000443", Some(443)),
            ("0", None),
            ("00000", None),
            ("65536", None),
            ("99999999999999999999", None),
            ("+443", None),
            ("-1", None),
            ("", None),
            ("\u{664}\u{664}\u{663}", None),
        ] {
            assert_eq!(parse_port(port), want, "{port:?}");
        }
    }

    #[test]
    fn a_base_name_never_holds_a_directory() {
        for (path, want) in [
            ("/etc/ydentifi/rp.crt", "rp.crt"),
            ("rp.crt", "rp.crt"),
            ("/etc/ydentifi/..", ".."),
            ("/etc/ydentifi/", "ydentifi"),
            ("/", "/"),
            ("", "."),
            ("/etc/ydentifi/.", "."),
            ("/etc/ydentifi/rp.crt//", "rp.crt"),
            ("etc//rp.crt", "rp.crt"),
            ("./rp.crt", "rp.crt"),
            (".", "."),
        ] {
            assert_eq!(base_name(Path::new(path)), want, "{path:?}");
        }
    }

    /// The port is checked before a bracketed
    /// host's IPv6 address, and before the empty host and stray brackets.
    #[test]
    fn the_checks_of_an_address_come_in_order() {
        for addr in ["[x]:0", "a[b:0", ":0", "[]:abc"] {
            let err = parse_address(addr, Some("auth.example.com")).unwrap_err();
            assert!(err.message().contains("has the port"), "{addr}: {err}");
        }
        let err = parse_address("[x]:443", None).unwrap_err();
        assert!(err.message().contains("in brackets"), "{err}");
        let err = parse_address("a[b:443", None).unwrap_err();
        assert!(err.message().contains("names no host"), "{err}");
    }

    /// A server name given is a DNS name, an IPv4 address or an
    /// IPv6 address, checked as given, for a host that is a name and for one
    /// that is an IP address.
    #[test]
    fn a_server_name_given_is_a_dns_name_or_an_ip_address() {
        for name in [
            "Auth.Example.COM",
            "auth.example.com.",
            "0xg1",
            "127.0.0.1",
            "::1",
            "[2001:DB8::1]",
        ] {
            for addr in ["auth.example.com:443", "[::1]:443"] {
                let a = parse_address(addr, Some(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(a.verification_name, name);
            }
        }
        for name in [
            "exa mple",
            "auth_example.com",
            "127.1",
            "1.2.3.04",
            "auth.0X1F",
            "auth.example.com:443",
            "auth..example.com",
            "-auth.example.com",
            "fe80::1%eth0",
            "[auth.example.com]",
            "[::1",
            "bücher.example",
        ] {
            let err = parse_address("auth.example.com:443", Some(name)).unwrap_err();
            assert_eq!(
                err.message(),
                format!("the server name {name:?} is not a DNS name or an IP address")
            );
            assert!(parse_address("10.0.0.5:443", Some(name)).is_err(), "{name}");
        }
        let long = format!("{}.example", "a".repeat(63));
        assert!(valid_server_name(&long));
        assert!(!valid_server_name(&format!("a{long}")));
        let labels = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ];
        let longest = labels.join(".");
        assert_eq!(longest.len(), 253);
        assert!(valid_server_name(&longest));
        assert!(!valid_server_name(&format!("{longest}d")));
        assert!(!valid_server_name(&format!("{longest}.")));
    }

    /// The host is lower-cased by the simple mapping, one
    /// character for one; the name derived is not checked.
    #[test]
    fn the_host_is_lower_cased_by_the_simple_mapping() {
        for (addr, want) in [
            ("Auth.Example.COM:443", "auth.example.com"),
            ("\u{130}.example:443", "i.example"),
            ("\u{391}\u{3a3}:443", "\u{3b1}\u{3c3}"),
            ("1.\u{b2}:443", "1.\u{b2}"),
            ("auth.example.com.:443", "auth.example.com."),
        ] {
            assert_eq!(
                parse_address(addr, None).unwrap().verification_name,
                want,
                "{addr}"
            );
        }
    }

    /// A leaf whose public key is not RSA, ECDSA or
    /// Ed25519 is refused, whatever its key; an Ed25519 pair is taken.
    #[test]
    fn a_leaf_key_of_another_type_is_refused() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["rp.example".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        parse_identity(
            cert.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            &provider,
        )
        .expect("an Ed25519 pair");

        // An ECDSA leaf whose public-key OID, 1.2.840.10045.2.1, is made
        // 1.2.840.10045.2.9: a key type the leaf may not have.
        let key = rcgen::KeyPair::generate().unwrap();
        let der = rcgen::CertificateParams::new(vec!["rp.example".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .der()
            .to_vec();
        let oid = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        let at = der
            .windows(oid.len())
            .position(|w| w == oid)
            .expect("the EC public-key OID");
        let mut other = der;
        other[at + oid.len() - 1] = 0x09;
        let other = pem::encode(&pem::Pem::new("CERTIFICATE", other));
        let err = parse_identity(other.as_bytes(), key.serialize_pem().as_bytes(), &provider)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(
            err,
            "parse the certificate: its public key is not RSA, ECDSA or Ed25519"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_is_refused_at_once_and_not_opened() {
        let dir = std::env::temp_dir().join(format!("ydentifi-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("rp.crt");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo failed");
        // Opening a FIFO for reading waits for a writer: a refusal that comes
        // at once shows it was never opened.
        let refused =
            tokio::time::timeout(std::time::Duration::from_secs(2), read_file_async(&fifo)).await;
        assert_eq!(
            refused.expect("the FIFO was opened").unwrap_err(),
            "read rp.crt: not a regular file"
        );
        assert_eq!(
            read_file(&fifo).unwrap_err(),
            "read rp.crt: not a regular file"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_is_not_regular_is_refused_by_its_base_name() {
        let dir = std::env::temp_dir();
        let err = read_file(&dir).unwrap_err();
        assert_eq!(err, format!("read {}: not a regular file", base_name(&dir)));
        let err = read_file(Path::new("/nonexistent/tenant-a/rp-cert.pem")).unwrap_err();
        assert_eq!(err, "read rp-cert.pem: no such file or directory");
    }

    #[tokio::test]
    async fn a_file_read_at_a_connection_is_named_by_its_base_name() {
        let err = read_file_async(Path::new("/nonexistent/tenant-a/rp-cert.pem"))
            .await
            .unwrap_err();
        assert_eq!(err, "read rp-cert.pem: no such file or directory");
    }

    #[test]
    fn another_read_failure_keeps_the_systems_reason() {
        let file = std::env::temp_dir().join(format!("ydentifi-config-{}", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        let err = read_file(&file.join("rp.key")).unwrap_err();
        std::fs::remove_file(&file).unwrap();
        assert!(err.starts_with("read rp.key: "), "{err}");
        assert!(!err.contains("no such file"), "{err}");
    }

    #[test]
    fn a_key_of_a_type_the_sdk_cannot_use_is_refused() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["rp.example".to_owned()])
            .unwrap()
            .cert
            .pem();
        // The base64 of "not a key": a PEM private key that no provider loads.
        let key = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n";
        let err = parse_identity(cert.as_bytes(), key.as_bytes(), &provider)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err, "parse the key: a key of a type this SDK cannot use");
    }

    #[test]
    fn a_certificate_is_one_der_value_and_nothing_after_it() {
        let der = rcgen::generate_simple_self_signed(vec!["rp.example".to_owned()])
            .unwrap()
            .cert
            .der()
            .to_vec();
        assert!(parse_certificate(&der).is_ok());
        let longer = [der.as_slice(), &[0, 0]].concat();
        assert_eq!(
            parse_certificate(&longer).map(|_| ()).unwrap_err(),
            "2 bytes follow the certificate"
        );
        assert_eq!(
            parse_certificate(b"not a certificate")
                .map(|_| ())
                .unwrap_err(),
            "not an X.509 certificate"
        );
        let bundle = pem::encode(&pem::Pem::new("CERTIFICATE", longer));
        let err = parse_ca_bundle(bundle.as_bytes()).map(|_| ()).unwrap_err();
        assert_eq!(err, "parse the CA bundle: 2 bytes follow the certificate");
    }

    /// A certificate that parses but names one signature algorithm inside
    /// its signed part and another outside it cannot be a trust anchor: the
    /// two must agree (RFC 5280, section 4.1.1.2).
    #[test]
    fn a_certificate_that_cannot_be_a_trust_anchor_is_refused() {
        /// ecdsa-with-SHA256 (1.2.840.10045.4.3.2), as DER writes the OID.
        const ECDSA_SHA256: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let mut der = rcgen::generate_simple_self_signed(vec!["rp.example".to_owned()])
            .unwrap()
            .cert
            .der()
            .to_vec();
        let at = der
            .windows(ECDSA_SHA256.len())
            .position(|w| w == ECDSA_SHA256)
            .expect("the certificate is signed with ecdsa-with-SHA256");
        // The first of the two names is the signed part's; it becomes
        // ecdsa-with-SHA384 (1.2.840.10045.4.3.3).
        der[at + ECDSA_SHA256.len() - 1] = 0x03;
        assert!(parse_certificate(&der).is_ok());
        let bundle = pem::encode(&pem::Pem::new("CERTIFICATE", der));
        let err = parse_ca_bundle(bundle.as_bytes()).map(|_| ()).unwrap_err();
        assert_eq!(
            err,
            "parse the CA bundle: a certificate that cannot be a trust anchor"
        );
    }

    #[test]
    fn a_time_before_1970_is_the_epoch() {
        let before = time::OffsetDateTime::from_unix_timestamp(-5).unwrap();
        assert_eq!(system_time(before), SystemTime::UNIX_EPOCH);
    }
}

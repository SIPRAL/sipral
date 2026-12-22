// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Which servers a TLS connection trusts, and which certificate this end presents.
//!
//! The four choices are the bindings' (`docs/22-tls.md`): the platform's trust store; a private
//! authority beside it; that authority alone; one certificate pinned by the SHA-256 fingerprint of
//! its DER. Nothing here turns checking off.

#[cfg(any(target_os = "ios", all(test, target_vendor = "apple")))]
mod apple;

use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sipral_core::domain_certificate::{
    DomainIdentity, DomainRules, domain_identity_in_chain, issued_by,
};
use sipral_core::endpoint::TransportErrorKind;
use sipral_core::pin::CertificatePin;

use crate::failure::{Failure, TlsFailure};

#[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
compile_error!("sipral-net needs a cryptography provider: the `ring` feature or `aws-lc-rs`");

/// The cryptography every connection is set up with: aws-lc-rs when that feature is on, with
/// its hybrid post-quantum key exchange offered first, and ring otherwise.
#[cfg(feature = "aws-lc-rs")]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The cryptography every connection is set up with: aws-lc-rs when that feature is on, with
/// its hybrid post-quantum key exchange offered first, and ring otherwise.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "rustls marks ring's provider deprecated for its lack of post-quantum key \
                  exchange; it is the provider that builds without CMake, and `aws-lc-rs` is the \
                  feature that has that key exchange"
    )]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

/// Which servers a TLS connection trusts.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub enum Trust {
    /// The authorities in the platform's trust store: the keychain's on macOS, the system
    /// store on Windows, the system's certificate directory on Android, whatever the Security
    /// framework trusts on iOS, the system's CA bundle elsewhere, `SSL_CERT_FILE` when it names
    /// one.
    #[default]
    Platform,
    /// The platform's anchors and these authorities beside them.
    PlatformAnd(Vec<CertificateDer<'static>>),
    /// These authorities alone; the platform's are not consulted.
    Only(Vec<CertificateDer<'static>>),
    /// One certificate, by the SHA-256 fingerprint of its DER. Chain, name and dates are not
    /// checked; the handshake signature is.
    Pinned(CertificatePin),
}

/// Why a list of authorities could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustError {
    /// The text holds no PEM certificate.
    NoCertificate,
    /// A PEM block could not be read.
    Unreadable(String),
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoCertificate => f.write_str("the authority holds no PEM certificate"),
            Self::Unreadable(ref why) => write!(f, "the authority cannot be read: {why}"),
        }
    }
}

impl std::error::Error for TrustError {}

impl Trust {
    /// Every certificate in a PEM text, for [`Trust::PlatformAnd`] or [`Trust::Only`].
    ///
    /// # Errors
    /// [`TrustError`] when a block cannot be read or there is none.
    pub fn authorities_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TrustError> {
        let mut out = Vec::new();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            out.push(certificate.map_err(|error| TrustError::Unreadable(error.to_string()))?);
        }
        if out.is_empty() {
            return Err(TrustError::NoCertificate);
        }
        Ok(out)
    }
}

/// A client certificate this end presents when a server asks for one (RFC 5246 §7.4.6,
/// RFC 8446 §4.4.2), from PEM.
///
/// Read again before every connection, as every binding does: a key that does not load or does
/// not match the certificate is [`TlsFailure::ClientKeyUnavailable`], a certificate out of its
/// dates [`TlsFailure::ClientCertificateExpired`], and neither reaches the server.
#[derive(Clone)]
pub struct ClientCertificate {
    chain: Vec<u8>,
    key: Arc<[u8]>,
}

impl fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the key stays out of every log
        f.debug_struct("ClientCertificate")
            .field("chain_bytes", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Why a client certificate was refused before a connection was tried.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientCertificateError {
    /// The PEM text is empty.
    Empty,
}

impl fmt::Display for ClientCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a client certificate needs its chain and its key")
    }
}

impl std::error::Error for ClientCertificateError {}

impl ClientCertificate {
    /// The certificate, leaf first, then any intermediates the server needs, and its private key
    /// (PKCS #8, SEC 1 or PKCS #1), both as PEM.
    ///
    /// # Errors
    /// [`ClientCertificateError::Empty`] when either is empty; what is in them is read at each
    /// connection.
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, ClientCertificateError> {
        if chain.is_empty() || key.is_empty() {
            return Err(ClientCertificateError::Empty);
        }
        Ok(Self {
            chain: chain.to_vec(),
            key: Arc::from(key),
        })
    }

    /// The key and chain, checked, for one connection.
    fn certified(&self, provider: &CryptoProvider, now: u64) -> Result<CertifiedKey, Failure> {
        let unavailable = |why: String| {
            Failure::new(
                TransportErrorKind::Other,
                TlsFailure::ClientKeyUnavailable,
                &format!("the client certificate's key cannot be used: {why}"),
            )
        };
        let chain = CertificateDer::pem_slice_iter(&self.chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| unavailable(error.to_string()))?;
        let Some(leaf) = chain.first() else {
            return Err(unavailable("the chain holds no PEM certificate".to_owned()));
        };
        let key = PrivateKeyDer::from_pem_slice(&self.key)
            .map_err(|error| unavailable(error.to_string()))?;
        let certified = CertifiedKey::from_der(chain.clone(), key, provider)
            .map_err(|error| unavailable(error.to_string()))?;
        // the dates, as a pin reads them: any certificate matches its own pin
        if let Ok(dated) = CertificatePin::of(leaf.as_ref()).check(leaf.as_ref(), now)
            && (dated.expired || dated.not_yet_valid)
        {
            return Err(Failure::new(
                TransportErrorKind::Other,
                TlsFailure::ClientCertificateExpired,
                if dated.expired {
                    "the client certificate has expired"
                } else {
                    "the client certificate is not valid yet"
                },
            ));
        }
        Ok(certified)
    }
}

/// The seconds since the epoch, as a certificate's dates are read.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A client configuration for one connection, and what it learns during the handshake.
pub(crate) struct Prepared {
    pub(crate) config: Arc<ClientConfig>,
    /// Set when the server's CertificateRequest arrived.
    pub(crate) asked: Arc<AtomicBool>,
    /// Whether this end has a certificate to present.
    pub(crate) presented: bool,
}

/// The platform's trust store, read the first time a connection of one network needs it, and
/// kept for the network's life.
#[derive(Debug, Default)]
pub(crate) struct PlatformRoots(OnceLock<Vec<CertificateDer<'static>>>);

impl PlatformRoots {
    /// The authorities the platform's store holds. One the store cannot hand over whole is left
    /// out, as the platform's own clients leave it out.
    fn get(&self) -> &[CertificateDer<'static>] {
        self.0.get_or_init(platform_authorities)
    }
}

/// The keychain's roots on macOS, the system store on Windows, the CA bundle elsewhere.
#[cfg(not(target_os = "android"))]
fn platform_authorities() -> Vec<CertificateDer<'static>> {
    rustls_native_certs::load_native_certs().certs
}

/// Android's: one file per authority, PEM after a text dump of it, those of the updatable
/// Conscrypt module (Android 14 and later) in place of the system image's when it has them.
/// One the user turned off in Settings is still read: that list is the system's alone to see.
#[cfg(target_os = "android")]
fn platform_authorities() -> Vec<CertificateDer<'static>> {
    let updatable = authorities_in(std::path::Path::new("/apex/com.android.conscrypt/cacerts"));
    if updatable.is_empty() {
        authorities_in(std::path::Path::new("/system/etc/security/cacerts"))
    } else {
        updatable
    }
}

/// Every certificate the files in `directory` hold, each read as PEM after whatever text comes
/// before it; a file that cannot be read, or holds none, adds nothing.
#[cfg(any(target_os = "android", test))]
fn authorities_in(directory: &std::path::Path) -> Vec<CertificateDer<'static>> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if let Ok(text) = std::fs::read(entry.path()) {
            out.extend(CertificateDer::pem_slice_iter(&text).filter_map(Result::ok));
        }
    }
    out
}

/// The configuration for one connection: `pin` (an account's) wins over `trust`, and a chain
/// that `trust` vouches for has its name read by `rules`, or as HTTPS reads a host's for a
/// server that is not a SIP server (`None`).
pub(crate) fn prepare(
    trust: &Trust,
    pin: Option<&CertificatePin>,
    client: Option<&ClientCertificate>,
    platform: &PlatformRoots,
    rules: Option<DomainRules>,
) -> Result<Prepared, Failure> {
    let provider = provider();
    let refused = |why: &str| {
        Failure::new(
            TransportErrorKind::Other,
            TlsFailure::HandshakeRefused,
            &format!("TLS could not be set up: {why}"),
        )
    };
    let verifier: Arc<dyn ServerCertVerifier> = match (pin.copied(), trust) {
        (Some(pin), _) | (None, &Trust::Pinned(pin)) => Arc::new(PinnedServer {
            pin,
            provider: Arc::clone(&provider),
        }),
        (None, Trust::Platform | Trust::PlatformAnd(_) | Trust::Only(_)) => {
            chain_verifier(trust, platform, &provider, rules)?
        }
    };
    let key = match client {
        Some(client) => Some(Arc::new(client.certified(&provider, unix_now())?)),
        None => None,
    };
    let asked = Arc::new(AtomicBool::new(false));
    let presented = key.is_some();
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| refused(&error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(Presenter {
            key,
            asked: Arc::clone(&asked),
        }));
    Ok(Prepared {
        config: Arc::new(config),
        asked,
        presented,
    })
}

/// What checks a chain `trust` vouches for: rustls's `webpki` against its authorities, the
/// platform's as its store hands them over; on iOS, whose store no application can read, the
/// Security framework's own evaluation wherever the platform's authorities are trusted.
fn chain_verifier(
    trust: &Trust,
    platform: &PlatformRoots,
    provider: &Arc<CryptoProvider>,
    rules: Option<DomainRules>,
) -> Result<Arc<dyn ServerCertVerifier>, Failure> {
    #[cfg(target_os = "ios")]
    if let Some(server) = apple::PlatformServer::of(trust, rules, provider) {
        return Ok(Arc::new(server?));
    }
    let refused = |why: &str| {
        Failure::new(
            TransportErrorKind::Other,
            TlsFailure::HandshakeRefused,
            &format!("TLS could not be set up: {why}"),
        )
    };
    let mut store = RootCertStore::empty();
    let mut anchors = Vec::new();
    if matches!(trust, Trust::Platform | Trust::PlatformAnd(_)) {
        store.add_parsable_certificates(platform.get().iter().cloned());
        anchors.extend(platform.get().iter().cloned());
    }
    if let Trust::PlatformAnd(roots) | Trust::Only(roots) = trust {
        for root in roots {
            store
                .add(root.clone())
                .map_err(|error| refused(&format!("an authority was refused: {error}")))?;
            anchors.push(root.clone());
        }
    }
    if store.is_empty() {
        return Err(Failure::new(
            TransportErrorKind::Other,
            TlsFailure::Untrusted,
            "TLS not tried: the platform's trust store holds no authority this library can read; \
             trust a private authority or pin the server's certificate",
        ));
    }
    let chain = WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(provider))
        .build()
        .map_err(|error| refused(&error.to_string()))?;
    Ok(match rules {
        Some(rules) => Arc::new(SipDomainServer {
            chain,
            anchors: anchors.into(),
            rules,
        }),
        None => chain,
    })
}

/// Presents this end's certificate, if it has one, and notes that the server asked.
#[derive(Debug)]
struct Presenter {
    key: Option<Arc<CertifiedKey>>,
    asked: Arc<AtomicBool>,
}

impl ResolvesClientCert for Presenter {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.asked.store(true, Ordering::Release);
        self.key.clone()
    }

    fn has_certs(&self) -> bool {
        self.key.is_some()
    }
}

/// The platform's verifier, with the server's name read as RFC 5922 reads a SIP server's
/// ([`DomainRules`]).
///
/// rustls checks the chain, the dates and revocation before the name, so a refusal for the name
/// alone means everything else held: that is when a `sip:` URI naming the domain is still
/// accepted, if every name constraint of the authorities above it allows it: those the server
/// sent and the trusted one the chain ends at. Under [`DomainRules::Rfc5922`] a name the HTTPS rules matched is refused unless RFC
/// 5922 reads it too, a wildcard above all.
#[derive(Debug)]
struct SipDomainServer {
    chain: Arc<WebPkiServerVerifier>,
    /// Every authority the chain may end at, as their certificates: the one it does end at is
    /// never among those the server sends.
    anchors: Arc<[CertificateDer<'static>]>,
    rules: DomainRules,
}

impl ServerCertVerifier for SipDomainServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let platform = self.chain.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let matched = match platform {
            Ok(_) => true,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => false,
            Err(_) => return platform,
        };
        let domain = match *server_name {
            ServerName::DnsName(ref name) => name.as_ref().to_owned(),
            ServerName::IpAddress(address) => IpAddr::from(address).to_string(),
            _ => return platform,
        };
        // every certificate the server sent above its own, and every trusted authority that could
        // have signed one of them: the path webpki built is among them, its anchor included,
        // whose name constraints webpki holds a dNSName to and never a URI. One more constrained
        // authority can only refuse a sip: URI, never accept one
        let sent: Vec<&[u8]> = intermediates.iter().map(AsRef::as_ref).collect();
        let above = |authority: &&CertificateDer<'static>| {
            issued_by(end_entity.as_ref(), authority)
                || sent
                    .iter()
                    .any(|certificate| issued_by(certificate, authority))
        };
        let anchors = self.anchors.iter().filter(above).map(AsRef::as_ref);
        let identity = domain_identity_in_chain(
            end_entity.as_ref(),
            sent.iter().copied().chain(anchors),
            &domain,
        )
        .unwrap_or(DomainIdentity::Unnamed);
        if identity.accepted(self.rules, matched) {
            Ok(ServerCertVerified::assertion())
        } else if matched {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName,
            ))
        } else {
            platform
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.chain.supported_verify_schemes()
    }
}

/// A verifier trusting one certificate by its fingerprint ([`CertificatePin`]).
///
/// The fingerprint replaces chain, anchors and host name, and a matching expired certificate is
/// accepted (`docs/22-tls.md`, "A PBX's own certificate, pinned"). The handshake signature is
/// still verified, proving the server holds the key.
#[derive(Debug)]
struct PinnedServer {
    pin: CertificatePin,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.pin
            .check(end_entity.as_ref(), now.as_secs())
            .map(|_| ServerCertVerified::assertion())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientCertificate, PlatformRoots, Prepared, Trust, TrustError, prepare};
    use crate::{Failure, TlsFailure};
    use sipral_core::domain_certificate::DomainRules;
    use sipral_core::pin::CertificatePin;

    /// Prepared with a pin, so that no test reads the platform's store.
    fn presenting(client: &ClientCertificate) -> Result<Prepared, Failure> {
        let pinned = Trust::Pinned(CertificatePin::from_sha256([7; 32]));
        prepare(
            &pinned,
            None,
            Some(client),
            &PlatformRoots::default(),
            Some(DomainRules::Platform),
        )
    }

    #[test]
    fn android_reads_one_authority_per_file_after_its_text_dump() {
        let directory = std::env::temp_dir().join(format!("sipral-cacerts-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let authority = rcgen::generate_simple_self_signed(vec!["ca.test".to_owned()]).unwrap();
        // as the system image lays one out: `openssl x509 -text` before the PEM
        let dumped = format!(
            "Certificate:\n    Data:\n        Version: 3 (0x2)\n{}",
            authority.cert.pem()
        );
        std::fs::write(directory.join("1a2b3c4d.0"), dumped).unwrap();
        std::fs::write(directory.join("5e6f7a8b.0"), "not a certificate").unwrap();
        let read = super::authorities_in(&directory);
        std::fs::remove_dir_all(&directory).unwrap();
        assert_eq!(read, vec![authority.cert.der().clone()]);
        assert!(
            super::authorities_in(&directory).is_empty(),
            "a directory that is not there adds nothing"
        );
    }

    #[test]
    fn an_authority_without_a_certificate_is_refused_before_any_connection() {
        assert_eq!(
            Trust::authorities_from_pem(b"not a certificate").unwrap_err(),
            TrustError::NoCertificate
        );
    }

    #[test]
    fn a_client_key_that_is_not_the_certificates_is_never_offered() {
        let one = rcgen::generate_simple_self_signed(vec!["one.test".to_owned()]).unwrap();
        let two = rcgen::generate_simple_self_signed(vec!["two.test".to_owned()]).unwrap();
        let mismatched = ClientCertificate::from_pem(
            one.cert.pem().as_bytes(),
            two.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let refused = presenting(&mismatched)
            .err()
            .expect("a mismatched key is refused");
        assert_eq!(refused.tls, TlsFailure::ClientKeyUnavailable);

        let matched = ClientCertificate::from_pem(
            one.cert.pem().as_bytes(),
            one.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let prepared = presenting(&matched).unwrap();
        assert!(prepared.presented);
    }

    #[test]
    fn an_expired_client_certificate_is_never_offered() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client.test".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 2);
        let certificate = params.self_signed(&key).unwrap();
        let expired = ClientCertificate::from_pem(
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let refused = presenting(&expired)
            .err()
            .expect("an expired certificate is refused");
        assert_eq!(refused.tls, TlsFailure::ClientCertificateExpired);
    }

    /// A root, an intermediate it signs that may name `permitted` alone, and a leaf the
    /// intermediate signs naming `names`, for server authentication.
    fn constrained_chain(
        permitted: rcgen::GeneralSubtree,
        names: Vec<rcgen::SanType>,
    ) -> [rustls::pki_types::CertificateDer<'static>; 3] {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose, NameConstraints,
        };
        let authority = |constraints: Option<NameConstraints>| {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params.name_constraints = constraints;
            params
        };
        let root_key = KeyPair::generate().unwrap();
        let root_params = authority(None);
        let root = root_params.self_signed(&root_key).unwrap();
        let middle_key = KeyPair::generate().unwrap();
        let middle_params = authority(Some(NameConstraints {
            permitted_subtrees: vec![permitted],
            excluded_subtrees: Vec::new(),
        }));
        let middle = middle_params
            .signed_by(&middle_key, &Issuer::from_params(&root_params, &root_key))
            .unwrap();
        let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf.subject_alt_names = names;
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = leaf
            .signed_by(
                &KeyPair::generate().unwrap(),
                &Issuer::from_params(&middle_params, &middle_key),
            )
            .unwrap();
        [root.der().clone(), middle.der().clone(), leaf.der().clone()]
    }

    #[test]
    fn a_sip_uri_an_intermediate_may_not_name_is_refused_under_either_rules() {
        use rcgen::{GeneralSubtree, SanType};
        use rustls::pki_types::{ServerName, UnixTime};
        use rustls::{CertificateError, Error};

        let provider = super::provider();
        let checked = |chain: &[rustls::pki_types::CertificateDer<'static>; 3],
                       rules: DomainRules,
                       name: &str| {
            let [root, middle, leaf] = chain;
            let trust = Trust::Only(vec![root.clone()]);
            super::chain_verifier(&trust, &PlatformRoots::default(), &provider, Some(rules))
                .unwrap()
                .verify_server_cert(
                    leaf,
                    core::slice::from_ref(middle),
                    &ServerName::try_from(name.to_owned()).unwrap(),
                    &[],
                    UnixTime::now(),
                )
                .map(|_| ())
        };
        let sip = |uri: &str| SanType::URI(uri.try_into().unwrap());
        let dns = |name: &str| SanType::DnsName(name.try_into().unwrap());
        let corp = || GeneralSubtree::DnsName("corp.test".to_owned());
        // the chain held, so the refusal is for the name alone
        let refused_for_the_name = |result: &Result<(), Error>| {
            matches!(
                *result,
                Err(Error::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                ))
            )
        };

        // the intermediate may name corp.test and the names under it, and nothing else
        let outside = constrained_chain(corp(), vec![sip("sip:victim.test"), dns("pbx.corp.test")]);
        for rules in [DomainRules::Platform, DomainRules::Rfc5922] {
            let refused = checked(&outside, rules, "victim.test");
            assert!(
                refused_for_the_name(&refused),
                "{rules:?}: a sip: URI got past the dNSName constraint of the authority above it: \
                 {refused:?}"
            );
        }

        let inside = constrained_chain(corp(), vec![sip("sip:corp.test")]);
        for rules in [DomainRules::Platform, DomainRules::Rfc5922] {
            assert_eq!(
                checked(&inside, rules, "corp.test"),
                Ok(()),
                "{rules:?}: a sip: URI inside the constraint names the domain"
            );
        }

        let addressed = constrained_chain(
            GeneralSubtree::IpAddress(rcgen::CidrSubnet::from_v4_prefix([10, 0, 0, 0], 8)),
            vec![
                sip("sip:192.0.2.10"),
                SanType::IpAddress([10, 0, 0, 1].into()),
            ],
        );
        let refused = checked(&addressed, DomainRules::Platform, "192.0.2.10");
        assert!(
            refused_for_the_name(&refused),
            "an address outside the iPAddress constraint: {refused:?}"
        );
    }
}

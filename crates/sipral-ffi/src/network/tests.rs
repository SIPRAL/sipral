// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The networking component end to end through the C ABI, against servers on loopback: a name
//! server that knows the SIP domain only by its SRV record, a SIP server over TLS with a
//! throwaway authority that registers, answers, holds and hangs up, and a far end for the RTP.
//! The test opens no socket of its own toward the stack: the component does all of it.

use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, SRV};
use hickory_proto::rr::{Name, RData, Record as DnsRecord, RecordType as DnsType};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sipral_core::pin::CertificatePin;

use super::{
    SipralNetworkConfig, sipral_network_locate, sipral_network_media_attach,
    sipral_network_media_capture, sipral_network_media_close, sipral_network_media_open,
    sipral_network_run, sipral_network_start, sipral_network_stop,
};
use crate::account::tests::account_config;
use crate::account::{
    sipral_account_add, sipral_account_register, sipral_account_registration_state,
};
use crate::call::tests::call_config;
use crate::call::{sipral_call_hangup, sipral_call_hold, sipral_call_place, sipral_call_resume};
use crate::error::last_error_text;
use crate::event::{SipralEvent, SipralEventKind, SipralRegistrationState};
use crate::handle::{SIPRAL_HANDLE_NONE, SipralHandle};
use crate::media::{
    SIPRAL_ADDRESS_BYTES, SipralMediaInfo, SipralPlayback, sipral_call_media, sipral_media_info,
    sipral_media_playback,
};
use crate::message::sipral_account_message;
use crate::stack::tests::{Observed, config, create, record};
use crate::stack::{SipralTransport, sipral_stack_destroy, with_stack};
use crate::status::SipralStatus;

#[cfg(feature = "video")]
mod video;

/// The SIP domain, which has no address of its own: only an SRV record.
const DOMAIN: &str = "example.test";

/// A throwaway authority, and the server certificate it signs for the domain.
struct Pki {
    pem: String,
    chain: Vec<CertificateDer<'static>>,
    key: KeyPair,
}

fn pki() -> Pki {
    pki_for(DOMAIN)
}

/// The same for a server named `name`.
fn pki_for(name: &str) -> Pki {
    let authority_key = KeyPair::generate().unwrap();
    let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    authority
        .distinguished_name
        .push(DnType::CommonName, "Sipral test authority");
    authority.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let pem = authority.self_signed(&authority_key).unwrap().pem();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .signed_by(&key, &Issuer::from_params(&authority, &authority_key))
        .unwrap();
    Pki {
        pem,
        chain: vec![leaf.der().clone()],
        key,
    }
}

/// One SIP message off a stream: its head, its body, and how many bytes it took. Keep-alive
/// line breaks before it are taken too.
fn framed(buffer: &[u8]) -> Option<(String, String, usize)> {
    let skipped = buffer
        .iter()
        .take_while(|byte| **byte == b'\r' || **byte == b'\n')
        .count();
    let rest = &buffer[skipped..];
    let end = rest.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&rest[..end]).into_owned();
    let length = head
        .split("\r\n")
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.trim().to_ascii_lowercase();
            (name == "content-length" || name == "l").then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let total = end + 4 + length;
    if rest.len() < total {
        return None;
    }
    let body = String::from_utf8_lossy(&rest[end + 4..total]).into_owned();
    Some((head, body, skipped + total))
}

/// The header lines of `head` with one of `names`, compact forms included.
fn lines<'a>(head: &'a str, names: &[&str]) -> Vec<&'a str> {
    head.split("\r\n")
        .skip(1)
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| names.contains(&name.trim().to_ascii_lowercase().as_str()))
        })
        .collect()
}

/// Where an offer's audio goes: its `c=` address at its `m=audio` port.
fn offered(body: &str) -> Option<SocketAddr> {
    let address = body
        .lines()
        .find_map(|line| line.strip_prefix("c=IN IP4 "))?
        .trim();
    let port = body
        .lines()
        .find_map(|line| line.strip_prefix("m=audio "))?
        .split(' ')
        .next()?;
    format!("{address}:{port}").parse().ok()
}

/// The answer of a SIP server to one request, or nothing for an ACK.
fn answer(
    head: &str,
    body: &str,
    own: SocketAddr,
    rtp: SocketAddr,
    version: usize,
) -> Option<String> {
    let method = head.split(' ').next()?;
    if method == "ACK" || head.starts_with("SIP/2.0") {
        return None;
    }
    let mut response = String::from("SIP/2.0 200 OK\r\n");
    for line in lines(head, &["via", "v", "from", "f", "call-id", "i", "cseq"]) {
        response.push_str(line);
        response.push_str("\r\n");
    }
    for line in lines(head, &["to", "t"]) {
        response.push_str(line);
        if !line.contains(";tag=") {
            response.push_str(";tag=uas");
        }
        response.push_str("\r\n");
    }
    let mut sdp = String::new();
    match method {
        "REGISTER" => {
            for line in lines(head, &["contact", "m"]) {
                response.push_str(line);
                response.push_str(";expires=300\r\n");
            }
            response.push_str("Expires: 300\r\n");
        }
        "INVITE" => {
            let _ = write!(response, "Contact: <sip:echo@{own};transport=tls>\r\n");
            response.push_str("Content-Type: application/sdp\r\n");
            let direction = if body.contains("a=sendonly") {
                "recvonly"
            } else {
                "sendrecv"
            };
            sdp = format!(
                "v=0\r\no=- 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                 m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na={direction}\r\n",
                rtp.port()
            );
        }
        _ => {}
    }
    let _ = write!(response, "Content-Length: {}\r\n\r\n{sdp}", sdp.len());
    Some(response)
}

/// What the SIP server was sent: each request's method and body.
type Heard = Arc<Mutex<Vec<(String, String)>>>;

/// The test servers' cryptography: ring, which every build has, whichever provider the
/// component itself was built with.
#[expect(
    deprecated,
    reason = "ring's provider, kept for test servers that need no CMake to build"
)]
fn ring() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// A SIP server over TLS on loopback, answering 200 to everything but an ACK, and telling the
/// far end where each offer wants its audio.
fn sip_server(pki: Pki, rtp: SocketAddr, offers: Sender<SocketAddr>) -> (SocketAddr, Heard) {
    let provider = Arc::new(ring());
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                pki.chain,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key.serialize_der())),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let own = listener.local_addr().unwrap();
    let heard: Heard = Arc::default();
    let noted = Arc::clone(&heard);
    thread::spawn(move || {
        // each connection on a thread of its own: accounts at this address may hold several
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { continue };
            let stream = StreamOwned::new(ServerConnection::new(Arc::clone(&config)).unwrap(), tcp);
            let noted = Arc::clone(&noted);
            let offers = offers.clone();
            thread::spawn(move || serve_sip(stream, own, rtp, &offers, &noted));
        }
    });
    (own, heard)
}

/// One connection to [`sip_server`], served until it closes.
fn serve_sip(
    mut stream: StreamOwned<ServerConnection, std::net::TcpStream>,
    own: SocketAddr,
    rtp: SocketAddr,
    offers: &Sender<SocketAddr>,
    noted: &Heard,
) {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 8192];
    let mut invites = 0;
    while let Ok(read) = stream.read(&mut chunk) {
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        while let Some((head, body, taken)) = framed(&buffer) {
            buffer.drain(..taken);
            let method = head.split(' ').next().unwrap_or_default().to_owned();
            if method == "INVITE" {
                invites += 1;
                if let Some(target) = offered(&body) {
                    let _ = offers.send(target);
                }
            }
            noted.lock().unwrap().push((method, body.clone()));
            if let Some(response) = answer(&head, &body, own, rtp, invites) {
                if stream.write_all(response.as_bytes()).is_err() {
                    return;
                }
                let _ = stream.flush();
            }
        }
    }
}

/// The far end of the call's audio: PCMU every 20 ms to wherever the last offer said, and a
/// count of what came back.
fn far_end() -> (SocketAddr, Sender<SocketAddr>, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let (offers, wanted): (Sender<SocketAddr>, Receiver<SocketAddr>) = channel();
    let received = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&received);
    thread::spawn(move || {
        let mut target = None;
        let mut sequence: u16 = 0;
        let mut timestamp: u32 = 0;
        let mut buffer = [0_u8; 2048];
        loop {
            while let Ok(next) = wanted.try_recv() {
                target = Some(next);
            }
            if let Ok((read, _)) = socket.recv_from(&mut buffer)
                && read >= 12
                && buffer[0] >> 6 == 2
                && buffer[1].trailing_zeros() >= 7
            {
                counted.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(target) = target {
                let mut packet = vec![0x80, 0x00];
                packet.extend_from_slice(&sequence.to_be_bytes());
                packet.extend_from_slice(&timestamp.to_be_bytes());
                packet.extend_from_slice(&0x5150_5150_u32.to_be_bytes());
                packet.extend(std::iter::repeat_n(0xFF_u8, 160));
                if socket.send_to(&packet, target).is_err() {
                    return;
                }
                sequence = sequence.wrapping_add(1);
                timestamp = timestamp.wrapping_add(160);
            }
        }
    });
    (address, offers, received)
}

/// A name server on loopback that knows the domain by its SRV record alone, pointing at the
/// SIP server's port on a host it knows by its A record.
fn name_server(sip: SocketAddr) -> SocketAddr {
    name_server_for(sip, &[DOMAIN])
}

/// The same for every one of `domains`, all of them served at `sip`: one PBX that hosts a SIP
/// domain for each tenant.
fn name_server_for(sip: SocketAddr, domains: &[&str]) -> SocketAddr {
    let mut table: HashMap<(String, DnsType), RData> = HashMap::new();
    for domain in domains {
        table.insert(
            (format!("_sips._tcp.{domain}"), DnsType::SRV),
            RData::SRV(SRV::new(
                10,
                0,
                sip.port(),
                Name::from_ascii(format!("pbx.{domain}.")).unwrap(),
            )),
        );
        table.insert(
            (format!("pbx.{domain}"), DnsType::A),
            RData::A(A(Ipv4Addr::LOCALHOST)),
        );
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        while let Ok((read, from)) = socket.recv_from(&mut buffer) {
            let Ok(request) = Message::from_vec(&buffer[..read]) else {
                continue;
            };
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.metadata.authoritative = true;
            response.metadata.recursion_desired = request.metadata.recursion_desired;
            for query in &request.queries {
                response.add_query(query.clone());
                let name = query.name().to_utf8().trim_end_matches('.').to_lowercase();
                match table.get(&(name.clone(), query.query_type())) {
                    Some(data) => {
                        response.add_answer(DnsRecord::from_rdata(
                            query.name().clone(),
                            300,
                            data.clone(),
                        ));
                    }
                    None if !table.keys().any(|(known, _)| *known == name) => {
                        response.metadata.response_code = ResponseCode::NXDomain;
                    }
                    None => {}
                }
            }
            let _ = socket.send_to(&response.to_vec().unwrap(), from);
        }
    });
    address
}

fn text(value: &str) -> (*const c_char, usize) {
    (value.as_ptr().cast(), value.len())
}

/// Zero everywhere: the platform's trust store and resolver, and no client certificate.
fn network_config() -> SipralNetworkConfig {
    SipralNetworkConfig {
        size: size_of::<SipralNetworkConfig>(),
        // Safety: integers and null pointers, as the header says to start from
        ..unsafe { std::mem::zeroed() }
    }
}

/// Milliseconds since `origin`, the test's monotonic clock.
fn now(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap()
}

/// Run the component until `done` says so, fifteen seconds at most.
fn run_until(stack: SipralHandle, origin: Instant, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !done() {
        assert!(Instant::now() < deadline, "{what}: not in fifteen seconds");
        let status = unsafe { sipral_network_run(stack, now(origin), 20) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    }
}

fn written(buffer: &[c_char], needed: usize) -> String {
    let bytes: Vec<u8> = buffer[..needed - 1]
        .iter()
        .flat_map(|byte| byte.to_ne_bytes())
        .collect();
    String::from_utf8(bytes).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_stack_registers_over_tls_at_a_domain_found_by_srv_and_holds_a_call_with_no_socket_of_its_own()
{
    let pki = pki();
    let authority = pki.pem.clone();
    let (rtp, offers, received) = far_end();
    let (sip, heard) = sip_server(pki, rtp, offers);
    let servers = name_server(sip).to_string();
    let origin = Instant::now();

    let (authority_pem, authority_pem_len) = text(&authority);
    let (name_servers, name_servers_len) = text(&servers);
    let network = SipralNetworkConfig {
        trust: super::SipralNetworkTrust::OnlyAuthority as u32,
        authority_pem,
        authority_pem_len,
        name_servers,
        name_servers_len,
        ..network_config()
    };

    // RFC 3263 before any stack: the domain is found by SRV alone
    let uri = format!("sips:{DOMAIN}");
    let mut found = [0 as c_char; 256];
    let mut needed = 0_usize;
    let status = unsafe {
        sipral_network_locate(
            &raw const network,
            uri.as_ptr().cast(),
            uri.len(),
            SipralTransport::Tls as u32,
            found.as_mut_ptr(),
            found.len(),
            &raw mut needed,
        )
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!(written(&found, needed), sip.to_string());

    let mut observed = Observed::default();
    let mut stack_config = config(record, &mut observed);
    let bind = "127.0.0.1:0";
    (stack_config.bind_address, stack_config.bind_address_len) = text(bind);
    let (status, stack) = create(&stack_config);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let status = unsafe { sipral_network_start(stack, &raw const network, now(origin)) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const network, now(origin)) },
        SipralStatus::WrongState,
        "once per stack"
    );

    let aor = format!("sip:alice@{DOMAIN}");
    let registrar = format!("sip:{DOMAIN}");
    let contact = "sip:alice@127.0.0.1;transport=tls";
    let mut line = account_config();
    (line.aor, line.aor_len) = text(&aor);
    (line.registrar, line.registrar_len) = text(&registrar);
    (line.contact, line.contact_len) = text(contact);
    (line.registrar_address, line.registrar_address_len) = (ptr::null(), 0);
    (line.server_uri, line.server_uri_len) = text(&uri);
    line.stream_protocol = SipralTransport::Tls as u32;
    line.srtp = 1;
    let mut account = SIPRAL_HANDLE_NONE;
    let status = unsafe { sipral_account_add(stack, &raw const line, &raw mut account) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let status = unsafe { sipral_account_register(stack, account, now(origin)) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    run_until(stack, origin, "registered", || {
        let mut state = 0_u32;
        let read = unsafe { sipral_account_registration_state(stack, account, &raw mut state) };
        read == SipralStatus::Ok && state == SipralRegistrationState::Registered as u32
    });

    let mut media_address = [0 as c_char; SIPRAL_ADDRESS_BYTES];
    let status = unsafe {
        sipral_network_media_open(
            stack,
            media_address.as_mut_ptr(),
            media_address.len(),
            &raw mut needed,
        )
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let media_at = written(&media_address, needed);
    let target = format!("sip:echo@{DOMAIN}");
    let mut placing = call_config();
    (placing.target, placing.target_len) = text(&target);
    (placing.sdp, placing.sdp_len) = (ptr::null(), 0);
    (placing.media_address, placing.media_address_len) = text(&media_at);
    let mut call = SIPRAL_HANDLE_NONE;
    let status = unsafe {
        sipral_call_place(
            stack,
            account,
            &raw const placing,
            &raw mut call,
            now(origin),
        )
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    run_until(stack, origin, "media started", || {
        !observed.of(SipralEventKind::MediaStarted).is_empty()
    });

    let mut media = SIPRAL_HANDLE_NONE;
    assert_eq!(
        unsafe { sipral_call_media(stack, call, &raw mut media) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let status = unsafe {
        sipral_network_media_attach(stack, media_at.as_ptr().cast(), media_at.len(), call, media)
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let mut info = SipralMediaInfo {
        size: size_of::<SipralMediaInfo>(),
        ..unsafe { std::mem::zeroed() }
    };
    assert_eq!(
        unsafe { sipral_media_info(media, &raw mut info) },
        SipralStatus::Ok
    );
    let silence = vec![0_i16; info.frame_samples];
    let mut earpiece = vec![0_i16; info.frame_samples];
    let mut from_the_far_end = 0;
    run_until(stack, origin, "audio both ways", || {
        let status = unsafe {
            sipral_network_media_capture(stack, media, now(origin), silence.as_ptr(), silence.len())
        };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let mut written = 0_usize;
        let mut source = 0_u32;
        let status = unsafe {
            sipral_media_playback(
                media,
                earpiece.as_mut_ptr(),
                earpiece.len(),
                &raw mut written,
                &raw mut source,
            )
        };
        if status == SipralStatus::Ok && source == SipralPlayback::Packet as u32 {
            from_the_far_end += 1;
        }
        from_the_far_end >= 5 && received.load(Ordering::SeqCst) >= 5
    });

    let invites = |heard: &Heard| -> Vec<String> {
        heard
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _)| method == "INVITE")
            .map(|(_, body)| body.clone())
            .collect()
    };
    assert_eq!(
        unsafe { sipral_call_hold(stack, call, now(origin)) },
        SipralStatus::Ok
    );
    run_until(stack, origin, "held", || {
        invites(&heard).len() == 2 && observed.kinds().contains(&SipralEventKind::SessionChanged)
    });
    assert!(
        invites(&heard)[1].contains("a=sendonly"),
        "{:?}",
        invites(&heard)
    );
    let changed = observed
        .kinds()
        .iter()
        .filter(|kind| **kind == SipralEventKind::SessionChanged)
        .count();
    assert_eq!(
        unsafe { sipral_call_resume(stack, call, now(origin)) },
        SipralStatus::Ok
    );
    run_until(stack, origin, "resumed", || {
        invites(&heard).len() == 3
            && observed
                .kinds()
                .iter()
                .filter(|kind| **kind == SipralEventKind::SessionChanged)
                .count()
                > changed
    });
    assert!(
        !invites(&heard)[2].contains("a=sendonly"),
        "{:?}",
        invites(&heard)
    );

    assert_eq!(
        unsafe { sipral_call_hangup(stack, call, now(origin)) },
        SipralStatus::Ok
    );
    run_until(stack, origin, "hung up", || {
        observed.kinds().contains(&SipralEventKind::CallEnded)
            && heard
                .lock()
                .unwrap()
                .iter()
                .any(|(method, _)| method == "BYE")
    });
    let methods: Vec<String> = heard
        .lock()
        .unwrap()
        .iter()
        .map(|(method, _)| method.clone())
        .collect();
    assert_eq!(
        methods,
        [
            "REGISTER", "INVITE", "ACK", "INVITE", "ACK", "INVITE", "ACK", "BYE"
        ],
        "everything went over the one TLS connection the component opened"
    );

    assert_eq!(unsafe { sipral_network_stop(stack) }, SipralStatus::Ok);
    assert_eq!(
        unsafe { sipral_network_stop(stack) },
        SipralStatus::WrongState
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

#[test]
fn a_server_whose_certificate_is_not_trusted_is_reported_with_the_reason() {
    let pki = pki();
    let (rtp, offers, _) = far_end();
    let (sip, _) = sip_server(pki, rtp, offers);
    let servers = name_server(sip).to_string();
    let origin = Instant::now();
    // the platform's store has never heard of the test authority
    let (name_servers, name_servers_len) = text(&servers);
    let network = SipralNetworkConfig {
        trust: super::SipralNetworkTrust::Platform as u32,
        name_servers,
        name_servers_len,
        ..network_config()
    };
    let mut observed = Observed::default();
    let mut stack_config = config(record, &mut observed);
    (stack_config.bind_address, stack_config.bind_address_len) = text("127.0.0.1:0");
    let (status, stack) = create(&stack_config);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const network, now(origin)) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let uri = format!("sips:{DOMAIN}");
    let aor = format!("sip:alice@{DOMAIN}");
    let registrar = format!("sip:{DOMAIN}");
    let mut line = account_config();
    (line.aor, line.aor_len) = text(&aor);
    (line.registrar, line.registrar_len) = text(&registrar);
    (line.contact, line.contact_len) = text("sip:alice@127.0.0.1;transport=tls");
    (line.registrar_address, line.registrar_address_len) = (ptr::null(), 0);
    (line.server_uri, line.server_uri_len) = text(&uri);
    line.stream_protocol = SipralTransport::Tls as u32;
    let mut account = SIPRAL_HANDLE_NONE;
    assert_eq!(
        unsafe { sipral_account_add(stack, &raw const line, &raw mut account) },
        SipralStatus::Ok
    );
    assert_eq!(
        unsafe { sipral_account_register(stack, account, now(origin)) },
        SipralStatus::Ok
    );
    run_until(stack, origin, "the refusal", || {
        !observed.transports_lost.is_empty()
    });
    let (transport, protocol, error, tls, detail) = observed.transports_lost[0].clone();
    assert!(
        transport >= 1 << 31,
        "a number of the component's: {transport}"
    );
    assert_eq!(protocol, 0, "a connection never made was never bound");
    assert_eq!(error, 2, "connection reset, as the bindings say it");
    assert_eq!(tls, 1, "untrusted: {detail}");
    assert!(detail.starts_with("TLS to 127.0.0.1:"), "{detail}");
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

#[test]
fn a_configuration_that_cannot_be_read_says_which_member() {
    let mut observed = Observed::default();
    let mut stack_config = config(record, &mut observed);
    (stack_config.bind_address, stack_config.bind_address_len) = text("127.0.0.1:0");
    let (_, stack) = create(&stack_config);
    let broken = SipralNetworkConfig {
        trust: super::SipralNetworkTrust::OnlyAuthority as u32,
        ..network_config()
    };
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const broken, 0) },
        SipralStatus::InvalidArgument
    );
    assert!(
        last_error_text().contains("authority_pem"),
        "{}",
        last_error_text()
    );
    let unknown_rules = SipralNetworkConfig {
        trust: super::SipralNetworkTrust::Platform as u32,
        domain_rules: 2,
        ..broken
    };
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const unknown_rules, 0) },
        SipralStatus::InvalidArgument
    );
    assert!(
        last_error_text().contains("domain_rules is 2"),
        "{}",
        last_error_text()
    );
    // the TURN server's trust is read as the SIP servers' is, member by member
    let turn_without_authority = SipralNetworkConfig {
        trust: super::SipralNetworkTrust::Platform as u32,
        turn_trust: super::SipralNetworkTrust::PlatformAndAuthority as u32,
        ..broken
    };
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const turn_without_authority, 0) },
        SipralStatus::InvalidArgument
    );
    assert!(
        last_error_text().contains("turn_authority_pem is required"),
        "{}",
        last_error_text()
    );
    let (key, key_len) = text("-----BEGIN PRIVATE KEY-----");
    let turn_key_alone = SipralNetworkConfig {
        trust: super::SipralNetworkTrust::Platform as u32,
        turn_client_key_pem: key,
        turn_client_key_pem_len: key_len,
        ..broken
    };
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const turn_key_alone, 0) },
        SipralStatus::InvalidArgument
    );
    assert!(
        last_error_text().contains("turn_client_certificate_pem and turn_client_key_pem"),
        "{}",
        last_error_text()
    );
    assert_eq!(
        unsafe { sipral_network_run(stack, 0, 0) },
        SipralStatus::WrongState,
        "nothing runs before a start"
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);

    // a stack the component cannot run: its socket on a wildcard address
    let mut observed = Observed::default();
    let mut stack_config = config(record, &mut observed);
    (stack_config.bind_address, stack_config.bind_address_len) = text("0.0.0.0:0");
    let (_, stack) = create(&stack_config);
    assert_eq!(
        unsafe { sipral_network_start(stack, ptr::null(), 0) },
        SipralStatus::WrongState
    );
    assert!(
        last_error_text().contains("bind_address"),
        "{}",
        last_error_text()
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// What a test's callback does besides writing down what it was told: for the tests of what the
/// component does while another thread is inside the stack, and of what an application does from
/// inside the callback.
#[derive(Default)]
struct Hooked {
    observed: Observed,
    stack: SipralHandle,
    /// Hold the stack from another thread for a fifth of a second the first time a connection is
    /// asked for: an application thread inside the stack just as the component's turn reads it.
    hold_when_wanted: bool,
    /// Open a media socket from inside the callback once a call has ended, as an application
    /// readying its next call does, and keep what that answered.
    open_when_ended: bool,
    opened: Option<(SipralStatus, String)>,
}

unsafe extern "C" fn hook(event: *const SipralEvent, user_data: *mut c_void) {
    let hooked = unsafe { &mut *user_data.cast::<Hooked>() };
    unsafe { record(event, ptr::from_mut(&mut hooked.observed).cast()) };
    let kind = unsafe { (*event).kind };
    if kind == SipralEventKind::TransportWanted && hooked.hold_when_wanted {
        hooked.hold_when_wanted = false;
        let stack = hooked.stack;
        let (holding, held) = channel();
        thread::spawn(move || {
            with_stack(stack, |_| {
                let _ = holding.send(());
                thread::sleep(Duration::from_millis(200));
                Ok(())
            })
        });
        // back once the other thread is inside, so the turn this poll belongs to finds it there
        let _ = held.recv();
    }
    if kind == SipralEventKind::CallEnded && hooked.open_when_ended {
        hooked.open_when_ended = false;
        let mut address = [0 as c_char; SIPRAL_ADDRESS_BYTES];
        let mut needed = 0_usize;
        let status = unsafe {
            sipral_network_media_open(
                hooked.stack,
                address.as_mut_ptr(),
                address.len(),
                &raw mut needed,
            )
        };
        hooked.opened = Some((status, last_error_text()));
    }
}

/// A stack on loopback whose callback is [`hook`], its RTP range the one pair at `ports` when
/// given, run by the component with the platform's trust.
fn hooked_stack(hooked: &mut Hooked, origin: Instant, ports: Option<u32>) -> SipralHandle {
    let mut settings = config(hook, &mut hooked.observed);
    settings.event_user_data = ptr::from_mut(&mut *hooked).cast();
    (settings.bind_address, settings.bind_address_len) = text("127.0.0.1:0");
    if let Some(port) = ports {
        settings.rtp_port_min = port;
        settings.rtp_port_max = port + 1;
    }
    let (status, stack) = create(&settings);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    hooked.stack = stack;
    let network = network_config();
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const network, now(origin)) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    stack
}

/// An even port on loopback, below the system's ephemeral range, free with the odd one above it.
fn free_pair() -> u32 {
    // a pair found free is not held, so each one given is claimed by a socket
    // on a port of its own, kept to the end of the process: neither another
    // test nor another process of them is given the same
    static CLAIMED: Mutex<Vec<UdpSocket>> = Mutex::new(Vec::new());
    let mut claimed = CLAIMED.lock().unwrap();
    (20_000..40_000_u16)
        .step_by(4)
        .find(|&port| {
            let Ok(claim) = UdpSocket::bind(("127.0.0.1", 40_000 + (port - 20_000) / 4)) else {
                return false;
            };
            // and the pair after it, for a call with video
            let free = (port..port + 4).all(|port| UdpSocket::bind(("127.0.0.1", port)).is_ok());
            if free {
                claimed.push(claim);
            }
            free
        })
        .unwrap()
        .into()
}

/// What `tls_pin_sha256` takes for the server certificate `pki` signs.
fn pin_of(pki: &Pki) -> String {
    CertificatePin::of(pki.chain[0].as_ref())
        .sha256()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// An account on `protocol` whose registrar is the server's own address, pinned to `pin` when
/// given.
fn line_at(
    stack: SipralHandle,
    user: &str,
    server: SocketAddr,
    protocol: SipralTransport,
    pin: Option<&str>,
) -> SipralHandle {
    let aor = format!("sip:{user}@{DOMAIN}");
    let registrar = format!("sip:{server}");
    let address = server.to_string();
    let transport = if protocol == SipralTransport::Ws {
        "ws"
    } else {
        "tls"
    };
    let contact = format!("sip:{user}@127.0.0.1;transport={transport}");
    let mut line = account_config();
    (line.aor, line.aor_len) = text(&aor);
    (line.registrar, line.registrar_len) = text(&registrar);
    (line.contact, line.contact_len) = text(&contact);
    (line.registrar_address, line.registrar_address_len) = text(&address);
    line.stream_protocol = protocol as u32;
    if let Some(pin) = pin {
        (line.tls_pin_sha256, line.tls_pin_sha256_len) = text(pin);
    }
    let mut account = SIPRAL_HANDLE_NONE;
    assert_eq!(
        unsafe { sipral_account_add(stack, &raw const line, &raw mut account) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    account
}

/// Register `account` and run until it is, with no connection lost on the way. A run that finds
/// another thread inside the stack is run again, as an application's loop would.
fn register_at(stack: SipralHandle, account: SipralHandle, origin: Instant, hooked: &Hooked) {
    assert_eq!(
        unsafe { sipral_account_register(stack, account, now(origin)) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            hooked.observed.transports_lost.is_empty(),
            "{:?}",
            hooked.observed.transports_lost
        );
        let mut state = 0_u32;
        let read = unsafe { sipral_account_registration_state(stack, account, &raw mut state) };
        if read == SipralStatus::Ok && state == SipralRegistrationState::Registered as u32 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "registered: not in fifteen seconds"
        );
        let status = unsafe { sipral_network_run(stack, now(origin), 20) };
        assert!(
            matches!(status, SipralStatus::Ok | SipralStatus::Busy),
            "{}",
            last_error_text()
        );
    }
}

#[test]
fn a_connection_to_an_address_two_accounts_are_at_is_checked_against_the_one_that_asked() {
    let pki = pki();
    let pin = pin_of(&pki);
    let (rtp, offers, _) = far_end();
    let (sip, heard) = sip_server(pki, rtp, offers);
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, None);
    // the older account there pins nothing, and the platform's store has never heard of the
    // test authority
    let _older = line_at(stack, "bob", sip, SipralTransport::Tls, None);
    let pinned = line_at(stack, "alice", sip, SipralTransport::Tls, Some(&pin));
    register_at(stack, pinned, origin, &hooked);
    assert_eq!(heard.lock().unwrap()[0].0, "REGISTER");
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// How many REGISTERs the server has read.
fn registers_heard(heard: &Heard) -> usize {
    heard
        .lock()
        .unwrap()
        .iter()
        .filter(|(method, _)| method == "REGISTER")
        .count()
}

fn registered(stack: SipralHandle, account: SipralHandle) -> bool {
    let mut state = 0_u32;
    let read = unsafe { sipral_account_registration_state(stack, account, &raw mut state) };
    read == SipralStatus::Ok && state == SipralRegistrationState::Registered as u32
}

/// Register `account` once more and run until the server has read `count` REGISTERs.
fn register_again(stack: SipralHandle, account: SipralHandle, origin: Instant, heard: &Heard) {
    let count = registers_heard(heard) + 1;
    assert_eq!(
        unsafe { sipral_account_register(stack, account, now(origin)) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    run_until(stack, origin, "registered again", || {
        registers_heard(heard) >= count && registered(stack, account)
    });
}

#[test]
fn accounts_at_one_address_that_pin_different_certificates_are_each_held_to_their_own_pin() {
    let pki = pki();
    let pin = pin_of(&pki);
    let (rtp, offers, _) = far_end();
    let (sip, heard) = sip_server(pki, rtp, offers);
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, None);
    let wrong = "00".repeat(32);
    let other = line_at(stack, "bob", sip, SipralTransport::Tls, Some(&wrong));
    let pinned = line_at(stack, "alice", sip, SipralTransport::Tls, Some(&pin));
    register_at(stack, pinned, origin, &hooked);

    // the connection alice registered over is open, and bob does not take it over
    assert_eq!(
        unsafe { sipral_account_register(stack, other, now(origin)) },
        SipralStatus::Ok
    );
    run_until(stack, origin, "bob's connection refused", || {
        !hooked.observed.transports_lost.is_empty()
    });
    let (_, _, _, tls, detail) = hooked.observed.transports_lost[0].clone();
    assert_eq!(tls, 1, "not the certificate bob pins: {detail}");
    assert!(!registered(stack, other), "bob is held to his own pin");
    assert_eq!(registers_heard(&heard), 1, "only alice reached the server");

    register_again(stack, pinned, origin, &heard);
    assert_eq!(
        hooked.observed.transports_lost.len(),
        1,
        "alice's connection was never touched: {:?}",
        hooked.observed.transports_lost
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// A second tenant of the PBX: its SIP domain is served at the same address as [`DOMAIN`].
const TENANT: &str = "tenant.test";

/// An account at `domain` on a TLS connection of its own, its server found from the domain.
fn tenant_at(stack: SipralHandle, user: &str, domain: &str) -> SipralHandle {
    let aor = format!("sip:{user}@{domain}");
    let registrar = format!("sip:{domain}");
    let server = format!("sips:{domain}");
    let contact = format!("sip:{user}@127.0.0.1;transport=tls");
    let mut line = account_config();
    (line.aor, line.aor_len) = text(&aor);
    (line.registrar, line.registrar_len) = text(&registrar);
    (line.contact, line.contact_len) = text(&contact);
    (line.registrar_address, line.registrar_address_len) = (ptr::null(), 0);
    (line.server_uri, line.server_uri_len) = text(&server);
    line.stream_protocol = SipralTransport::Tls as u32;
    let mut account = SIPRAL_HANDLE_NONE;
    assert_eq!(
        unsafe { sipral_account_add(stack, &raw const line, &raw mut account) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    account
}

#[test]
fn accounts_of_two_domains_at_one_address_are_each_held_to_their_own_domain() {
    // the server's certificate names the first domain only
    let pki = pki();
    let authority = pki.pem.clone();
    let (rtp, offers, _) = far_end();
    let (sip, heard) = sip_server(pki, rtp, offers);
    let servers = name_server_for(sip, &[DOMAIN, TENANT]).to_string();
    let origin = Instant::now();
    let (authority_pem, authority_pem_len) = text(&authority);
    let (name_servers, name_servers_len) = text(&servers);
    let network = SipralNetworkConfig {
        trust: super::SipralNetworkTrust::OnlyAuthority as u32,
        authority_pem,
        authority_pem_len,
        name_servers,
        name_servers_len,
        ..network_config()
    };
    let mut observed = Observed::default();
    let mut stack_config = config(record, &mut observed);
    (stack_config.bind_address, stack_config.bind_address_len) = text("127.0.0.1:0");
    let (status, stack) = create(&stack_config);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!(
        unsafe { sipral_network_start(stack, &raw const network, now(origin)) },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let first = tenant_at(stack, "alice", DOMAIN);
    assert_eq!(
        unsafe { sipral_account_register(stack, first, now(origin)) },
        SipralStatus::Ok
    );
    run_until(stack, origin, "the first tenant registered", || {
        registered(stack, first)
    });
    assert!(
        observed.transports_lost.is_empty(),
        "{:?}",
        observed.transports_lost
    );

    // the second tenant's server is at the same address, and that connection was held to the
    // first tenant's name
    let second = tenant_at(stack, "bob", TENANT);
    assert_eq!(
        unsafe { sipral_account_register(stack, second, now(origin)) },
        SipralStatus::Ok
    );
    run_until(
        stack,
        origin,
        "the second tenant's connection refused",
        || !observed.transports_lost.is_empty(),
    );
    let (_, _, _, tls, detail) = observed.transports_lost[0].clone();
    assert_eq!(tls, 2, "the certificate does not name {TENANT}: {detail}");
    assert!(!registered(stack, second), "held to its own domain");
    assert_eq!(
        registers_heard(&heard),
        1,
        "only the first tenant reached the server"
    );

    register_again(stack, first, origin, &heard);
    assert_eq!(
        observed.transports_lost.len(),
        1,
        "the first tenant's connection was never touched: {:?}",
        observed.transports_lost
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

#[test]
fn a_connection_asked_for_while_another_thread_is_inside_the_stack_still_carries_the_pin() {
    let pki = pki();
    let pin = pin_of(&pki);
    let (rtp, offers, _) = far_end();
    let (sip, _) = sip_server(pki, rtp, offers);
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked {
        hold_when_wanted: true,
        ..Hooked::default()
    });
    let stack = hooked_stack(&mut hooked, origin, None);
    let pinned = line_at(stack, "alice", sip, SipralTransport::Tls, Some(&pin));
    register_at(stack, pinned, origin, &hooked);
    assert!(!hooked.hold_when_wanted, "the stack was held once");
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// Open a media socket, and its address.
fn media_socket(stack: SipralHandle) -> Result<String, (SipralStatus, String)> {
    let mut address = [0 as c_char; SIPRAL_ADDRESS_BYTES];
    let mut needed = 0_usize;
    let status = unsafe {
        sipral_network_media_open(stack, address.as_mut_ptr(), address.len(), &raw mut needed)
    };
    if status == SipralStatus::Ok {
        Ok(written(&address, needed))
    } else {
        Err((status, last_error_text()))
    }
}

#[test]
fn bytes_a_busy_stack_could_not_take_are_handed_in_first_next_time() {
    let pki = pki();
    let pin = pin_of(&pki);
    let (rtp, offers, _) = far_end();
    let (sip, heard) = sip_server(pki, rtp, offers);
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, None);
    let alice = line_at(stack, "alice", sip, SipralTransport::Tls, Some(&pin));
    register_at(stack, alice, origin, &hooked);
    let transports = super::driver::stream_transports(stack);
    let [transport] = transports[..] else {
        panic!("one connection, not {transports:?}");
    };

    // an OPTIONS from the server, in two reads: the first while another thread stays inside the
    // stack past the component's patience
    let options = format!(
        "OPTIONS sip:alice@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TLS {sip};branch=z9hG4bK-held\r\n\
         Max-Forwards: 70\r\nFrom: <sip:server@{DOMAIN}>;tag=held\r\nTo: <sip:alice@{DOMAIN}>\r\n\
         Call-ID: held@{DOMAIN}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    );
    let (first, rest) = options.as_bytes().split_at(40);
    let (holding, held) = channel();
    let other = thread::spawn(move || {
        with_stack(stack, |_| {
            let _ = holding.send(());
            thread::sleep(Duration::from_millis(900));
            Ok(())
        })
    });
    held.recv().unwrap();
    assert_eq!(
        super::driver::handed_in(stack, transport, first, now(origin)),
        first.len(),
        "the bytes the stack could not take were not kept"
    );
    other.join().unwrap().unwrap();
    assert_eq!(
        super::driver::handed_in(stack, transport, rest, now(origin)),
        0
    );
    run_until(stack, origin, "the OPTIONS answered", || {
        heard
            .lock()
            .unwrap()
            .iter()
            .any(|(method, _)| method == "SIP/2.0")
    });
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// A socket with no relay to give back is not held; but a stack another thread keeps busy past
/// the component's patience cannot say, and the socket waits for the next turn rather than
/// closing under a deletion the server may still answer.
#[test]
fn a_busy_stack_keeps_a_released_socket_for_the_next_turn() {
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, None);
    let local: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    assert!(
        !super::driver::held(stack, local),
        "a socket with no relay was held"
    );

    let (holding, waiting) = channel();
    let other = thread::spawn(move || {
        with_stack(stack, |_| {
            let _ = holding.send(());
            thread::sleep(Duration::from_millis(900));
            Ok(())
        })
    });
    waiting.recv().unwrap();
    assert!(
        super::driver::held(stack, local),
        "a stack that could not answer had its socket closed"
    );
    other.join().unwrap().unwrap();
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

#[test]
fn a_media_socket_is_not_opened_into_no_buffer() {
    let port = free_pair();
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, Some(port));
    let mut needed = 0_usize;
    assert_eq!(
        unsafe {
            sipral_network_media_open(
                stack,
                ptr::null_mut(),
                SIPRAL_ADDRESS_BYTES,
                &raw mut needed,
            )
        },
        SipralStatus::InvalidArgument
    );
    // nothing was kept for an address nobody was told
    assert_eq!(
        media_socket(stack).unwrap(),
        format!("127.0.0.1:{port}"),
        "the range's one pair was taken by the refused open"
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

#[test]
fn stopping_while_another_thread_is_in_the_stack_still_lets_its_events_go() {
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, None);
    let (holding, held) = channel();
    let other = thread::spawn(move || {
        with_stack(stack, |_| {
            let _ = holding.send(());
            thread::sleep(Duration::from_millis(200));
            Ok(())
        })
    });
    held.recv().unwrap();
    assert_eq!(unsafe { sipral_network_stop(stack) }, SipralStatus::Ok);
    other.join().unwrap().unwrap();
    let observed = with_stack(stack, |state| Ok(state.observer.is_some())).unwrap();
    assert!(
        !observed,
        "the component still takes the events of a stack it was stopped on"
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// The application answers a call on one thread just as the loop starts its turn on another.
#[test]
fn a_loop_whose_turn_meets_another_thread_in_the_stack_waits_for_it() {
    let mut hooked = Hooked::default();
    let origin = Instant::now();
    let stack = hooked_stack(&mut hooked, origin, None);
    let (inside, entered) = channel();
    let holding = thread::spawn(move || {
        with_stack(stack, |_| {
            inside.send(()).unwrap();
            thread::sleep(Duration::from_millis(100));
            Ok(())
        })
        .map_err(|failure| failure.status)
    });
    entered.recv().unwrap();
    let status = unsafe { sipral_network_run(stack, now(origin), 0) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!(holding.join().unwrap(), Ok(()));
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

#[test]
fn a_media_socket_closed_and_opened_again_at_once_gets_its_port_back() {
    let port = free_pair();
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, Some(port));
    for _ in 0..3 {
        let local = media_socket(stack).unwrap();
        assert_eq!(local, format!("127.0.0.1:{port}"), "the range's one pair");
        assert_eq!(
            unsafe { sipral_network_media_close(stack, local.as_ptr().cast(), local.len()) },
            SipralStatus::Ok,
            "{}",
            last_error_text()
        );
    }
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

#[test]
fn a_media_socket_opened_from_the_callback_of_a_call_that_ended_gets_that_calls_port() {
    let port = free_pair();
    let pki = pki();
    let pin = pin_of(&pki);
    let (rtp, offers, _) = far_end();
    let (sip, heard) = sip_server(pki, rtp, offers);
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked {
        open_when_ended: true,
        ..Hooked::default()
    });
    let stack = hooked_stack(&mut hooked, origin, Some(port));
    let account = line_at(stack, "alice", sip, SipralTransport::Tls, Some(&pin));
    register_at(stack, account, origin, &hooked);
    let media_at = media_socket(stack).unwrap();
    let target = format!("sip:echo@{DOMAIN}");
    let mut placing = call_config();
    (placing.target, placing.target_len) = text(&target);
    (placing.sdp, placing.sdp_len) = (ptr::null(), 0);
    (placing.media_address, placing.media_address_len) = text(&media_at);
    let mut call = SIPRAL_HANDLE_NONE;
    assert_eq!(
        unsafe {
            sipral_call_place(
                stack,
                account,
                &raw const placing,
                &raw mut call,
                now(origin),
            )
        },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    run_until(stack, origin, "media started", || {
        !hooked.observed.of(SipralEventKind::MediaStarted).is_empty()
    });
    let mut media = SIPRAL_HANDLE_NONE;
    assert_eq!(
        unsafe { sipral_call_media(stack, call, &raw mut media) },
        SipralStatus::Ok
    );
    assert_eq!(
        unsafe {
            sipral_network_media_attach(
                stack,
                media_at.as_ptr().cast(),
                media_at.len(),
                call,
                media,
            )
        },
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    assert_eq!(
        unsafe { sipral_call_hangup(stack, call, now(origin)) },
        SipralStatus::Ok
    );
    // the call ends here at once, and on the wire once the server has read the BYE
    run_until(stack, origin, "hung up", || {
        hooked.opened.is_some()
            && heard
                .lock()
                .unwrap()
                .iter()
                .any(|(method, _)| method == "BYE")
    });
    let (status, said) = hooked.opened.clone().unwrap();
    assert_eq!(status, SipralStatus::Ok, "{said}");
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// RTCP told from RTP by its packet type (RFC 5761 §4), and whether it says goodbye (RFC 3550
/// §6.6).
fn rtcp(datagram: &[u8]) -> Option<bool> {
    if !matches!(datagram.get(1), Some(200..=207)) {
        return None;
    }
    let mut at = 0;
    while let Some(head) = datagram.get(at..at + 4) {
        if head[1] == 203 {
            return Some(true);
        }
        at += 4 * (usize::from(u16::from_be_bytes([head[2], head[3]])) + 1);
    }
    Some(false)
}

#[test]
fn a_call_attached_to_another_socket_sends_everything_from_that_one() {
    let pki = pki();
    let pin = pin_of(&pki);
    // the answer agrees no rtcp-mux, so its RTCP has the port after the audio's
    let port = u16::try_from(free_pair()).unwrap();
    let rtp = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let far = UdpSocket::bind((Ipv4Addr::LOCALHOST, port + 1)).unwrap();
    far.set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    let (offers, _offered) = channel();
    let (sip, _heard) = sip_server(pki, rtp, offers);
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, None);
    let account = line_at(stack, "alice", sip, SipralTransport::Tls, Some(&pin));
    register_at(stack, account, origin, &hooked);
    // enough of them that the right one is not come upon by chance
    let sockets: Vec<String> = (0..8).map(|_| media_socket(stack).unwrap()).collect();
    let target = format!("sip:echo@{DOMAIN}");
    let mut placing = call_config();
    (placing.target, placing.target_len) = text(&target);
    (placing.sdp, placing.sdp_len) = (ptr::null(), 0);
    (placing.media_address, placing.media_address_len) = text(&sockets[0]);
    let mut call = SIPRAL_HANDLE_NONE;
    let placed = unsafe {
        sipral_call_place(
            stack,
            account,
            &raw const placing,
            &raw mut call,
            now(origin),
        )
    };
    assert_eq!(placed, SipralStatus::Ok, "{}", last_error_text());
    run_until(stack, origin, "media started", || {
        !hooked.observed.of(SipralEventKind::MediaStarted).is_empty()
    });
    let mut media = SIPRAL_HANDLE_NONE;
    assert_eq!(
        unsafe { sipral_call_media(stack, call, &raw mut media) },
        SipralStatus::Ok
    );
    for at in &sockets {
        let attached = unsafe {
            sipral_network_media_attach(stack, at.as_ptr().cast(), at.len(), call, media)
        };
        assert_eq!(attached, SipralStatus::Ok, "{}", last_error_text());
    }
    let last: SocketAddr = sockets.last().unwrap().parse().unwrap();
    let silence = [0_i16; 160];
    let sent = unsafe {
        sipral_network_media_capture(stack, media, now(origin), silence.as_ptr(), silence.len())
    };
    assert_eq!(sent, SipralStatus::Ok, "{}", last_error_text());
    // a clock ten seconds on, by which a report is due
    let ahead = origin.checked_sub(Duration::from_secs(10)).unwrap();
    let mut buffer = [0_u8; 2048];
    let mut heard = |goodbye: bool| {
        let mut came = false;
        while let Ok((read, from)) = far.recv_from(&mut buffer) {
            if let Some(over) = rtcp(&buffer[..read]) {
                assert_eq!(from, last, "from a socket the call has left");
                came |= over == goodbye;
            }
        }
        came
    };
    run_until(stack, ahead, "a report", || heard(false));
    assert_eq!(
        unsafe { sipral_call_hangup(stack, call, now(ahead)) },
        SipralStatus::Ok
    );
    run_until(stack, ahead, "the goodbye", || heard(true));
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// What a WebSocket server heard: each SIP request's method and the length of the frame's
/// payload that carried it.
type Framed = Arc<Mutex<Vec<(String, usize)>>>;

/// The payload of the first whole frame in `buffer`, unmasked, and how many bytes the frame took
/// (RFC 6455 §5.2).
fn unmasked(buffer: &[u8]) -> Option<(Vec<u8>, usize)> {
    let second = *buffer.get(1)?;
    let (len, mut at) = match second & 0x7f {
        126 => (
            usize::from(u16::from_be_bytes([*buffer.get(2)?, *buffer.get(3)?])),
            4,
        ),
        127 => (
            usize::try_from(u64::from_be_bytes(buffer.get(2..10)?.try_into().ok()?)).ok()?,
            10,
        ),
        short => (usize::from(short), 2),
    };
    let mut mask = [0_u8; 4];
    if second & 0x80 != 0 {
        mask.copy_from_slice(buffer.get(at..at + 4)?);
        at += 4;
    }
    let payload = buffer.get(at..at + len)?;
    let open = payload
        .iter()
        .zip(mask.iter().cycle())
        .map(|(byte, key)| byte ^ key)
        .collect();
    Some((open, at + len))
}

/// A SIP server over WebSocket on loopback (RFC 7118): the handshake answered, and every request
/// answered 200 in a frame of the server's.
fn websocket_server() -> (SocketAddr, Framed) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let own = listener.local_addr().unwrap();
    let framed_in: Framed = Arc::default();
    let noted = Arc::clone(&framed_in);
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { continue };
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 8192];
            let mut open = false;
            while let Ok(read) = tcp.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if !open {
                    let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let asked = String::from_utf8_lossy(&buffer[..end]).into_owned();
                    buffer.drain(..end + 4);
                    let key = asked
                        .lines()
                        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                        .unwrap_or_default();
                    let upgraded = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\
                         Sec-WebSocket-Protocol: sip\r\n\r\n",
                        sipral_ua::websocket::accept_for(key)
                    );
                    if tcp.write_all(upgraded.as_bytes()).is_err() {
                        return;
                    }
                    open = true;
                }
                while let Some((payload, taken)) = unmasked(&buffer) {
                    buffer.drain(..taken);
                    let Some((head, body, _)) = framed(&payload) else {
                        continue;
                    };
                    let method = head.split(' ').next().unwrap_or_default().to_owned();
                    noted.lock().unwrap().push((method, payload.len()));
                    let Some(response) = answer(&head, &body, own, own, 1) else {
                        continue;
                    };
                    let len = u16::try_from(response.len()).unwrap();
                    let mut frame = vec![0x81, 126];
                    frame.extend_from_slice(&len.to_be_bytes());
                    frame.extend_from_slice(response.as_bytes());
                    if tcp.write_all(&frame).is_err() {
                        return;
                    }
                }
            }
        }
    });
    (own, framed_in)
}

#[test]
fn a_websocket_frame_longer_than_any_message_is_written_and_what_follows_it_too() {
    let (server, heard) = websocket_server();
    let origin = Instant::now();
    let mut hooked = Box::new(Hooked::default());
    let stack = hooked_stack(&mut hooked, origin, None);
    let account = line_at(stack, "alice", server, SipralTransport::Ws, None);
    register_at(stack, account, origin, &hooked);
    let kind = "text/plain";
    // one target each, since a target has one MESSAGE outside a dialog at a time
    let send = |user: &str, body: &[u8]| {
        let target = format!("sip:{user}@{DOMAIN}");
        let mut message = SIPRAL_HANDLE_NONE;
        let status = unsafe {
            sipral_account_message(
                stack,
                account,
                target.as_ptr().cast(),
                target.len(),
                kind.as_ptr().cast(),
                kind.len(),
                body.as_ptr(),
                body.len(),
                &raw mut message,
                now(origin),
            )
        };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    };
    let messages = |heard: &Framed| -> Vec<usize> {
        heard
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _)| method == "MESSAGE")
            .map(|(_, len)| *len)
            .collect()
    };
    // a first message measures what a MESSAGE carries besides its body
    send("bob", &[b'x'; 10_000]);
    run_until(stack, origin, "the first message", || {
        messages(&heard).len() == 1
    });
    let around = messages(&heard)[0] - 10_000;
    // a message the stack takes whole, whose frame is 8 bytes longer than a message can be
    send("bea", &vec![b'x'; 65_531 - around]);
    send("cy", b"after");
    run_until(
        stack,
        origin,
        "the long message and the one after it",
        || messages(&heard).len() == 3,
    );
    let long = messages(&heard)[1];
    assert!(
        (65_528..=65_535).contains(&long),
        "a message of {long} bytes, whose frame does not fit a message's buffer"
    );
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// A media socket's STUN and TURN, carried by the component: a STUN server and a TURN server on
/// loopback, the socket named to the stack, its relay allocated on the TCP or TLS connection the
/// component opened, and given back on it.
#[cfg(all(feature = "stun", feature = "ice"))]
mod relayed {
    use std::cell::RefCell;
    use std::ffi::{c_char, c_void};
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Instant;

    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    use super::super::{
        SipralNetworkConfig, SipralNetworkTrust, sipral_network_media_close,
        sipral_network_media_open, sipral_network_start,
    };
    use super::{Pki, network_config, now, pki_for, run_until, text, written};
    use crate::error::last_error_text;
    use crate::event::{SipralEvent, SipralEventKind};
    use crate::handle::SipralHandle;
    use crate::media::SIPRAL_ADDRESS_BYTES;
    use crate::nat::{SipralNat, SipralNatRelay};
    use crate::stack::tests::{Observed, config, create, record};
    use crate::stack::{SipralStackConfig, SipralTransport, sipral_stack_destroy};
    use crate::status::SipralStatus;

    /// What the STUN server shows as every socket's public address.
    const PUBLIC: &str = "203.0.113.7:41002";
    /// Where the TURN server says every relay is.
    const RELAYED: &str = "198.51.100.9:50000";
    /// The name in the TURN server's certificate.
    const TURN_NAME: &str = "turn.example.test";
    const COOKIE: u32 = 0x2112_a442;
    const ALLOCATE: u16 = 0x0003;
    const REFRESH: u16 = 0x0004;

    /// The media sockets the stack said were mapped, and every relay it reported: outcome,
    /// socket, relayed address.
    #[derive(Default)]
    struct Said {
        mapped: Vec<String>,
        relays: Vec<(u32, String, String)>,
    }

    thread_local! {
        static SAID: RefCell<Said> = RefCell::new(Said::default());
    }

    fn piece(pointer: *const c_char, len: usize) -> String {
        if pointer.is_null() {
            return String::new();
        }
        let bytes = unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), len) };
        String::from_utf8_lossy(bytes).into_owned()
    }

    unsafe extern "C" fn listen(event: *const SipralEvent, user_data: *mut c_void) {
        let seen = unsafe { &*event };
        if seen.kind == SipralEventKind::NatMapping {
            let payload = unsafe { seen.payload.nat };
            let local = piece(payload.local, payload.local_len);
            SAID.with(|said| said.borrow_mut().mapped.push(local));
        }
        if seen.kind == SipralEventKind::NatRelay {
            let payload = unsafe { seen.payload.relay };
            let relay = (
                payload.outcome,
                piece(payload.local, payload.local_len),
                piece(payload.relayed, payload.relayed_len),
            );
            SAID.with(|said| said.borrow_mut().relays.push(relay));
        }
        unsafe { record(event, user_data) };
    }

    /// `address` as an XOR'd address attribute of type `kind` (RFC 8489 §14.2).
    pub(super) fn xored(kind: u16, address: SocketAddr) -> Vec<u8> {
        let IpAddr::V4(ip) = address.ip() else {
            panic!("these tests are IPv4");
        };
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&[0x00, 0x08, 0x00, 0x01]);
        let port = address.port() ^ u16::try_from(COOKIE >> 16).unwrap();
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&(u32::from(ip) ^ COOKIE).to_be_bytes());
        out
    }

    /// The method of a STUN request, or `None` for an indication, a response or ChannelData.
    fn requested(message: &[u8]) -> Option<u16> {
        let kind = u16::from_be_bytes([*message.first()?, *message.get(1)?]);
        (message.len() >= 20 && kind & 0xc000 == 0 && kind & 0x0110 == 0).then_some(kind & 0x3eef)
    }

    /// A success response to `request` carrying `body` (RFC 8489 §5).
    pub(super) fn success(request: &[u8], method: u16, body: &[u8]) -> Vec<u8> {
        let mut out = (method | 0x0100).to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&request[4..20]);
        out.extend_from_slice(body);
        out
    }

    /// A STUN server on loopback answering every Binding request with [`PUBLIC`].
    fn stun_server() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0_u8; 2048];
            while let Ok((read, from)) = socket.recv_from(&mut buffer) {
                let request = &buffer[..read];
                if requested(request) == Some(0x0001) {
                    let mapped = xored(0x0020, PUBLIC.parse().unwrap());
                    let _ = socket.send_to(&success(request, 0x0001, &mapped), from);
                }
            }
        });
        address
    }

    /// What the TURN server heard: every request's method and LIFETIME, and how many of its
    /// connections the client closed.
    #[derive(Default)]
    struct Heard {
        requests: Vec<(u16, Option<u32>)>,
        closed: usize,
    }

    /// The LIFETIME a STUN message carries (RFC 8656 §18.2).
    fn lifetime(message: &[u8]) -> Option<u32> {
        let mut at = 20;
        while at + 4 <= message.len() {
            let kind = u16::from_be_bytes([message[at], message[at + 1]]);
            let len = usize::from(u16::from_be_bytes([message[at + 2], message[at + 3]]));
            if kind == 0x000d && len == 4 {
                return Some(u32::from_be_bytes(
                    message.get(at + 4..at + 8)?.try_into().ok()?,
                ));
            }
            at += 4 + len.div_ceil(4) * 4;
        }
        None
    }

    /// How long the first whole message in `buffer` is: STUN, or ChannelData padded to four
    /// octets as a stream carries it (RFC 8656 §12.5).
    fn whole(buffer: &[u8]) -> Option<usize> {
        let len = usize::from(u16::from_be_bytes([*buffer.get(2)?, *buffer.get(3)?]));
        let total = if buffer[0] & 0xc0 == 0x40 {
            4 + len.div_ceil(4) * 4
        } else {
            20 + len
        };
        (buffer.len() >= total).then_some(total)
    }

    trait Stream: Read + Write + Send {}
    impl<T: Read + Write + Send> Stream for T {}

    /// Answer every request on one connection with success: the relay at [`RELAYED`] and ten
    /// minutes for an Allocate, the lifetime asked for a Refresh.
    fn serve(stream: &mut dyn Stream, client: SocketAddr, heard: &Mutex<Heard>) {
        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    heard.lock().unwrap().closed += 1;
                    return;
                }
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
            while let Some(total) = whole(&buffer) {
                let message: Vec<u8> = buffer.drain(..total).collect();
                let Some(method) = requested(&message) else {
                    continue;
                };
                let asked = lifetime(&message);
                heard.lock().unwrap().requests.push((method, asked));
                let mut body = Vec::new();
                if method == ALLOCATE {
                    body.extend(xored(0x0016, RELAYED.parse().unwrap()));
                    body.extend(xored(0x0020, client));
                }
                if method == ALLOCATE || method == REFRESH {
                    body.extend_from_slice(&[0x00, 0x0d, 0x00, 0x04]);
                    body.extend_from_slice(&asked.unwrap_or(600).to_be_bytes());
                }
                let answer = success(&message, method, &body);
                if stream
                    .write_all(&answer)
                    .and_then(|()| stream.flush())
                    .is_err()
                {
                    heard.lock().unwrap().closed += 1;
                    return;
                }
            }
        }
    }

    /// A TURN server on loopback over TCP, or over TLS with `tls`'s certificate.
    fn turn_server(tls: Option<Pki>) -> (SocketAddr, Arc<Mutex<Heard>>) {
        let config = tls.map(|pki| {
            let provider = Arc::new(super::ring());
            Arc::new(
                ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        pki.chain,
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key.serialize_der())),
                    )
                    .unwrap(),
            )
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let heard = Arc::new(Mutex::new(Heard::default()));
        let noted = Arc::clone(&heard);
        thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { continue };
                let client = tcp.peer_addr().unwrap();
                let noted = Arc::clone(&noted);
                let config = config.clone();
                thread::spawn(move || {
                    let mut stream: Box<dyn Stream> = match config {
                        Some(config) => Box::new(StreamOwned::new(
                            ServerConnection::new(config).unwrap(),
                            tcp,
                        )),
                        None => Box::new(tcp),
                    };
                    serve(&mut *stream, client, &noted);
                });
            }
        });
        (address, heard)
    }

    /// A stack whose media sockets are mapped by `stun` and relayed by `turn` over `protocol`.
    fn relaying(
        observed: &mut Observed,
        stun: &str,
        turn: &str,
        protocol: SipralTransport,
    ) -> SipralStackConfig {
        let mut settings = config(listen, observed);
        (settings.bind_address, settings.bind_address_len) = text("127.0.0.1:0");
        settings.nat = SipralNat::Stun as u32;
        (settings.stun_server, settings.stun_server_len) = text(stun);
        (settings.turn_server, settings.turn_server_len) = text(turn);
        (settings.turn_username, settings.turn_username_len) = text("alice");
        (settings.turn_password, settings.turn_password_len) = text("correct horse");
        settings.turn_transport = protocol as u32;
        settings
    }

    /// One stack and its one media socket, run until the stack said what the socket's mapping
    /// and its relay came to.
    struct Relaying {
        stack: SipralHandle,
        origin: Instant,
        local: String,
        // the callback's, for as long as the stack lives
        _observed: Box<Observed>,
    }

    impl Relaying {
        fn opened(
            network: &SipralNetworkConfig,
            turn: SocketAddr,
            protocol: SipralTransport,
        ) -> Self {
            SAID.with(|said| *said.borrow_mut() = Said::default());
            let stun = stun_server().to_string();
            let turn = turn.to_string();
            let origin = Instant::now();
            let mut observed = Box::new(Observed::default());
            let (status, stack) = create(&relaying(&mut observed, &stun, &turn, protocol));
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            assert_eq!(
                unsafe { sipral_network_start(stack, network, now(origin)) },
                SipralStatus::Ok,
                "{}",
                last_error_text()
            );
            let mut media_address = [0 as c_char; SIPRAL_ADDRESS_BYTES];
            let mut needed = 0_usize;
            let status = unsafe {
                sipral_network_media_open(
                    stack,
                    media_address.as_mut_ptr(),
                    media_address.len(),
                    &raw mut needed,
                )
            };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            let local = written(&media_address, needed);
            run_until(
                stack,
                origin,
                "the socket mapped and its relay answered",
                || {
                    SAID.with(|said| {
                        let said = said.borrow();
                        said.mapped.contains(&local)
                            && said.relays.iter().any(|(_, socket, _)| *socket == local)
                    })
                },
            );
            Self {
                stack,
                origin,
                local,
                _observed: observed,
            }
        }

        /// What the stack said of the socket's relay: its outcome and where it is.
        fn relay(&self) -> (u32, String) {
            SAID.with(|said| {
                said.borrow()
                    .relays
                    .iter()
                    .find(|(_, socket, _)| *socket == self.local)
                    .map(|(outcome, _, relayed)| (*outcome, relayed.clone()))
                    .unwrap()
            })
        }

        /// Close the socket with no call on it, and run until its relay was given back with a
        /// Refresh of lifetime zero (RFC 8656 §8) on its connection, and that connection closed.
        fn given_back(self, heard: &Mutex<Heard>) {
            let status = unsafe {
                sipral_network_media_close(self.stack, self.local.as_ptr().cast(), self.local.len())
            };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            run_until(
                self.stack,
                self.origin,
                "the relay given back on its connection",
                || {
                    let heard = heard.lock().unwrap();
                    heard.requests.contains(&(REFRESH, Some(0))) && heard.closed >= 1
                },
            );
            assert_eq!(
                unsafe { sipral_stack_destroy(self.stack) },
                SipralStatus::Ok
            );
        }
    }

    #[test]
    fn a_media_socket_is_mapped_relayed_over_tcp_and_its_relay_given_back_on_the_connection() {
        let (turn, heard) = turn_server(None);
        let relaying = Relaying::opened(&network_config(), turn, SipralTransport::Tcp);
        assert_eq!(
            relaying.relay(),
            (SipralNatRelay::Allocated as u32, RELAYED.to_owned())
        );
        assert_eq!(
            heard
                .lock()
                .unwrap()
                .requests
                .first()
                .map(|(method, _)| *method),
            Some(ALLOCATE),
            "the Allocate went on the connection the component opened"
        );
        relaying.given_back(&heard);
    }

    #[test]
    fn over_tls_the_turn_server_is_held_to_its_own_authority_and_name() {
        let pki = pki_for(TURN_NAME);
        let authority = pki.pem.clone();
        let (turn, heard) = turn_server(Some(pki));
        let (turn_authority_pem, turn_authority_pem_len) = text(&authority);
        let (turn_server_name, turn_server_name_len) = text(TURN_NAME);
        // the SIP servers' trust is the platform's, which has never heard of this authority
        let network = SipralNetworkConfig {
            turn_trust: SipralNetworkTrust::OnlyAuthority as u32,
            turn_authority_pem,
            turn_authority_pem_len,
            turn_server_name,
            turn_server_name_len,
            ..network_config()
        };
        let relaying = Relaying::opened(&network, turn, SipralTransport::Tls);
        assert_eq!(
            relaying.relay(),
            (SipralNatRelay::Allocated as u32, RELAYED.to_owned())
        );
        relaying.given_back(&heard);

        // the same server, held to a name its certificate does not carry
        let (elsewhere, elsewhere_len) = text("elsewhere.example.test");
        let misnamed = SipralNetworkConfig {
            turn_server_name: elsewhere,
            turn_server_name_len: elsewhere_len,
            ..network
        };
        let asked = heard.lock().unwrap().requests.len();
        let refused = Relaying::opened(&misnamed, turn, SipralTransport::Tls);
        assert_eq!(
            refused.relay().0,
            SipralNatRelay::Failed as u32,
            "a TURN server that names another host gives no relay"
        );
        assert_eq!(
            heard.lock().unwrap().requests.len(),
            asked,
            "nothing was asked of a server that did not prove its name"
        );
        assert_eq!(
            unsafe { sipral_stack_destroy(refused.stack) },
            SipralStatus::Ok
        );
    }
}

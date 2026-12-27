// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The sockets under one stack, and the one place everything that arrives on them is waited for.
//!
//! Every socket is read on a thread of its own, every connection is made on one, and every lookup
//! is answered on the resolver's; all of them post to one channel, which [`Network::wait`] drains.
//! The loop that owns the user agent stays single-threaded: it writes, waits, and feeds what it
//! was handed, in that order, as `docs/08-ffi.md` has a loop do.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use sipral_core::domain_certificate::DomainRules;
use sipral_core::endpoint::{Answer, Query, TransportErrorKind, TransportId, TransportProtocol};
use sipral_core::pin::CertificatePin;

use crate::failure::{Failure, TlsFailure};
use crate::resolver::Resolver;
use crate::stream::{Connection, Dial, Ended, Reader, TlsDial, Writer, connect};
use crate::trust::{ClientCertificate, PlatformRoots, Trust};

/// The largest datagram read.
const DATAGRAM: usize = 65_535;

/// How often a datagram socket's reader looks up from its socket, so a closed one ends.
const DATAGRAM_PATIENCE: Duration = Duration::from_millis(250);

/// How many ports the system is asked for before [`Network::open_media_pair`] settles for one whose
/// next is taken: every other port it names is odd, and hardly any even one has a neighbour in use.
const PAIR_TRIES: usize = 64;

/// How much of what the readers read may wait for [`Network::wait`] at once, in [`weight`]. Past
/// it a datagram is dropped, as a full socket buffer would drop it, and a connection's reader
/// waits, so that TCP's own flow control holds the far end back: a loop that falls behind costs
/// this much memory and no more. Seconds of a busy stack's media at most.
const BACKLOG: usize = 4 * 1024 * 1024;

/// What `len` bytes read cost the [`BACKLOG`]: the bytes, and the arrival that carries them, so a
/// flood of empty datagrams is bounded too.
const fn weight(len: usize) -> usize {
    len.saturating_add(size_of::<Arrival>())
}

/// How a [`Network`] connects and resolves.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NetworkConfig {
    /// Which TLS servers are trusted. A connection's own pin wins over it.
    pub trust: Trust,
    /// Presented when a TLS server asks for a client certificate.
    pub client_certificate: Option<ClientCertificate>,
    /// The name servers to ask; empty for the system's configuration.
    pub name_servers: Vec<SocketAddr>,
    /// How long connecting, and then the TLS handshake, may each take.
    pub connect_timeout: Duration,
    /// How a server's certificate is read for its name, once its chain is trusted: the
    /// platform's rules with a `sip:` URI accepted besides, or RFC 5922 alone.
    pub domain_rules: DomainRules,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            trust: Trust::Platform,
            client_certificate: None,
            name_servers: Vec::new(),
            connect_timeout: Duration::from_secs(8),
            domain_rules: DomainRules::Platform,
        }
    }
}

/// What a TLS connection is checked against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamTarget {
    /// The name the server's certificate must carry (RFC 5922 §7.3 has it the domain of the SIP
    /// URI the user configured, not the host SRV turned it into); `None` checks the address.
    pub server_name: Option<String>,
    /// The one certificate trusted for this connection, in place of the [`Trust`].
    pub pin: Option<CertificatePin>,
}

impl StreamTarget {
    /// Checked against `server_name`, pinned to `pin` when there is one.
    #[must_use]
    pub const fn new(server_name: Option<String>, pin: Option<CertificatePin>) -> Self {
        Self { server_name, pin }
    }
}

/// What a connection to a server that is not a SIP server trusts, in place of the network's: a
/// TURN server's (RFC 8656 §3.1), whose certificate names its host as HTTPS names one, not a SIP
/// domain, so RFC 5922's rules are not read for it.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct HostTrust {
    /// Which servers are trusted.
    pub trust: Trust,
    /// Presented when the server asks for a client certificate.
    pub client_certificate: Option<ClientCertificate>,
}

impl HostTrust {
    /// `trust`, presenting `client_certificate` when the server asks for one.
    #[must_use]
    pub const fn new(trust: Trust, client_certificate: Option<ClientCertificate>) -> Self {
        Self {
            trust,
            client_certificate,
        }
    }
}

/// How one connection is checked: the trust, the certificate presented, and how the server's
/// name is read (`None`: as HTTPS reads a host's).
struct Checked {
    trust: Trust,
    client: Option<ClientCertificate>,
    rules: Option<DomainRules>,
}

/// Something that arrived, for the loop to hand to the user agent.
#[derive(Debug)]
#[non_exhaustive]
pub enum Happening {
    /// A datagram on a signalling socket: `Input::Datagram`.
    Datagram {
        /// The socket's transport.
        transport: TransportId,
        /// Where it came from.
        remote: SocketAddr,
        /// The socket's own address.
        local: SocketAddr,
        /// The packet.
        data: Vec<u8>,
    },
    /// Bytes off a connection: `Input::StreamData`.
    StreamData {
        /// The connection's transport.
        transport: TransportId,
        /// The bytes, in any chunking.
        data: Vec<u8>,
    },
    /// A connection asked for with [`Network::connect`] is up: `Input::TransportBound`, then
    /// `early` as `Input::StreamData` when it is not empty. One asked for with
    /// [`Network::connect_host`] is the caller's own, and the user agent never hears of it.
    Connected {
        /// The number it was asked for under.
        transport: TransportId,
        /// What it speaks, as it was asked for.
        protocol: TransportProtocol,
        /// This end of it.
        local: SocketAddr,
        /// The far end.
        remote: SocketAddr,
        /// What the server sent while a TLS 1.3 connection settled.
        early: Vec<u8>,
    },
    /// A connection could not be made: `Input::TransportFailed`, and the reason for the log, or
    /// for the C ABI's `sipral_transport_failure_t`.
    ConnectFailed {
        /// The number it was asked for under.
        transport: TransportId,
        /// What it would have spoken.
        protocol: TransportProtocol,
        /// Where it was to go.
        remote: SocketAddr,
        /// Why not.
        failure: Failure,
    },
    /// The far end closed a connection: `Input::StreamClosed`.
    StreamClosed {
        /// Which.
        transport: TransportId,
    },
    /// A connection broke: `Input::TransportFailed`.
    StreamFailed {
        /// Which.
        transport: TransportId,
        /// Why.
        failure: Failure,
    },
    /// A lookup asked for with [`Network::look_up`] was answered: `UserAgent::looked_up`.
    LookedUp {
        /// What the caller tagged it with: the account that asked.
        tag: u64,
        /// What was asked.
        query: Query,
        /// What the name servers said.
        answer: Answer,
    },
    /// A packet on a media socket opened with [`Network::open_media`].
    Media {
        /// The socket's address.
        local: SocketAddr,
        /// Where it came from.
        remote: SocketAddr,
        /// The packet.
        data: Vec<u8>,
    },
}

/// What the threads post: a happening, or a connection's writer on its way to the loop. Each
/// connection carries the serial it was started under, so news from one closed meanwhile is
/// dropped rather than mistaken for its successor's.
enum Arrival {
    Plain(Happening),
    Connected {
        serial: u64,
        line: Line,
        happening: Happening,
    },
    Stream {
        serial: u64,
        happening: Happening,
    },
    /// A [`Waker`]'s: nothing arrived.
    Woken,
}

impl Arrival {
    /// What it was counted in the [`Backlog`] at: what was read off a socket, and nothing else.
    const fn weight(&self) -> usize {
        match *self {
            Self::Plain(
                Happening::Datagram { ref data, .. } | Happening::Media { ref data, .. },
            )
            | Self::Stream {
                happening: Happening::StreamData { ref data, .. },
                ..
            } => weight(data.len()),
            _ => 0,
        }
    }
}

/// Sends from one media socket, from any thread ([`Network::media_sender`]).
#[derive(Clone, Debug)]
pub struct MediaSender(Arc<UdpSocket>);

impl MediaSender {
    /// Send one packet to `to`.
    ///
    /// # Errors
    /// The send's own error; a refused datagram is one destination's, not the socket's.
    pub fn send(&self, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.0.send_to(data, to).map(|_| ())
    }
}

/// Ends a [`Network::wait`] under way, or the next one, from any thread ([`Network::waker`]): for a
/// thread that has given the loop something to send.
#[derive(Clone, Debug)]
pub struct Waker {
    postbox: Sender<Arrival>,
    /// One waits in the inbox already, so that a loop that never comes back does not gather them.
    asked: Arc<AtomicBool>,
}

impl Waker {
    /// Have [`Network::wait`] return, with whatever has arrived, or nothing.
    pub fn wake(&self) {
        if !self.asked.swap(true, Ordering::AcqRel) {
            // a network that is gone waits for nothing
            let _ = self.postbox.send(Arrival::Woken);
        }
    }
}

/// One open connection's writing half, shared by the network and its senders.
#[derive(Clone)]
struct Line {
    writer: Arc<Mutex<Writer>>,
    /// The same socket, to shut down while a write holds `writer`: a write the server does not
    /// take keeps the lock for the connection's whole patience.
    shutter: Arc<TcpStream>,
}

impl Line {
    fn new(writer: Writer) -> io::Result<Self> {
        Ok(Self {
            shutter: Arc::new(writer.shutter()?),
            writer: Arc::new(Mutex::new(writer)),
        })
    }

    /// Write one message whole, after anything another thread is writing.
    fn send(&self, payload: &[u8]) -> io::Result<()> {
        let mut writer = locked(&self.writer);
        let sent = writer.send(payload);
        if sent.is_err() {
            // what was cut short leaves part of a message on the wire, which nothing after it
            // can follow; and a timed-out write is no end the reader would hear by itself.
            // Shut first: over TLS the close would otherwise flush what the socket did not
            // take, and wait the patience again on it
            self.shut();
            writer.close();
        }
        sent
    }

    /// Write one message whole, waiting at most `limit` for another thread's write to end and
    /// as long again for each write of this one. A connection that keeps either waiting is
    /// closed, and the other writer let go.
    fn send_within(&self, payload: &[u8], limit: Duration) -> io::Result<()> {
        let since = Instant::now();
        let mut writer = loop {
            match self.writer.try_lock() {
                Ok(writer) => break writer,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) if since.elapsed() < limit => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(TryLockError::WouldBlock) => {
                    self.shut();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "another write on the connection has not ended",
                    ));
                }
            }
        };
        let sent = writer.send_within(payload, limit);
        if sent.is_err() {
            // as in `send`: no flush of what the server would not take
            self.shut();
            writer.close();
        }
        sent
    }

    /// Close the connection, which also ends its reader, without waiting for a write under way:
    /// shut down under it, that write fails at once and its thread closes what is left.
    fn close(&self) {
        match self.writer.try_lock() {
            Ok(mut writer) => writer.close(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().close(),
            Err(TryLockError::WouldBlock) => self.shut(),
        }
    }

    fn shut(&self) {
        let _ = self.shutter.shutdown(Shutdown::Both);
    }
}

/// A connection made, taken apart: this end, what the server sent while it settled, the half
/// that writes and the half that reads.
fn opened(
    mut connection: Connection,
    what: &str,
) -> Result<(SocketAddr, Vec<u8>, Line, Reader), Failure> {
    let local = connection.local;
    let early = std::mem::take(&mut connection.early);
    let (writer, reader) = connection.split();
    let line = Line::new(writer)
        .map_err(|error| Failure::of_io(&format!("{what}, no second handle:"), &error))?;
    Ok((local, early, line, reader))
}

/// Writes on one connection, from any thread ([`Network::stream_sender`]).
#[derive(Clone)]
pub struct StreamSender(Line);

impl fmt::Debug for StreamSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamSender").finish_non_exhaustive()
    }
}

impl StreamSender {
    /// Write one message whole, after anything another thread is writing.
    ///
    /// # Errors
    /// The write's own error, a timed-out one included. The connection is closed then, so its
    /// reader hears it end, and [`Happening::StreamFailed`] or [`Happening::StreamClosed`] says
    /// so.
    pub fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.0.send(payload)
    }

    /// [`StreamSender::send`] for a thread that must not wait long, an audio thread's above
    /// all: another thread's write is waited for at most `limit`, and each write of this one as
    /// long, rather than the connection's patience.
    ///
    /// # Errors
    /// As [`StreamSender::send`]; [`io::ErrorKind::TimedOut`] when another write held the
    /// connection past `limit`, which is then closed.
    pub fn send_within(&self, payload: &[u8], limit: Duration) -> io::Result<()> {
        self.0.send_within(payload, limit)
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // a writer is whole between writes: one that panicked mid-write left a broken connection,
    // which its next write reports
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One socket the network reads, and how to stop its reader.
struct Datagram {
    socket: Arc<UdpSocket>,
    open: Arc<AtomicBool>,
}

impl Drop for Datagram {
    fn drop(&mut self) {
        self.open.store(false, Ordering::Release);
    }
}

/// What the readers have posted and [`Network::wait`] not yet taken, against the [`BACKLOG`].
/// The channel itself stays unbounded: news of a connection or a lookup is never dropped, and
/// never waits on a thread, the loop's own among them, that cannot wait.
#[derive(Default)]
struct Backlog {
    queued: Mutex<Queued>,
    room: Condvar,
}

#[derive(Default)]
struct Queued {
    weight: usize,
    /// The network is gone, and nothing waits for it to take anything.
    gone: bool,
}

impl Backlog {
    /// Count `weight` in, unless the backlog has no room for it: a datagram's way.
    fn admit(&self, weight: usize) -> bool {
        let mut queued = locked(&self.queued);
        let after = queued.weight.saturating_add(weight);
        if after > BACKLOG {
            return false;
        }
        queued.weight = after;
        true
    }

    /// Wait for room, then count `weight` in: a connection's, whose far end waits meanwhile.
    fn enter(&self, weight: usize) {
        let mut queued = locked(&self.queued);
        while queued.weight.saturating_add(weight) > BACKLOG && !queued.gone {
            queued = self
                .room
                .wait(queued)
                .unwrap_or_else(PoisonError::into_inner);
        }
        queued.weight = queued.weight.saturating_add(weight);
    }

    /// `weight` taken by the loop.
    fn leave(&self, weight: usize) {
        let mut queued = locked(&self.queued);
        queued.weight = queued.weight.saturating_sub(weight);
        drop(queued);
        self.room.notify_all();
    }

    /// The network is gone: no reader waits for room any more.
    fn close(&self) {
        locked(&self.queued).gone = true;
        self.room.notify_all();
    }
}

/// The sockets and connections under one stack.
pub struct Network {
    config: NetworkConfig,
    resolver: Resolver,
    inbox: Receiver<Arrival>,
    postbox: Sender<Arrival>,
    /// A [`Waker`]'s, whose [`Arrival::Woken`] was not taken yet.
    woken: Arc<AtomicBool>,
    backlog: Arc<Backlog>,
    datagrams: HashMap<TransportId, Datagram>,
    streams: HashMap<TransportId, (u64, Line)>,
    /// Connections being made, by serial.
    connecting: HashMap<TransportId, u64>,
    /// Serials closed while their connection was being made.
    abandoned: HashSet<u64>,
    serial: u64,
    media: HashMap<SocketAddr, Datagram>,
    platform: Arc<PlatformRoots>,
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Network")
            .field("datagrams", &self.datagrams.len())
            .field("streams", &self.streams.len())
            .field("connecting", &self.connecting.len())
            .field("media", &self.media.len())
            .finish_non_exhaustive()
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for (_, (_, line)) in self.streams.drain() {
            line.close();
        }
        self.backlog.close();
    }
}

impl Network {
    /// A network with nothing open yet, and its resolver started.
    ///
    /// # Errors
    /// The resolver could not be started: the system's configuration is unreadable, or no thread.
    pub fn new(config: NetworkConfig) -> io::Result<Self> {
        let resolver = if config.name_servers.is_empty() {
            Resolver::system()?
        } else {
            Resolver::with_servers(&config.name_servers)?
        };
        let (postbox, inbox) = channel();
        Ok(Self {
            config,
            resolver,
            inbox,
            postbox,
            woken: Arc::default(),
            backlog: Arc::default(),
            datagrams: HashMap::new(),
            streams: HashMap::new(),
            connecting: HashMap::new(),
            abandoned: HashSet::new(),
            serial: 0,
            media: HashMap::new(),
            platform: Arc::default(),
        })
    }

    /// The resolver this network answers lookups with.
    #[must_use]
    pub const fn resolver(&self) -> &Resolver {
        &self.resolver
    }

    /// Bind a UDP socket at `local` as `transport`, and start reading it. Returns the address it
    /// was bound to, with the port the system chose when `local` named none.
    ///
    /// Tell the user agent `Input::TransportBound` with that address. A wildcard address cannot
    /// say where a datagram arrived (RFC 3581 §4), so name the interface.
    ///
    /// # Errors
    /// The bind's own error, or [`io::ErrorKind::InvalidInput`] for a wildcard address.
    pub fn bind_datagram(
        &mut self,
        transport: TransportId,
        local: SocketAddr,
    ) -> io::Result<SocketAddr> {
        let (datagram, bound) =
            self.read_datagrams(bound_at(local)?, move |remote, local, data| {
                Happening::Datagram {
                    transport,
                    remote,
                    local,
                    data,
                }
            })?;
        self.datagrams.insert(transport, datagram);
        Ok(bound)
    }

    /// Open a UDP socket at `local` for one call's media, and start reading it. Returns the
    /// address it was bound to; packets arrive as [`Happening::Media`].
    ///
    /// # Errors
    /// The bind's own error, or [`io::ErrorKind::InvalidInput`] for a wildcard address.
    pub fn open_media(&mut self, local: SocketAddr) -> io::Result<SocketAddr> {
        self.read_media(bound_at(local)?)
    }

    /// Open two media sockets, at `local` and at the port after it, for a stream whose RTCP may
    /// have a port of its own (RFC 3550 §11). Where `local` leaves the port to the system the first
    /// is an even one. Each is [`Network::open_media`]'s, closed on its own. The second is `None`
    /// when that port is taken.
    ///
    /// # Errors
    /// As [`Network::open_media`], for the first.
    pub fn open_media_pair(
        &mut self,
        local: SocketAddr,
    ) -> io::Result<(SocketAddr, Option<SocketAddr>)> {
        let mut first = bound_at(local)?;
        let mut second = bound_after(&first);
        if local.port() == 0 {
            for _ in 1..PAIR_TRIES {
                if second.is_some() && first.local_addr()?.port() % 2 == 0 {
                    break;
                }
                first = bound_at(local)?;
                second = bound_after(&first);
            }
        }
        let first = self.read_media(first)?;
        let second = second.and_then(|socket| self.read_media(socket).ok());
        Ok((first, second))
    }

    fn read_media(&mut self, socket: UdpSocket) -> io::Result<SocketAddr> {
        let (datagram, bound) =
            self.read_datagrams(socket, |remote, local, data| Happening::Media {
                local,
                remote,
                data,
            })?;
        self.media.insert(bound, datagram);
        Ok(bound)
    }

    /// Close a media socket; `false` when none is open there.
    pub fn close_media(&mut self, local: SocketAddr) -> bool {
        self.media.remove(&local).is_some()
    }

    /// Send one packet from the media socket at `local`.
    ///
    /// # Errors
    /// [`io::ErrorKind::NotFound`] when no media socket is open there, or the send's own error.
    pub fn send_media(&self, local: SocketAddr, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        let Some(datagram) = self.media.get(&local) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no media socket is open at {local}"),
            ));
        };
        datagram.socket.send_to(data, to).map(|_| ())
    }

    /// What sends from the media socket at `local` without the network: for an audio thread,
    /// which must not wait while the loop's thread sits in [`Network::wait`]. `None` when no
    /// media socket is open there. The socket closes once [`Network::close_media`] has run and
    /// the last sender is dropped.
    #[must_use]
    pub fn media_sender(&self, local: SocketAddr) -> Option<MediaSender> {
        self.media
            .get(&local)
            .map(|datagram| MediaSender(Arc::clone(&datagram.socket)))
    }

    /// What ends a [`Network::wait`] from another thread.
    #[must_use]
    pub fn waker(&self) -> Waker {
        Waker {
            postbox: self.postbox.clone(),
            asked: Arc::clone(&self.woken),
        }
    }

    /// Start a reader on `socket` that posts what `made` makes of every packet.
    fn read_datagrams(
        &self,
        socket: UdpSocket,
        made: impl Fn(SocketAddr, SocketAddr, Vec<u8>) -> Happening + Send + 'static,
    ) -> io::Result<(Datagram, SocketAddr)> {
        let socket = Arc::new(socket);
        let bound = socket.local_addr()?;
        socket.set_read_timeout(Some(DATAGRAM_PATIENCE))?;
        let open = Arc::new(AtomicBool::new(true));
        let reading = Arc::clone(&socket);
        let still = Arc::clone(&open);
        let postbox = self.postbox.clone();
        let backlog = Arc::clone(&self.backlog);
        thread::Builder::new()
            .name("sipral-net-udp".to_owned())
            .spawn(move || {
                let mut buffer = vec![0_u8; DATAGRAM];
                while still.load(Ordering::Acquire) {
                    // an error is the timeout, so a closed socket's reader notices, or an ICMP
                    // unreachable a previous send left, which is one destination's and not the
                    // socket's
                    if let Ok((read, remote)) = reading.recv_from(&mut buffer) {
                        if !backlog.admit(weight(read)) {
                            continue;
                        }
                        let data = buffer.get(..read).unwrap_or_default().to_vec();
                        if postbox
                            .send(Arrival::Plain(made(remote, bound, data)))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            })?;
        Ok((Datagram { socket, open }, bound))
    }

    /// Start a connection to `remote` as `transport`: TCP for [`TransportProtocol::Tcp`] and
    /// [`TransportProtocol::Ws`], TLS checked against `target` for [`TransportProtocol::Tls`] and
    /// [`TransportProtocol::Wss`]. A WebSocket's handshake and frames are the user agent's.
    ///
    /// Returns at once; [`Happening::Connected`] or [`Happening::ConnectFailed`] follows. A
    /// transport already open or connecting under that number is closed first.
    pub fn connect(
        &mut self,
        transport: TransportId,
        protocol: TransportProtocol,
        remote: SocketAddr,
        target: StreamTarget,
    ) {
        let checked = Checked {
            trust: self.config.trust.clone(),
            client: self.config.client_certificate.clone(),
            rules: Some(self.config.domain_rules),
        };
        self.dial(transport, protocol, remote, target, checked);
    }

    /// Start a connection to `remote`, a server that is not a SIP server, as `transport`: TCP for
    /// [`TransportProtocol::Tcp`], TLS for [`TransportProtocol::Tls`], checked against
    /// `server_name` (`None`: the address) by `trust` alone, as HTTPS checks a host. A TURN
    /// server's connection (RFC 8656 §3.1) is one.
    ///
    /// What follows is what follows [`Network::connect`].
    pub fn connect_host(
        &mut self,
        transport: TransportId,
        protocol: TransportProtocol,
        remote: SocketAddr,
        server_name: Option<String>,
        trust: &HostTrust,
    ) {
        let checked = Checked {
            trust: trust.trust.clone(),
            client: trust.client_certificate.clone(),
            rules: None,
        };
        self.dial(
            transport,
            protocol,
            remote,
            StreamTarget::new(server_name, None),
            checked,
        );
    }

    /// Connect on a thread of its own, checked as `checked` says.
    fn dial(
        &mut self,
        transport: TransportId,
        protocol: TransportProtocol,
        remote: SocketAddr,
        target: StreamTarget,
        checked: Checked,
    ) {
        self.close(transport);
        self.serial = self.serial.wrapping_add(1);
        let serial = self.serial;
        self.connecting.insert(transport, serial);
        let tls = matches!(protocol, TransportProtocol::Tls | TransportProtocol::Wss);
        let Checked {
            trust,
            client,
            rules,
        } = checked;
        let patience = self.config.connect_timeout;
        let platform = Arc::clone(&self.platform);
        let postbox = self.postbox.clone();
        let backlog = Arc::clone(&self.backlog);
        let spawned = thread::Builder::new()
            .name("sipral-net-stream".to_owned())
            .spawn(move || {
                let what = format!("{} to {remote}", if tls { "TLS" } else { "TCP" });
                let made = match target.server_name {
                    Some(ref name) if tls => ServerName::try_from(name.clone()).map_err(|error| {
                        Failure::new(
                            TransportErrorKind::Other,
                            TlsFailure::HandshakeRefused,
                            &format!("{what} not tried: {name:?} is not a server name: {error}"),
                        )
                    }),
                    _ => Ok(ServerName::IpAddress(remote.ip().into())),
                }
                .and_then(|name| {
                    connect(&Dial {
                        remote,
                        tls: tls.then_some(TlsDial {
                            name,
                            trust: &trust,
                            pin: target.pin.as_ref(),
                            client: client.as_ref(),
                            platform: &platform,
                            rules,
                        }),
                        patience,
                    })
                });
                let (local, early, line, reader) =
                    match made.and_then(|connection| opened(connection, &what)) {
                        Ok(opened) => opened,
                        Err(failure) => {
                            let _ = postbox.send(Arrival::Stream {
                                serial,
                                happening: Happening::ConnectFailed {
                                    transport,
                                    protocol,
                                    remote,
                                    failure,
                                },
                            });
                            return;
                        }
                    };
                let up = Arrival::Connected {
                    serial,
                    line,
                    happening: Happening::Connected {
                        transport,
                        protocol,
                        local,
                        remote,
                        early,
                    },
                };
                if postbox.send(up).is_ok() {
                    read_stream(reader, &what, transport, serial, &postbox, &backlog);
                }
            });
        if let Err(error) = spawned {
            self.connecting.remove(&transport);
            let _ = self.postbox.send(Arrival::Plain(Happening::ConnectFailed {
                transport,
                protocol,
                remote,
                failure: Failure::of_io("no thread to connect on:", &error),
            }));
        }
    }

    /// Close whatever is open or being opened as `transport`; `false` when nothing was. Nothing
    /// more is heard from it, not even its closing.
    pub fn close(&mut self, transport: TransportId) -> bool {
        if let Some(serial) = self.connecting.remove(&transport) {
            self.abandoned.insert(serial);
            return true;
        }
        if let Some((_, line)) = self.streams.remove(&transport) {
            line.close();
            return true;
        }
        self.datagrams.remove(&transport).is_some()
    }

    /// What writes on the connection open as `transport` without the network: for an audio
    /// thread, which must not wait while the loop's thread sits in [`Network::wait`]. `None` when
    /// no connection is open under that number. Its writes fail once [`Network::close`] has run.
    #[must_use]
    pub fn stream_sender(&self, transport: TransportId) -> Option<StreamSender> {
        self.streams
            .get(&transport)
            .map(|(_, line)| StreamSender(line.clone()))
    }

    /// Write one message on `transport`: to `destination` on a datagram socket, on the connection
    /// otherwise.
    ///
    /// # Errors
    /// [`TransportErrorKind::Closed`] when nothing is open under that number. A connection whose
    /// write fails is closed here, and the failure is the one to tell the user agent. A refused
    /// datagram is one destination's, not the socket's: the transaction's own timer notices it
    /// (RFC 3261 §17), so it is not an error here.
    pub fn send(
        &mut self,
        transport: TransportId,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Result<(), Failure> {
        self.write(transport, destination, payload, None)
    }

    /// [`Network::send`] for a connection whose stall must not hold the caller, a TURN relay's
    /// written to from the thread that also carries signalling: a write under way on another
    /// thread ([`StreamSender::send_within`]) is waited for at most `limit`, and each write of
    /// this one as long, rather than the connection's patience.
    ///
    /// # Errors
    /// As [`Network::send`]; a connection that kept either waiting past `limit` is closed.
    pub fn send_within(
        &mut self,
        transport: TransportId,
        destination: SocketAddr,
        payload: &[u8],
        limit: Duration,
    ) -> Result<(), Failure> {
        self.write(transport, destination, payload, Some(limit))
    }

    fn write(
        &mut self,
        transport: TransportId,
        destination: SocketAddr,
        payload: &[u8],
        limit: Option<Duration>,
    ) -> Result<(), Failure> {
        if let Some(datagram) = self.datagrams.get(&transport) {
            let _ = datagram.socket.send_to(payload, destination);
            return Ok(());
        }
        let Some((_, line)) = self.streams.get(&transport) else {
            return Err(Failure::new(
                TransportErrorKind::Closed,
                TlsFailure::None,
                &format!("nothing is open as transport {}", transport.0),
            ));
        };
        let sent = match limit {
            None => line.send(payload),
            Some(limit) => line.send_within(payload, limit),
        };
        match sent {
            Ok(()) => Ok(()),
            Err(error) => {
                if let Some((_, line)) = self.streams.remove(&transport) {
                    line.close();
                }
                Err(Failure::of_io(
                    &format!("the connection to {destination}"),
                    &error,
                ))
            }
        }
    }

    /// Ask `query` for the caller, tagged `tag`; [`Happening::LookedUp`] follows.
    pub fn look_up(&self, tag: u64, query: Query) {
        let postbox = self.postbox.clone();
        let asked = query.clone();
        self.resolver.look_up_then(query, move |answer| {
            let _ = postbox.send(Arrival::Plain(Happening::LookedUp {
                tag,
                query: asked,
                answer,
            }));
        });
    }

    /// Everything that has arrived, waiting up to `timeout` for the first of it (`None`: until
    /// something arrives). Empty when the time ran out, or a [`Waker`] ended it.
    pub fn wait(&mut self, timeout: Option<Duration>) -> Vec<Happening> {
        let first = match timeout {
            Some(timeout) => self.inbox.recv_timeout(timeout).ok(),
            None => self.inbox.recv().ok(),
        };
        let mut out = Vec::new();
        let Some(first) = first else {
            return out;
        };
        let mut next = Some(first);
        let mut taken = 0_usize;
        while let Some(arrival) = next {
            taken = taken.saturating_add(arrival.weight());
            if let Some(happening) = self.arrived(arrival) {
                out.push(happening);
            }
            next = self.inbox.try_recv().ok();
        }
        // after the whole batch, so that readers that keep reading cannot keep it growing
        self.backlog.leave(taken);
        out
    }

    /// One arrival as the caller hears it, or nothing for news of a closed connection.
    fn arrived(&mut self, arrival: Arrival) -> Option<Happening> {
        match arrival {
            Arrival::Plain(happening) => Some(happening),
            Arrival::Woken => {
                self.woken.store(false, Ordering::Release);
                None
            }
            Arrival::Connected {
                serial,
                line,
                happening,
            } => {
                let transport = transport_of(&happening)?;
                if self.abandoned.remove(&serial)
                    || self.connecting.get(&transport) != Some(&serial)
                {
                    line.close();
                    return None;
                }
                self.connecting.remove(&transport);
                self.streams.insert(transport, (serial, line));
                Some(happening)
            }
            Arrival::Stream { serial, happening } => {
                let transport = transport_of(&happening)?;
                if let Happening::ConnectFailed { .. } = happening {
                    if self.abandoned.remove(&serial)
                        || self.connecting.get(&transport) != Some(&serial)
                    {
                        return None;
                    }
                    self.connecting.remove(&transport);
                    return Some(happening);
                }
                let current = self
                    .streams
                    .get(&transport)
                    .is_some_and(|&(open, _)| open == serial);
                if !current {
                    return None;
                }
                if matches!(
                    happening,
                    Happening::StreamClosed { .. } | Happening::StreamFailed { .. }
                ) {
                    self.streams.remove(&transport);
                }
                Some(happening)
            }
        }
    }
}

/// A UDP socket at `local`, which has to name an interface.
fn bound_at(local: SocketAddr) -> io::Result<UdpSocket> {
    if local.ip().is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{local} is a wildcard address, and what is sent from it has to say where it can \
                 be answered (RFC 3581 section 4, RFC 4566 c=): name the interface"
            ),
        ));
    }
    UdpSocket::bind(local)
}

/// One at the port after `socket`'s, if that is free.
fn bound_after(socket: &UdpSocket) -> Option<UdpSocket> {
    let mut next = socket.local_addr().ok()?;
    next.set_port(next.port().checked_add(1)?);
    UdpSocket::bind(next).ok()
}

/// The transport a connection's happening is about.
const fn transport_of(happening: &Happening) -> Option<TransportId> {
    match *happening {
        Happening::Connected { transport, .. }
        | Happening::ConnectFailed { transport, .. }
        | Happening::StreamData { transport, .. }
        | Happening::StreamClosed { transport }
        | Happening::StreamFailed { transport, .. }
        | Happening::Datagram { transport, .. } => Some(transport),
        Happening::LookedUp { .. } | Happening::Media { .. } => None,
    }
}

/// Read a connection until it ends, posting what it says and how it ended.
fn read_stream(
    mut reader: Reader,
    what: &str,
    transport: TransportId,
    serial: u64,
    postbox: &Sender<Arrival>,
    backlog: &Backlog,
) {
    loop {
        let happening = match reader.next(what) {
            Ok(data) => {
                // nothing more is read until the loop has room for it, and the server's
                // writes wait on TCP's window meanwhile
                backlog.enter(weight(data.len()));
                Happening::StreamData { transport, data }
            }
            Err(Ended::Closed) => Happening::StreamClosed { transport },
            Err(Ended::Failed(failure)) => Happening::StreamFailed { transport, failure },
        };
        let last = !matches!(happening, Happening::StreamData { .. });
        if postbox.send(Arrival::Stream { serial, happening }).is_err() || last {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BACKLOG, Happening, Network, NetworkConfig, StreamTarget, weight};
    use sipral_core::endpoint::{TransportId, TransportProtocol};
    use std::io::Write;
    use std::net::{TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn a_wait_is_ended_from_another_thread_and_once_for_any_number_of_wakes() {
        let mut network = Network::new(NetworkConfig::default()).unwrap();
        let waker = network.waker();
        let since = Instant::now();
        let waking = thread::spawn(move || {
            for _ in 0..1000 {
                waker.wake();
            }
            waker
        });
        assert!(network.wait(Some(Duration::from_secs(60))).is_empty());
        assert!(
            since.elapsed() < Duration::from_secs(20),
            "nothing ended the wait"
        );
        let waker = waking.join().unwrap();
        // the last of them, if it came after the wait, and no more than that
        let _ = network.wait(Some(Duration::ZERO));
        assert!(network.inbox.try_recv().is_err(), "the wakes piled up");
        // and it can be woken again
        waker.wake();
        assert!(network.wait(None).is_empty());
    }

    #[test]
    fn a_pair_of_media_sockets_is_an_even_port_and_the_one_after_it() {
        let mut network = Network::new(NetworkConfig::default()).unwrap();
        let anywhere = "127.0.0.1:0".parse().unwrap();
        for _ in 0..20 {
            let (first, second) = network.open_media_pair(anywhere).unwrap();
            assert_eq!(first.port() % 2, 0, "{first}");
            assert_eq!(second.unwrap().port(), first.port() + 1);
            // both are read, and sent from
            for at in [first, second.unwrap()] {
                network.send_media(first, at, b"here").unwrap();
                let heard = network.wait(Some(Duration::from_secs(10)));
                assert!(
                    matches!(heard[..], [Happening::Media { local, .. }] if local == at),
                    "{heard:?}"
                );
            }
        }
        // the first is worth having where another program holds the second
        let held = (0..100)
            .find_map(|_| {
                let held = UdpSocket::bind("127.0.0.1:0").unwrap();
                let at = held.local_addr().unwrap();
                let before = std::net::SocketAddr::new(at.ip(), at.port() - 1);
                UdpSocket::bind(before).is_ok().then_some((before, held))
            })
            .unwrap();
        assert_eq!(network.open_media_pair(held.0).unwrap(), (held.0, None));
    }

    #[test]
    fn a_loop_that_falls_behind_keeps_no_more_datagrams_than_the_backlog() {
        let mut network = Network::new(NetworkConfig::default()).unwrap();
        let local = network
            .bind_datagram(TransportId(1), "127.0.0.1:0".parse().unwrap())
            .unwrap();
        let flood = UdpSocket::bind("127.0.0.1:0").unwrap();
        let packet = [0_u8; 1200];
        for sent in 0..2 * BACKLOG / packet.len() {
            let _ = flood.send_to(&packet, local);
            // paced, so the reader keeps up and the socket's own buffer drops nothing
            if sent % 64 == 0 {
                thread::sleep(Duration::from_millis(1));
            }
        }
        thread::sleep(Duration::from_secs(1));
        let kept: usize = network
            .wait(Some(Duration::from_secs(10)))
            .iter()
            .map(|happening| match *happening {
                Happening::Datagram { ref data, .. } => weight(data.len()),
                _ => 0,
            })
            .sum();
        assert!(kept <= BACKLOG, "{kept} bytes waited, past {BACKLOG}");
        assert!(kept >= BACKLOG / 4, "only {kept} bytes were kept");
    }

    #[test]
    fn a_loop_that_falls_behind_holds_a_connection_back_and_loses_none_of_it() {
        const SENT: usize = 64 * 1024 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let written = Arc::new(AtomicUsize::new(0));
        let writing = Arc::clone(&written);
        thread::spawn(move || {
            let Ok((mut tcp, _)) = listener.accept() else {
                return;
            };
            tcp.set_write_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            let chunk = vec![0_u8; 64 * 1024];
            while writing.load(Ordering::Acquire) < SENT {
                if tcp.write_all(&chunk).is_err() {
                    return;
                }
                writing.fetch_add(chunk.len(), Ordering::AcqRel);
            }
        });
        let mut network = Network::new(NetworkConfig::default()).unwrap();
        network.connect(
            TransportId(2),
            TransportProtocol::Tcp,
            server,
            StreamTarget::default(),
        );
        let mut heard = 0;
        let mut up = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !up && Instant::now() < deadline {
            for happening in network.wait(Some(Duration::from_millis(100))) {
                match happening {
                    Happening::Connected { .. } => up = true,
                    Happening::StreamData { data, .. } => heard += data.len(),
                    other => panic!("{other:?}"),
                }
            }
        }
        assert!(up, "the connection was never made");
        // the loop reads nothing meanwhile
        thread::sleep(Duration::from_secs(3));
        let before = written.load(Ordering::Acquire);
        assert!(
            before < SENT,
            "the server wrote all {before} bytes to a loop that read none of them"
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        while heard < SENT && Instant::now() < deadline {
            for happening in network.wait(Some(Duration::from_millis(100))) {
                match happening {
                    Happening::StreamData { data, .. } => heard += data.len(),
                    // the server's close, once it has written everything
                    Happening::StreamClosed { .. } => {}
                    other => panic!("{other:?}"),
                }
            }
        }
        assert_eq!(heard, SENT);
    }
}

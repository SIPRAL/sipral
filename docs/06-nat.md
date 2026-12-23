<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# sipral-nat: traversal

## The order that matters

Most of the NAT problem in SIP telephony is solved before ICE is reached:

1. **`rport` on every request** (RFC 3581), and honour `received`. The registrar
   tells us where we actually appear from.
2. **Symmetric RTP with latching** (RFC 7362 describes the technique from the
   media relay's side; an endpoint applies the same rule). Send from the receive
   port, learn the peer's real address from the first valid packet.
3. **Keepalive** frequent enough to hold the binding: a double-CRLF every 25 s
   on a stream transport (`EndpointConfig::keepalive_interval`); on UDP, the
   STUN Binding refresh when STUN is on, and — for an account STUN showed to be
   behind a NAT — a double-CRLF datagram to its registrar every 20 to 25 s, so
   that a NAT filtering by address and port still lets the registrar's INVITE
   in (*Refresh*, below); otherwise only the registration's own refreshes; and
   RTP itself once media flows.
4. **STUN** where the local address must be known before media starts.
5. **TURN** as the relay of last resort.

Steps 1 to 3 are in phase 1. Steps 4 and 5 are in the facade and the C ABI, off
unless asked for: see *STUN, from a softphone behind a NAT* and *TURN* below.
A relay is used only as a call's relayed ICE candidate, and it reaches its
server over UDP, TCP or TLS — the last two for the network that lets no UDP
out (*Over TCP or TLS*, below).

That is a deliberate ordering, not a refusal. Full ICE — gathering, checks,
nomination, role conflicts, restarts, consent — is written on top of the pieces
here, described under *ICE, full role* below, and reached from a call through
`IcePolicy` on the codec catalogue. The place it earns its keep is a phone on
a carrier-grade NAT, or a peer that requires it; on a desktop whose peer is a
carrier it adds setup time and packets for nothing, and it stays off there by
default — which is the default everywhere, since a policy is per call and this
one starts off.

### ICE-lite is for one of the two products, not both

RFC 8445 Appendix A is unambiguous: a lite implementation "is only appropriate
for devices that will *always* be connected to the public Internet and have a
public IP address", and "ICE will not function when a lite implementation is
placed behind a NAT". Advertising `a=ice-lite` from behind a NAT is worse than
advertising no ICE at all — the peer stops doing the work that would have found
a path, and commits to host candidates that are unreachable.

So the switch is not a preference:

| Deployment | ICE |
|---|---|
| Headless agent on a server with a public address | `a=ice-lite` (`IcePolicy::Lite`; `SIPRAL_ICE_LITE` over the C ABI). A full-ICE peer, typically a WebRTC gateway, can then complete a session against it — which is the entire reason the role exists here |
| Softphone behind a NAT | None by default. No `a=ice-lite`, no candidate lines. `rport`, symmetric RTP with latching and keepalive are what carry that path, and steps 1 to 3 above are what make them enough |
| Phone on a carrier-grade NAT, or any endpoint whose peer requires ICE | Full ICE with TURN, phase 4, switched on per stack or per call. Off by default everywhere else |

The endpoint does not guess which it is. A public address is not something a
host can read off an interface — a machine with a private address and a 1:1 NAT
in front of it has one, and a machine with a routable address in a filtered
network does not — so the build says, and the default is off.

## The default profile, and what each option costs on the wire

The deployment this stack is aimed at is a softphone behind consumer NAT
talking to an Asterisk-family PBX. That is not one deployment among several to
be catered for evenly — it is the overwhelming majority, and the defaults are
chosen for it rather than for the general case.

**What is on, and why it is the right default there:**

| Mechanism | Default | On the wire |
|---|---|---|
| `rport` on every `Via` (RFC 3581) | **on** | 6 bytes per request |
| Symmetric RTP with latching | **on**, not configurable | nothing |
| Double-CRLF keepalive on a stream | on where there is a stream | 4 bytes per 25 s |

**What is off, and why:**

| Mechanism | Default | On the wire if turned on |
|---|---|---|
| ICE, in any role | **off** | **143 bytes** for the ICE attributes with one candidate (ice-lite, credentials, options and the candidate line), and one candidate line more per extra candidate, plus a round of checks before the first audio packet |
| STUN | off | one 28-byte Binding request per socket (the header and FINGERPRINT), again every 25 s on the signalling socket; nothing on a request; and, for an account the answer shows behind a NAT, 4 bytes to its registrar every 20 to 25 s (the registrar keep-alive, on with STUN unless `registrar_keepalive` turns it off) |
| TURN | off | a 4-byte channel header per media packet on a relayed pair, 36 bytes of Send indication until the channel is bound; one more candidate line; an Allocate (two round trips) before the offer |

The 143 is measured, not estimated, and pinned by
`what_declaring_ice_costs_on_the_wire` in `crates/sipral-nat/src/ice/sdp.rs` so
that this table cannot quietly stop being true. It is the floor: one address,
one component, one candidate. The most the facade offers is three — the host
candidate, a server-reflexive one and a relayed one, on one component, since
offering ICE asks for `a=rtcp-mux` — and the whole INVITE that carries them is
measured against the 1300 bytes RFC 3261 §18.1.1 lets a request take over a
datagram by `an_invite_with_every_candidate_is_measured_against_the_datagram_floor`
in `crates/sipral/src/tests.rs`: every codec the default catalogue offers
(Opus, G.722, PCMU, PCMA, and telephone-event on each of the two clocks they
run on, RFC 4733 §2.5.1.2), SRTP, the three candidates, and
the headers every INVITE this stack writes carries (`Via` with `rport`,
`Contact`, `Supported`, `Allow`, `Session-Expires`), from test addresses in
the documentation ranges. Keyed by SDES, whose offer names two suites and so
carries two `a=crypto` lines, it is **1428 bytes**, 128 over; keyed by
DTLS-SRTP, with its `a=fingerprint` and `a=setup`, it is **1391**, 91 over.
Those are the INVITEs written in full. Before it asks for a stream the
endpoint writes a request that is over the floor compact
(`DatagramLimit::compaction`): RFC 3261 §7.3.3's one-letter field names, no
space after a colon, lists of tokens without spaces, and, when that is not
enough, no `Allow`. Both INVITEs go over UDP that way, the SDES one at
**1278 bytes** and the DTLS-SRTP one at **1241**. Under
`Compaction::Never` the endpoint sends neither on UDP — it answers
`NeedsStreamTransport` and asks for a stream, as it does for any request still
past the floor. The test holds the full sizes between 1301 and 1450 and the
compact ones between 1150 and 1300, so none moves far without this paragraph
being read again. Three things the measurement leaves out push a real INVITE further:
longer addresses than the documentation ranges' (up to six bytes more for each
of the dozen an INVITE names), a longer user and domain, and the credentials
on the retry after a digest challenge, which are a couple of hundred bytes by
themselves. A deployment that offers ICE with a relay therefore needs a stream
for its signalling. That is not hypothetical: a request that outgrew its path
and was silently dropped by a NAT is the most expensive failure this project has
a record of, and NAT-traversal attributes were four hundred of the bytes that did
it — against a peer that did not speak the protocol at all.

Which is the rule the table exists to state: **a mechanism that only helps
against a peer that supports it is negotiated or detected, never assumed.** ICE
against a PBX that learns the caller's real address from the media it receives
buys nothing and costs the call.

**Off has to be a decision, not an accident.** The facade reaches the full
agent now — `IcePolicy` on `CodecCatalog`, `SIPRAL_ICE_*` in the header — and
the default is still the table above. The switch decides what an offer
carries; the feature `ice` decides whether the agent is compiled in at all,
and `Capabilities::ice` says which before a call is placed.

What the switch turns on is a host candidate, a server-reflexive one beside it
when the call's media socket was mapped by STUN first (below), and a relayed
one when the socket was given a relay on a TURN server first ([TURN](#turn)).
The agent itself is configured with no STUN and no TURN server. That cut is
what keeps an offer a single pass of work — with no server to wait for,
gathering finishes before the call that started it returns — so neither the
Rust API nor the C ABI grew a two-phase description to accommodate it. The
reflexive candidate costs one more candidate line (tens of bytes, its related
address included); it does not cost a second
question to the server, because it is the answer the stack already has for the
`c=` line a peer without ICE reads. The relayed one is asked for before the
call in the same way, from the same socket.

**A peer that does not do ICE is not a peer that loses its call.** Three
conditions each drop the agent and leave the stream on `c=`/`m=` and symmetric
RTP: a description with no ICE attributes at all, credentials without a single
candidate line, and a description whose own default destinations are missing from
its candidate lines — RFC 8839 §4.2.5's ICE mismatch, which is what an ALG
rewriting `c=` and the `m=` port without touching `a=candidate` looks like
from this end. RFC 8445 §2.6 requires the fallback, and without it turning ICE
on against an Asterisk with `ice_support=no` — its default — would turn a call
that works into a call with no audio. An offer in mismatch is answered with
`a=ice-mismatch` and no ICE lines (RFC 8839 §5.3), so that its sender falls
back too, and a stream that started without an agent is described without ICE
in later offers and answers. The same holds in the middle of a call: a far end
that describes itself again without ICE, as a B2BUA does when it puts somebody
else on, has the agent dropped, its relay given back and the audio sent where
the new description says. `IcePolicy::Required` is the setting for
a deployment that would rather have neither: it ends the media with
`MediaError::IceRequired` instead of falling back, and refuses such a change
with 488. A browser that hides its addresses behind names is not a fourth
condition: nothing can be paired from its candidates, but it checks, and its
checks bring the address.

Two things follow from having the agent, and both are visible from outside.
Offering ICE asks for `a=rtcp-mux` whatever the catalogue said, because a
stream with a second component needs a second address and the facade knows
one; a peer that takes the attribute back out is `MediaError::IceNeedsRtcpMux`
rather than a stream with an unaddressable half. And the latches follow the
pair the agent selects, symmetric RTP's and the DTLS-SRTP handshake's alike:
the agent has already checked that path with a signed transaction, and a latch
is the poor version of the same question — leaving either armed on the old
address would cut the audio, or the handshake, for good the first time a
mid-call re-selection moved the pair. Before the first selection RTP's latch
does not hold at all, for the reason under [ICE, full role](#ice-full-role):
the far end may send on any pair it has proved. A handshake record is taken
from a proved address only: until a signed check has come from an address, or
been answered there, a record from it is dropped, and the far end sends its
flight again.
The two minutes a handshake is given start with the first path, so one that a
restart finds late can still key the call.

The handshake's latch still does its own work on every call that is not using
ICE, which is most of them. A DTLS-SRTP handshake is authenticated by a
fingerprint the signalling carried, and the fatal alert that can end it
arrives before there is any key to authenticate *it* with. The media session
latches on the address the first handshake record came from — only from the
host the signalling named, any port on it, the rule RTCP already keeps — and
refuses every other; a far end that moves its media address in a
re-negotiation opens it again. This end's own flights go to that address
while the stream has no RTP latch, which it cannot have before there are keys,
so a far end whose port the path moved is still answered. It narrows the race
and does not close it: without ICE, a far end behind a NAT that hides its
address is one this end cannot key by handshake at all, and an attacker who
can send from the far end's own address can still win the latch. Closing both
is what the candidate exchange is for (`docs/20-security-model.md`), and now
there is one.

## The address this end advertises

Before any NAT, the address in a `Contact`, a `Via` and an SDP `c=` line has
to be one the peer can reach from where it is. Two mistakes are common enough
to be refused rather than documented. **A loopback address is never
advertised to a peer on another machine**, and the unspecified address never
in a `Contact`: the request that would carry one is not sent, and the caller
hears why — `UaError::UnreachableAddress` in Rust,
`SIPRAL_STATUS_UNREACHABLE_ADDRESS` over the C ABI, and
`RegistrationFailure::UnreachableContact` for a REGISTER the stack sends on
its own. **A socket bound on every interface advertises the route's
address** toward the peer, the one the operating system would send from:
`sipral::advertised_address(bound, peer)`, `sipral_advertised_address` in C,
which asks the system for the route and sends nothing (and asks again when the
answer is the wildcard itself, which macOS gives now and then under load). The idiomatic layers build on it: a
stack given no bind address listens on every interface and advertises the
route toward its first account's server, each later account the route
toward its own, and each call's media socket the route toward its far end,
so an application that names nothing is reached from a PBX on the network
and from a peer on loopback alike (`docs/08-ffi.md`, "What ABI 0.34 added").
What the route gives is still the local address; behind a NAT, STUN below
is what finds the public one.

The default stays the wildcard, rather than a socket bound at the route's
address, for four reasons. The stack's socket is bound when the stack is
made, before any account names a server, so there is no route to bind to
yet; binding at the first account would move the socket under whatever was
already listening on it. A second account whose server is reached another
way — one over a VPN, one on the office network — is answered from the
same socket only when that socket is on every interface. A network change
that keeps the socket's address (a second interface coming up) needs
nothing done to a wildcard socket, where a socket on one address loses
every peer that reaches the machine on the other. And the prompt it was
meant to spare is not spared: the macOS application firewall asks about an
application that accepts incoming connections whatever address it listens
on, and Windows Defender asks for any socket bound to an address other
than loopback. An application that wants one interface names it with
`bindHost`; after a network change the Swift, Kotlin, .NET and Python
layers bind the UDP socket again at the new address on the same port, and
say when that port was taken there (`keptSignallingPort`). A stack given no
bind address keeps its wildcard socket across the change and goes on choosing
its own address: the route toward its first account's server again, and each
account's toward its own, so a server reached over a VPN is still told the
VPN's address after the Wi-Fi under it changes.

## STUN

RFC 8489, and RFC 5389 compatibility for servers that have not moved.

Binding requests, `XOR-MAPPED-ADDRESS`, `FINGERPRINT`, long-term credentials with
`MESSAGE-INTEGRITY` and `MESSAGE-INTEGRITY-SHA256`, and the retransmission
schedule from the RFC. Multiplexed on the RTP socket, demultiplexed from RTP by
the first two bits.

No NAT type classification. RFC 5389 removed it when it obsoleted RFC 3489: the
classification algorithm proved faulty because real NATs do not fit the classic
types, and the technique was too brittle across the variety of devices in the
field (RFC 5389 §2 and §19).

### STUN, from a softphone behind a NAT

`rport` and symmetric RTP carry a path when the far end corrects what it was
told. STUN is for the far end that does not: a registrar with no NAT helper
that sends the INVITE to the `Contact` it holds, a peer that sends its audio
to `c=` and nowhere else. For those this end has to write its public address
in the first place, and a Binding request from the socket in question is how
it learns it. Off by default everywhere; on with `nat = SIPRAL_NAT_STUN` and a
`stun_server` (an `ip:port`, not a name) in `sipral_stack_config_t`, or with
`sipral::Mappings` from Rust; the Swift layer takes it as
`SipralStack(stunServer:)` and the Kotlin one as
`SipralClient.open(stunServer = ...)`, each with `ice` and a TURN server
beside it, and each runs the media socket's side of it for the application
(`docs/08-ffi.md`, "Behind a NAT").
`Capabilities::stun` and `SIPRAL_FEATURE_STUN` say whether the build has it.

The decisions, and why each one is what it is:

- **Where the transaction lives.** In `sipral::Mappings`, sans-I/O like
  everything else: it hands out datagrams for the application's socket to send
  and takes back what arrives, and it reads no clock. One transaction per
  socket against one server, because each socket is its own NAT binding and a
  NAT that maps them to different public ports — most do — answers
  differently for each. The C ABI keeps one on the stack.
- **Which address goes where.** The signalling socket's answer goes into the
  `Contact` of every account on that transport whose `Contact` names the
  socket's own address (`UserAgent::readdress`), and a media socket's answer
  into the `c=` line and the `m=` port of the call described on it
  (`CallMedia::public_address`). They are never mixed: the SIP socket's
  mapping says nothing about the RTP socket's. The `Via` `sent-by` stays the
  local address. `rport` already brings the response back along the path the
  request took, and a `Via` naming an address this host does not own is a lie
  a strict server can catch.
- **How the signalling socket is sent from.** Its requests leave through the
  transport's own queue (`sipral_stack_poll_transmit`) and its answers come
  back through the transport's own receive call, taken out before the SIP
  parser sees them. An application's loop does not change at all.
- **How a media socket is sent from.** It is the application's, bound for one
  call, and it exists before the call does. So the application names it
  (`sipral_stack_nat_map`), sends what `sipral_stack_poll_stun` hands out from
  it — the record says which socket, since sending from any other learns the
  wrong mapping — and hands back what arrives, the first answer being
  `SIPRAL_EVENT_KIND_NAT_MAPPING`. That is the one wait
  STUN adds, and it is the application's, before the call: the offer itself is
  still written in one pass. A call described on a socket still being asked
  about is refused with `SIPRAL_STATUS_WRONG_STATE` rather than written with an
  address nobody outside can reach. The answer is spent by the call it
  describes; a socket used again is asked again.
- **How long to wait.** Four requests at RFC 8489's 500 ms RTO and two more
  seconds for the last: five and a half seconds, the same order as ICE's own
  gathering timeout. The RFC's default Rc of seven waits 39.5 seconds, which
  for the first answer is a REGISTER or a call held that long for a server that
  is not there.
- **When the server does not answer.** With more than one server named,
  the next one is asked; see "More than one server" below. With none left,
  the socket is described by its own address, exactly as it would have been
  with STUN off — the fallback is the configuration that already worked —
  and the event says so.
- **Refresh.** The signalling socket is asked again every 25 seconds for as
  long as it is bound: the figure the endpoint's own stream keepalive uses,
  short enough for the NATs that release an idle UDP mapping after thirty
  seconds, which RFC 4787 §4.3 forbids and which are deployed all the same.
  The same request is the keepalive: RFC 5626 §4.4.2's STUN keepalive is this
  exchange addressed to the edge proxy, and this one is addressed to the STUN
  server, which keeps the mapping open for a NAT whose mapping is
  endpoint-independent (RFC 4787 REQ-1). It does not open a NAT's filter
  towards the registrar. Behind a NAT that filters by address and port
  (RFC 4787 §5), a call reaches the phone only while that filter is open,
  and only from the address and port the phone's REGISTER went to: on the
  Android emulator behind its own NAT and a VPN's (`docs/15-mobile.md`),
  Asterisk's INVITE rang the phone two and a half minutes after the REGISTER
  and was dropped five and a half minutes after it, and it was dropped
  whenever Asterisk sent it from a port other than the one the phone had
  registered to, which a registrar behind a port translation of its own does
  unless the translation is one to one. So every account whose `Contact` an
  answer moved onto an address that is not the socket's own — the one fact
  that says it is behind a NAT — sends its registrar a double CRLF, alone in
  a datagram, every 20 to 25 seconds while it holds a binding or is getting
  one (`sipral_ua::keepalive`, `UserAgent::keep_registrar_flows_alive`,
  `sipral_stack_config_t::registrar_keepalive` and `registrar_keepalive_ms`,
  from one to 120 seconds). RFC 5626 §3.5 names a STUN request for a UDP
  flow's keep-alive, so that the pong also says whether the mapping moved;
  Asterisk answers no STUN on its SIP port and no registrar pongs a CRLF on
  UDP, so a STUN request there buys nothing a CRLF does not, and the mapping
  moving is caught by the refresh above, which the STUN server does answer.
  The registrar drops the datagram (RFC 3261 §7.5), and the NAT has seen the
  phone send to the registrar's address and port, which is all its filter
  asks. Nothing is sent while the stack is suspended: a phone that sleeps is
  woken by a push (RFC 8599) and registers then. `scripts/lab.sh nat-idle`
  is the proof: a call placed 330 seconds after the REGISTER, behind the
  lab's filtering NAT, rings with the keep-alive on and is dropped at the NAT
  with it off. That rule needs STUN to see the NAT, and a stack given no STUN
  server sees none: an account can instead be given an interval of its own
  (`Account::keepalive`, one to 120 seconds, off by default), and is then
  kept open at it whatever STUN found, on any transport — the double CRLF
  above on UDP, and on TCP or TLS the endpoint's own ping and pong (RFC 5626
  §4.4.1) at the account's interval rather than at its 25 seconds. A trunk
  given one keeps its outbound proxy's flow open the same way. A media
  socket is asked on the same schedule while it waits for its call — an
  application that maps the next call's socket when the last call ends may
  place that call many minutes later, and nothing else crosses the binding in
  between, so the answer a call is described with is never older than one
  refresh. At most one request per socket waits in `sipral_stack_poll_stun`'s
  queue. Once a call runs on it, RTP every frame and RTCP every few seconds
  hold its binding, a STUN request beside them would only compete with them
  for the same mapping, and the socket is asked nothing more.
- **When the mapping changes.** A refresh that answers with a different
  address is `SIPRAL_NAT_MAPPING_MOVED`. For the signalling socket every
  account is moved onto the new address and each one holding a binding, or on
  its way to one, registers it at once, superseding the one in flight. The
  `Contact` it replaces is first removed with `expires=0` in a REGISTER of its
  own, so the registrar drops the old binding instead of forking calls to it
  until it expires (RFC 3261 §10.2.2), and the new one is added once that is
  answered, whatever the answer. That includes the private address a REGISTER
  sent before the first answer arrived. The two never share a request:
  Asterisk's `rewrite_contact`, on by default for FreePBX extensions behind a
  NAT, rewrites a REGISTER's `Contact` to the source address (18.9 and 22.10
  rewrite the first one; a removal that comes first is rewritten too), so an
  old one sent from the new socket can name the new binding. Sent on its own
  and first, whatever it removes is added back by the REGISTER after it; in
  the same request as the add it could leave nothing bound. On 21 October
  2026 a phone on Asterisk 18.9 lost its new binding to a REGISTER sent right
  after a move and read a 200 listing no `Contact` as registered. For the same reason an old
  `Contact` the registrar's last 2xx did not list as it was sent, while it
  listed others, is not removed at all: the registrar holds it under another
  address, and a removal rewritten the same way would name the binding it is
  keeping; `remove_existing`, or the binding's own expiry, takes the old one
  away. The old `Contact` goes as
  its URI alone, without `+sip.instance`: RFC 3261 §10.3 matches a removal to
  a binding by URI, but Kamailio matches by instance. A 2xx that lists no
  `Contact` at all (§10.2.4 says it lists what is bound) is asked once more
  before the account reads as registered; a registrar that never lists any is
  believed the second time. For a media socket still waiting, the call is
  described by the new address. A call already up on a moved account, when
  the move is from one public address to another — the NAT itself handing
  the socket another port, not the first answer — is asked for a new address
  with `SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED`, the event a network change
  gives (`UaEvent::CallAddressWanted`). The far end still sends its requests
  to the old `Contact` (RFC 3261 §12.2.1.2) and its audio to the old media
  mapping, which a NAT that lost one mapping has most likely lost too, and a
  far end that does not latch onto where the audio now comes from — Asterisk
  without `rtp_symmetric` — sends it nowhere. The application answers as it
  does after a network change: a new media socket, named with
  `sipral_stack_nat_map`, and `sipral_call_media_readdress` with its public
  address, whose re-INVITE moves `c=` and `m=` and carries the account's new
  `Contact`, the target refresh RFC 3261 §12.2 describes. A call that is not
  moved still switches `Contact` at its next re-INVITE or UPDATE — a hold, a
  resume, the session timer's own refresh. A media mapping is not watched
  during a call: RTP holds it, and the signalling socket's refresh is what
  notices a NAT that moved. Rebinding a transport at the same address — what
  an application does after a network change — asks again at once rather
  than at the next refresh. `scripts/lab.sh nat-lose` is the proof: behind
  the lab's NAT, registered, the NAT's table flushed and the call 35 seconds
  later arriving, the registrar keep-alive having opened the way in again;
  the NAT moving the signalling socket to another port, the stack
  registering there once the refresh saw it, the old binding taken back, and
  the call to the new binding arriving; and in a call to Asterisk's echo, the
  echo surviving a flush as it is, and after a move to other ports coming
  back only once the call was asked for and given a new address, the far
  end's BYE then reaching the new `Contact`.
- **Multiplexing.** A call described by a public address asks for
  `a=rtcp-mux`, because one mapping describes one port. A far end that
  declines sends RTCP to the public port plus one, which a NAT that keeps ports
  in step maps and another does not; what is lost then is the reports, never
  the audio. The other way round, a far end behind a NAT of its own that
  declines `rtcp-mux` and writes its private address into `c=` is sent its
  reports where its own come from once one has, and before that to the host
  its audio comes from, at the RTCP port it described.
- **With ICE on.** The same public address is the call's server-reflexive
  candidate (RFC 8445 §5.1.1.2), with the host candidate as its base and
  related address, and the default candidate RFC 8839 §4.2.1.2 puts in `c=` —
  so a peer running §4.2.5's mismatch check finds it among the candidates. The
  agent is not asked to query the server a second time. An address equal to
  the host's own — a host with no NAT in front of it — adds nothing, as §5.1.3
  asks.
- **Who is believed.** Only a configured server's address, only the one the
  socket's own transaction asked, and only an answer carrying the id of a
  request this end sent. A late answer from a server the socket has since
  moved off is taken off the wire and believed by nobody. The ids come from the
  media engine's generator, the one SRTP keys come from: an attacker off the
  path who could guess one could answer first and have this end advertise an
  address of the attacker's choosing, in every `Contact` and every offer. A
  400 is the server's refusal and ends the request at once (RFC 8489 §6.3.4):
  the rule that discards an unsigned one belongs to the long-term credential
  mechanism (§9.2.5), which a mapping asked without credentials does not run,
  and it would protect nothing there, since nothing an unauthenticated
  exchange receives can be told from what anyone on the path writes.

### More than one server

A public STUN server is somebody else's machine, and it goes away without
notice; a softphone configured with one server and no second has lost its
public address the day that server does. So the stack takes an ordered list:
`stun_fallbacks` beside `stun_server` on `sipral_stack_config_t` (`host:port`
addresses separated by commas, appended at the tail in 0.30), or
`Mappings::fallbacks` from Rust, and `stun_fallbacks` / `stunFallbacks` in
the four idiomatic layers.

- **When to move.** A transaction that ends without an address — no answer in
  the five and a half seconds above, or a refusal, since a server that answers
  without an address is no more use than a silent one — moves every socket
  asking that server to the next one in the list at once, not only the socket
  that found out, so a second socket does not spend its own five and a half
  seconds on a server already known to be gone.
- **Back-off.** The server that failed is passed over for thirty seconds —
  past the twenty-five-second refresh, so the refresh straight after a
  failure goes to the server that took over — then twice as long each time it
  fails again, up to ten minutes. An answer from it clears that.
- **Coming back.** Only a signalling socket's refresh goes back to a better
  server once its back-off is over; a media socket, whose first answer a call
  is waiting for, asks the server in use. A better server that recovers is in
  use again within one refresh of its back-off ending, and no call ever waits
  on finding out.
- **What is said.** `SIPRAL_EVENT_KIND_STUN_SERVER` (46, `MappingEvent::ServerChanged`)
  when the server in use moves, with the one before it, and
  `SIPRAL_STUN_SERVER_STATE_ALL_FAILED` (`MappingEvent::ServersFailed`) when
  every server of the socket's address family has failed and each is backing
  off — said once, until one answers again. The sockets then keep what they
  learned, or are described by their own address, and refreshes go on asking
  the server whose back-off ends first.
- **Changing the list on a running stack.** `sipral_stack_stun_servers`
  (`Mappings::set_servers`) replaces the list without creating the stack
  again: every socket kept mapped is asked of the new first server at once,
  what each learned stands until it answers, and a server kept from the old
  list keeps its back-off, so naming the list again does not make a dead
  server look alive. On a stack created with `SIPRAL_NAT_OFF` it starts STUN
  on the main transport; an empty list stops it, moving every account's
  `Contact` back to its socket's own address.
- **Address families.** A socket is asked of the servers of its own family,
  in list order; an IPv6 server further down the list is the first an IPv6
  socket asks, and an IPv4 one is never tried for it.

`scripts/lab.sh robust` runs the NAT pair's call with the first server dead:
both ends move to coturn, say so, and the call crosses both NATs.

## TURN

RFC 8656. Allocate, refresh, permissions, channel binding for the data path
because the 4-byte channel header beats the 36-byte Send indication on every
packet.

TCP and TLS to the TURN server, for a corporate network that lets nothing out
but 443, is what this component is ultimately for, and a call uses them the
way it uses UDP: see *Over TCP or TLS* below.

`TurnClient` is not told the server's address, so whoever holds it hands in
only what came from there: ChannelData and Data indications carry no proof of
who wrote them beyond the relay's 5-tuple. The full ICE agent does. Long-term
credentials follow RFC 8489 §9.2: the first request goes out bare, and its
401 is answered once, echoing the realm and nonce back with
MESSAGE-INTEGRITY; a 438 is answered once per new nonce and at most three
times. A 401 to a request that already carried MESSAGE-INTEGRITY — a Refresh,
or anything sent once the allocation is authenticated — is not answered the
same way: §9.2.5 says "the client MUST NOT perform this retry if it is not
changing the USERNAME, USERHASH, REALM, or its associated password from the
previous attempt," and resending the same credentials to the same realm again
would do exactly that, so the transaction ends with
`TurnError::Unauthenticated` at once instead of retrying — the common cause
in production is ephemeral credentials that have expired, and the
application needs to hear that now, not after a pointless round trip. A 401
naming a *different* realm still changes what the derived password is, so it
still gets its one retry. The derived key is overwritten as it is
dropped, with the password's own best effort — no volatile write without
`unsafe`, and a move leaves the bytes it moved from — and neither it nor the
password reaches a `Debug`.

### Credentials that expire

A TURN server run beside a web service usually hands out time-limited
credentials rather than accounts: coturn's `use-auth-secret`, which its
documentation calls the TURN REST API, takes a user name of the form
`<expiry>:<user>`, the expiry in seconds since 1970, and a password that is
the Base64 of an HMAC-SHA1 of that user name under a secret the server and
the web service share. Two things then happen at the expiry, and they are
not the same thing.

- **An allocation outlives its credential.** RFC 8656 §5 requires every
  request after the Allocate to carry the user name that created the
  allocation, and a server answers any other with 441, so no credential
  handed in later could be used on it anyway — and since the expiry is part
  of the user name, the next credential is always another user name. coturn
  keeps a session's original password for as long as the session is
  maintained, its documentation says, and in the lab it takes requests
  signed with an expired credential on the allocation it made. So
  the client keeps the credential each allocation was made with, through
  every Refresh, CreatePermission and ChannelBind and through every 438 that
  hands it a new nonce, and a call keeps its relay to the end.
- **A new allocation does not.** An Allocate under an expired user name is
  answered 401 ("credentials ... have expired", coturn logs), which the
  client cannot answer again with the same credential (RFC 8489 §9.2.5), so
  the socket gets `SIPRAL_EVENT_KIND_NAT_RELAY` with code 401 and a call on
  it goes without a relay. An application whose stack lives longer than its
  credential hands in the next one before the old one expires:
  `sipral_stack_turn_credentials` in C (ABI 1.16), `Relays::set_credentials`
  in Rust, and the Swift, Kotlin, .NET and Python layers' own setters
  (`docs/08-ffi.md`, "What ABI 1.16 added"). Only relays allocated after it
  take it.

`scripts/lab.sh turn-expiry` is the proof of both, below.

### Joined to a call

The facade reaches it the way it reaches STUN: the application asks before the
call, from the socket the call will use, and hands the answer to the call.
`sipral::Relays` allocates a relay on one TURN server for each media socket it
is given — `MediaEngine::relays` draws its transaction ids from the engine's
own generator, since a guessed id is a forged Allocate response naming a relay
of the attacker's choosing — the application's socket sends what it hands back
and hands in what arrives, and `CallMedia::relay` gives the finished
allocation to the call. The C ABI does the same with `turn_server`,
`turn_username` and `turn_password` beside `stun_server`: every socket
`sipral_stack_nat_map` names gets a relay too, through the same two calls
that carry its Binding request, and `SIPRAL_EVENT_KIND_NAT_RELAY` says what
the server gave (`docs/08-ffi.md`). One coturn is usually both servers, from
one address; a Binding answer goes to the mapping and every other answer to
the relay. `turn_server` is accepted only together with `SIPRAL_NAT_STUN`,
needs `turn_username` and `turn_password`, and is refused with
`SIPRAL_STATUS_NOT_SUPPORTED` in a build without `SIPRAL_FEATURE_ICE`.

Before the call, and not by the agent while it gathers, for the reason the
reflexive candidate above is: an Allocate under long-term credentials is two
round trips, the first answered 401, and an agent that ran them would hold the
offer until they came back — the two-phase description the STUN step avoided,
and still avoids. An application that allocates when it binds the socket, while
the user is still dialling, has the relay when the offer is written.

Under a full `IcePolicy` the relay is the call's relayed candidate
(`IceAgent::add_relayed`), with the server-reflexive address the Allocate
response named beside it; that address also goes into `c=` and `m=` when the
call was not given a STUN answer, since it is the same answer from the same
socket. The relayed address is never the default candidate, although RFC 8445
§5.1.4 recommends it: a peer that does no ICE drops the agent — the fallback
above — and with it every permission the relay would need before anything the
peer sent reached this end, so `c=` naming the relay would hand that peer an
address that delivers nothing. ICE ranks a relayed candidate last (type
preference 0), and uses it only when nothing cheaper answers.

From the description on the allocation is the agent's, exactly as one it had
gathered: a permission for every address among the peer's candidates as soon
as they arrive, a channel bound for the pair it uses (Send indications until
the binding is confirmed), the allocation, the permissions and the channel
refreshed before they lapse, and a Binding indication towards the server every
Tr so that the NAT binding under all of it survives. It is given back — a
Refresh with a lifetime of zero (RFC 8656 §8) — three seconds after ICE
concludes on a pair that does not use it (RFC 8445 §8.3.1), when the call
ends — unless another branch of a forked call still holds it, below — and at once
when the call cannot use it: a peer that answered without
ICE, a catalogue that offers none, the lite role. A relay left to lapse holds a
port and the account's quota on the server for up to ten minutes, and a user
whose quota is a handful of allocations cannot place the next call until then.
What the giving back sends leaves among the call's farewells
(`MediaEngine::poll_farewell`, `sipral_stack_poll_farewell`), from the call's
own socket.

The Refresh is a request like any other, and a server may answer it with a
438: the nonce went stale since the call's last request, a minute or more
before. RFC 8656 §8.3 has the client send it again under the new nonce, and
a Refresh nobody is left to read the answer of leaves the allocation to lapse
instead. So the deletion outlives the call. The agent's client goes, with
the Refresh in flight, to the stack's relays (`IceAgent::into_releasing`,
`MediaEngine::poll_releasing_relay`, `Relays::see_off`), which hear the
answer, send the Refresh again after a 438 and retransmit it as any request
until the 39.5 s a request waits (RFC 8489 §6.2.1); a deletion given back on
a socket with no call, by `Relays::release`, is followed the same way. Until
then the socket stays open: `Relays::holds` says so in Rust,
`sipral_stack_nat_held` in C, and what arrives on it goes to
`Relays::receive` or `sipral_stack_receive_stun` — an ended call's
`sipral_media_receive` answers `SIPRAL_STATUS_WRONG_STATE` for it. Usually
that is one round trip, two after a 438. The Python, .NET, Kotlin and Node.js
layers and the networking component keep the socket open themselves and
close it once the server has answered; a socket asked for a new relay before
then asks once the old one is gone, since the server knows an allocation by
its 5-tuple (§2.2).

A description that is refused — the user agent will not place the call or the
transfer, or a ring or an answer is refused before it is sent — sent nothing
that named the relay, so there is nothing to undo on the server and no reason
to spend a round trip deleting what the next call on the socket can use. The
engine hands the allocation back whole (`MediaEngine::poll_returned_relay`,
taken out of the agent it was drawn into with `IceAgent::into_relays` when it
got that far), and `Relays::put_back` keeps it alive for the socket it came
from, as if it had never been taken; the C ABI does both itself. The answer
to a call already rung with media is the same case: its 200 OK carries the
description the 183 did, so a relay handed to `MediaEngine::answer_with` then
was named by nothing that left, and comes back whole the same way. A socket
that will carry no call after all gives its relay back with
`Relays::release`, or `sipral_stack_nat_unmap` over the C ABI. Destroying a
C ABI stack sends nothing — the stack owns no socket — so an allocation still
held then lapses at the server in its lifetime: an application that must leave
none behind hangs up its calls, unmaps its sockets, sends what that hands out,
and destroys the stack after.

The credential is a `LongTermCredentials` from the moment it is read: its
password is overwritten when it is dropped, with the same best effort as the
derived key, and no `Debug`, event or error text carries it. The C ABI reads it
out of the caller's configuration once, straight into that.

Between the call being described and its session opening — a caller waiting
for the 200, a callee ringing — the agent that holds the relay waits in the
engine rather than being rebuilt from the description, as every other call's
agent is: an allocation is state on a server, and nothing written down can
make it again. It keeps the NAT binding towards the server open with a Binding
indication every fifteen seconds, and refreshes the allocation a minute
before its lifetime runs out — nine minutes into a ring, with coturn's
default — so it has to be able to both send and hear before its session
exists. `MediaEngine::handle_timeout` gives it the time,
`MediaEngine::poll_transmit` (or `MediaEngine::poll_waiting_transmit`, for an
application that drives its sessions through shares) hands out what it sends,
with the socket to send it from, and `MediaEngine::receive_waiting` takes the
server's answers from that socket. The C ABI uses the queue the socket's relay
used before the call: until the call's media handle exists, what the agent
sends comes out of `sipral_stack_poll_stun` and the server's answers go back
through `sipral_stack_receive_stun`, which is what an application already does
with a named socket that has no media handle; the waiting agent answers the
peer's first checks from there too, as `MediaEngine::receive_early` does for
a call without a relay (below, under the full role). An answer to the refresh that
never arrives loses the relay, and the call goes on with the candidates that
need none.

A forked INVITE sent one offer, with one relayed candidate in it, to every
branch, and one allocation stands behind that candidate. It cannot be one per
branch: the server knows an allocation by the addresses it runs between, and
"If the client wishes to allocate a second relayed transport address, it must
create a second allocation using a different 5-tuple" (RFC 8656 §3.2) — while
the offer named one socket for every branch. It does not have to be: "Since
SIP supports forking, TURN supports multiple peers per relayed transport
address" (RFC 8656 §1), and RFC 8839 §7 runs each answer as "an independent
offer/answer exchange, with its own set of local candidates, pairs,
checklists, states". So every branch runs an ICE agent of its own — the one
offer's credentials and candidates, and a checklist formed from its own
phone's answer — and every one of them holds the one allocation
(`sipral_nat::ice::SharedRelay`, `IceAgent::add_shared_relay`). Each asks the
server to let its own phone's candidates through, binds a channel for its own
selected pair, and keeps the allocation and the NAT binding under it alive;
what the client reports — a permission installed or refused, the allocation
lost — reaches every agent that holds it, whichever of them was handed the
server's answer. A branch takes the relay up the moment the user agent reports
it (`UaEvent::CallForked`), with an agent waiting for its session as the
branch the call was placed on waits for its own, so a phone that rings on is
never left without it however the other branches go.

The branches share one socket, so what arrives on it has to find its branch
before any agent reads it — "The connectivity checks which occur prior to
transmission of media carry username fragments which in turn are correlated
to a specific callee. Subsequent media packets that arrive on the same
candidate pair as the connectivity check will be associated with that same
callee" (RFC 8839 §7.3). `IceAgent::claims` answers for each agent without
changing anything: a check is a session's when the peer fragment after the
colon of its USERNAME is the one that session holds (RFC 8445 §7.3.1.4: the
agent "can check the candidates received from its peer (there may be more than
one in cases of forking) and find this username fragment"), an answer is the
session's whose check it answers, and anything else is the session's whose
peer has that address among its candidates, or revealed it in a check. What
the TURN server relays is asked the same about the packet inside, from the
peer it names (`TurnClient::peek`), and the server's answers to the
allocation's own requests go to whichever agent holds it.
`MediaEngine::receive_early` — `sipral_stack_receive_stun` over the C ABI —
hands each datagram on a socket several branches share to the one that claims
it, a check nobody claims to a branch still waiting for its session (a phone
whose answer has not arrived yet), and anything else to the first branch
described there, as before. An agent handed a check that names another
session's peer fragment anyway leaves it unanswered: answering it would tell
that phone a pair works whose triggered check nobody sends.

A branch that ends, or whose agent concludes on a pair that does not use the
relay, lets go of it: the permissions only its own phone needed are no longer
renewed (RFC 8656 §3.3/§3.5 has no way to take one back, so they lapse at the
server in five minutes, a channel in ten), and the allocation stays with the
branches still holding it. The last to let go gives it back with a Refresh of
lifetime zero — "Once all ICE sessions have ceased using a given local
candidate (a candidate may be used by multiple ICE sessions, e.g., in forking
scenarios), the agent can free that candidate" (RFC 8445 §8.3.1).

### Over TCP or TLS

RFC 8656 §3.1: "TURN supports TCP transport between the client and the server
because some firewalls are configured to block UDP entirely", and TLS over
TCP for the client "to ascertain that it is talking to the correct server".
The relay speaks UDP to the peer whichever it is; only the hop from this end
to the server changes. So nothing about the call does either: the relay is
allocated before it, offered as its relayed candidate, carries its checks and
its audio when ICE picks it, is refreshed, and is given back, exactly as over
UDP. What changes is the carriage, at three places.

**The connection is the application's.** Sans-I/O as SIP over TCP and TLS
already is: the stack names the connection it wants and the application opens
it — for TLS with the platform's own stack, which checks the server's
certificate against the name the application configured, as it does for a
SIP server. One per media socket, since the server knows an allocation by the
5-tuple it was made on (§3.2) and one socket's relay is one allocation.
`sipral::Relays::over(TurnTransport::Tcp)` or `Tls` says which, and
`Relays::allocate` is then called once the socket's connection is open. The C
ABI asks for it: `turn_transport` on `sipral_stack_config_t`, and
`SIPRAL_EVENT_KIND_TURN_STREAM` when `sipral_stack_nat_map` names a socket;
`sipral_stack_turn_connected` says it is open, and the Allocate goes then
(`docs/08-ffi.md`). A call on a socket whose connection is not open yet is
refused, as one whose STUN answer is not in yet is.

**What is written for the server is marked, not diverted.** Every datagram
this stack hands out already names the socket it leaves from and where it
goes; one for a relay over a connection names the server and is marked as
bytes for that connection — `RelayDatagram::transport`, `Datagram::transport`,
`ice::Transmit::transport` and `Route::transport` in Rust, `protocol` on
`sipral_transmit_t` and `sipral_media_packet_t` over the C ABI — whole
messages already framed, a ChannelData message padded to a multiple of four
octets as §12.5 requires on a stream, written as they are and in order. The
STUN mapping of the same socket still goes over UDP: it is the socket's own,
and the connection's would describe another binding. The address the
Allocate response names beside the relay is the connection's mapping for the
same reason, so it is neither a server-reflexive candidate of the socket nor
an address for `c=`; `Relay::mapped` and the relay event leave it out.
`MediaEngine::poll_turn_stream` is where an application driving the engine
itself finds what its calls wrote for a connection, set aside from the
datagrams `poll_transmit`, `poll_rtcp` and the farewells hand out.

**What the connection carries goes in as it arrives.** A read may end halfway
through a message or hold several; the TURN client keeps what is not a whole
message yet (`TurnClient::push_stream`, `poll_stream`) — a STUN message is
twenty octets and its length, a ChannelData message four and its length
rounded up to whole words — and wherever the relay is at that moment takes
each one: `Relays::receive_stream` before the call,
`MediaEngine::receive_stream` after, which reaches a call's agent still
waiting for its session or the session itself, whose audio is unwrapped and
played as a relayed datagram's is. The branches of a forked call hold the one
allocation, and so the one connection, beside each other: the engine puts
the bytes back together once and hands each whole message to the branch it
is for, asking the branches exactly what it asks of a datagram from the
server (`IceAgent::claims`), so each phone's audio reaches its own branch
and the server's answers reach whichever holds the allocation. Over the C
ABI all of it is one entry
point, `sipral_stack_turn_receive`, whatever the socket's call is doing. A
datagram from the server's address is not the relay's over a connection, and
is taken as any other stranger's would be. A stream that carries something no
TURN message starts with cannot find its place again — nothing in it marks
where a message begins — so the relay is lost and the connection is to be
closed (`SIPRAL_STATUS_STREAM_BROKEN`). A connection that closes takes the
allocation with it: before the call the socket's relay has failed, and a call
that had it keeps whatever pair ICE found without it, the one through it
losing consent in thirty seconds as any silent pair does (RFC 7675 §5.1).
Nothing is sent after the Refresh of lifetime zero that gives the relay back
but that Refresh again after a 438; the C ABI says `SIPRAL_TURN_STREAM_CLOSE`
once no call is described on the socket any more, a fork's other branches
included, and the server has answered the Refresh, and the application
closes the connection after writing what is still queued for it.

The bindings open the connection themselves: Swift with
Network.framework's `NWConnection`, Kotlin with a `Socket` and an
`SSLSocket` over it, Python with `socket` and `ssl`, .NET with a `TcpClient`
and an `SslStream`, Node.js with `net` and `tls`; for a C or C++ program the
networking component opens it with rustls (`26-network.md`, "STUN and TURN").
Each checks the server's certificate against the configured name with the
platform's trust by default, or with roots the application hands it for a
private CA or a self-signed server, and none can be told to stop checking.
`docs/20-security-model.md` has what the TLS is and is not trusted for.

### Proven in the lab

`scripts/lab.sh turn`, and the `ice` word after the step above, puts the two
stacks of that step behind the same two NATs and tells each NAT to drop every
datagram to or from the other's outside address that is not SIP: host
candidates have no route and server-reflexive ones are dropped, so only a path
through a third party can connect. coturn becomes a TURN server with long-term
credentials for that step alone (`interop/turn/compose.override.yaml`, a user
and a password drawn for the run, so none is written down). The same call
without TURN has to find no path, and finds none; that is what proves the
block holds. With a relay allocated on each end, the call completes with the
tone crossing both ways, the caller failing any path that does not go through
coturn, and coturn's own log has to show both allocations given back with a
Refresh of lifetime zero by the time the call has ended, rather than left to
lapse. The path ICE chose and what the relay cost the call's start are under
[What ICE costs a call's start, measured](#what-ice-costs-a-calls-start-measured).

The same pair proves an idiomatic binding, not only the two harnesses:
`bindings/python/examples/agent.py`, told the peer's address directly rather
than a registrar (`SIPRAL_PEER_HOST`), reads `SIPRAL_STUN_SERVER` and
`SIPRAL_TURN_SERVER`/`_USER`/`_PASSWORD` into `Stack`'s own `nat`/
`stun_server`/`turn_server` constructor arguments exactly as an application
would, and `SIPRAL_ICE=required` into `Ice.REQUIRED`. It fails to find a path
without TURN the same way the two harnesses do, and completes with a relay
the same way once one is offered, `scripts/lab.sh`'s own `nat_pair_call`
driving it with `NAT_PAIR_CALLER=python`. Kotlin, .NET and Swift prove the
same claim the same way: `bindings/kotlin/examples/Agent.kt`'s
`runDirectCall`, `bindings/dotnet/samples/Sipral.Sample.Agent/Program.cs`'s
`RunDirectCallAsync` and `bindings/swift/Sources/SipralLabAgent/main.swift`'s
`runDirectCall` each read the same five environment variables into their own
idiomatic layer's `Client`/`SipralStack` constructor and `placeCall`, and
`nat_pair_call` drives each with `NAT_PAIR_CALLER=kotlin`, `=dotnet` or
`=swift`.

The same pair proves the relay over a connection. `interop/turn`'s coturn
listens on TCP beside UDP on 3478 and on TLS on 5349, with a certificate for
a name signed by an authority `scripts/lab.sh` makes for the run
(`turn_certificate`) — not one self-signed certificate, which rustls's
`webpki` refuses as a server's for being an authority too — and the
caller's NAT is told to drop every datagram to or from coturn as well. The
C harness then places the call with a relay over TCP (`SIPRAL_TURN_TRANSPORT
=tcp`): it requires the media socket's STUN mapping to go unanswered — the
proof the block holds — the relay allocated over the connection, the tone
heard back through it, its own audio marked for the connection, and the
Refresh that gives the relay back written on it. The Python agent places the
same call over TLS (`SIPRAL_TURN_TRANSPORT=tls`), told to trust the run's
authority and to check coturn's certificate against its name (`SIPRAL_TURN_CA`,
`SIPRAL_TURN_NAME`), with the platform's own `ssl`. coturn's log has to count
both allocations given back, beside the UDP ones. The C harness carries no
TLS of its own; TLS is the Python agent's to prove, the platform's stack
being exactly what an application brings. Kotlin and .NET place it over TCP
and then over TLS with the same three variables, through an `SSLSocket` and
an `SslStream` trusting only the run's authority; Swift places it over TCP
alone, since its TLS is Network.framework's, which only Apple's platforms
have and the lab's Linux containers do not, and its TLS is proved by
`TurnStreamTests.swift` on macOS instead. The networking component places it
over TCP and over TLS too, from `interop/network/relayed-call.c`, a C program
whose sockets, TURN connection and TLS are all the component's
(`26-network.md`, "STUN and TURN").

The same pair carries a forked call (`interop/harness/src/fork_ice.rs`):
two phones behind the second NAT, registered at Kamailio as the one user it
forks, and a caller behind the first NAT calling that user through the
proxy, every end with a relay of its own. Both phones ring with media, so
both branches run ICE over the caller's one relayed candidate — held by both
branches' agents at once — and carry the tone both ways before the mobile
answers; each branch's path has to go through coturn, each end has to hear
the other on it before the answer, the desk is cancelled and the caller's
branch to it ends lost to the fork, and coturn has to count all three relays
given back once the kept call ends.

`scripts/lab.sh turn-expiry` puts the same blocked pair behind a coturn that
takes time-limited credentials (`interop/turn/compose.expiry.yaml`, a nonce
lasting thirty seconds) and gives the C caller a credential that expires two
minutes after the step starts, with a relay for it alone. The call is held
five minutes, and both ends have to hear the other's tone in its last
minute, three minutes past the expiry. coturn's log past the expiry has to
show what the client signed on its allocation with the expired credential
taken — the permission installed again at four minutes, answered with a 438
and signed again under the new nonce, and the Refresh of lifetime zero that
gives the relay back — and nothing refused. That nonce is a minute old when
the call ends, so the Refresh, the call's farewell, is answered with a 438
too: the log has to show it, and the relay given back all the same, by the
Refresh sent again under the new nonce from the socket the C caller keeps
open until `sipral_stack_nat_held` says the server has answered. Then, on the same stack, a new relay asked for with the
same credential has to be refused with 401, and one asked for after
`sipral_stack_turn_credentials` has handed in the next credential has to be
allocated. The allocation's own renewal falls at nine minutes, coturn
granting its default ten when the client asks for no lifetime, so it is not
in this step.

## ICE-lite

RFC 8445 for the lite role's behaviour; the SDP side, `a=ice-lite` and the
candidate lines, comes from RFC 8839, which RFC 8445 explicitly leaves to a
companion document. Advertise `a=ice-lite`, respond to connectivity checks with
the right credentials, accept the peer's nomination. Never gather beyond the
host candidates, never check, never nominate.

Only where the table above allows it, and §5.2 narrows it further: "For each IP
address, independent of an IP address family, there MUST be zero or one
candidate", so a host with several public addresses advertises one per family
and no more. That constraint, and the one about NAT, are why this role belongs
to the headless build and not to the softphone.

It is reached from a call as `IcePolicy::Lite`, and that value exists only in
a build that asks for it: the facade's `ice-lite` feature, or `headless`
beside `ice`. The softphone's default build cannot name it, so for a Rust
softphone the rule in the table is kept by the compiler rather than by a
default somebody could change. The C ABI can name it — `SIPRAL_ICE_LITE`, on
`sipral_stack_config_t::ice` or a call's own — because the server that wants
the role is as often a C, Python, .NET, Swift or Kotlin program as a Rust one;
there the rule is the application's, written beside the value in
`docs/08-ffi.md`, and nothing of `sipral-headless` comes with it. Nothing turns
it on but the application asking, per call or on the engine's catalogue;
`headless-socket-agent --ice-lite` is the Rust reference and
`harness-c listen` with `SIPRAL_ICE=lite` the C one. **When it is the right
choice:** the host is reachable at the address it advertises — a public
address, or a one-to-one NAT that forwards one to it — and its peers run full
ICE and will not send media anywhere they have not checked: a voice agent in a
data centre answering a WebRTC gateway. Not a phone, not a desktop behind a
home router, and not a server whose only way in is a port range a firewall
opens on demand. What it does, in the order a call meets it:

- **The description.** `a=ice-lite` at session level (RFC 8839 §4.2.1.4) and
  no `a=ice-pacing` (§4.3.1 forbids a lite end one); a username fragment and
  a password drawn per call from the media engine's key source, as the full
  role draws them; and one host candidate. The candidate is the address the
  media socket is bound to, or `CallMedia::public_address` for a server behind
  a one-to-one NAT — which is most clouds — where the public address is
  forwarded to the host unchanged and is, to every peer, the host's own. It
  is a host candidate even then, with no related address: a lite end has no
  other kind to write (§5.2). The same §5.1.1.1 refusals as the full role
  apply to it, so a loopback or link-local address is refused by name rather
  than advertised. One component, as in the full role: a peer that offers
  ICE without `a=rtcp-mux` leaves RTCP a component with no candidate, and the
  call's media fails with `MediaError::IceNeedsRtcpMux` rather than running
  half checked — which is why the lab's Asterisk endpoint sets `rtcp_mux`.
- **Answering a peer without ICE.** An offer that carries no ICE is answered
  with none — "the answerer MUST NOT include any ICE-related SDP attributes in
  the answer" (§4.3.2), which now holds for every policy — and the call runs
  on `c=`/`m=` and symmetric RTP, as the full role's fallback does. A peer
  that is lite too is the same fallback: neither end checks, and RFC 8445
  §6.1.1 leaves both on the default candidates.
- **Checks.** Every STUN request on the media socket is authenticated with
  the call's short-term credential — USERNAME names this end's fragment first,
  MESSAGE-INTEGRITY (or its SHA-256 form) is verified under this end's
  password, and a request whose FINGERPRINT does not check out is dropped
  unanswered, while one that carries none is judged by its integrity alone —
  and answered with XOR-MAPPED-ADDRESS, signed the way the request was, with
  FINGERPRINT. One that fails authentication is refused unsigned
  (RFC 8489 §9.1.3). A lite end facing a full one starts controlled (§6.1.1),
  and stays there: a Binding request only ever reaches a lite agent's
  answering side from a full peer (§6.1.1 — two lite agents exchange no
  connectivity checks at all), and §6.1.1 makes that peer's role controlling
  unconditionally, never controlled, so an ICE-CONTROLLED request naming this
  end's controlled role is answered 487 and the role kept, whatever the
  §7.3.1.1 tiebreaker would otherwise have said — a full peer that has the
  roles backwards, honestly or by an attacker's forgery, does not get to move
  a lite end to a controlling role it can never act on (no candidate
  gathering beyond host) and leave the call unable to find a path. The
  same defence holds the other way round. Between two lite ends the offerer
  starts controlling (§6.1.1), so a lite end that read `a=ice-lite` from a
  peer that is in fact full starts in a role that peer will contest: its
  first check arrives with ICE-CONTROLLING, and that request is the proof
  the peer is full. The lite end moves to controlled and answers it,
  nomination included, whatever the tiebreaker says, rather than answer 487
  and keep a controlling role in which it would send no checks and nominate
  nothing. The answers wait for `poll_transmit` under the full role's ceiling and drop
  policy (below, "The outbox").
- **The path.** The pair a check carrying USE-CANDIDATE arrives on is the
  media path (§7.3.2), and it is reported as `MediaEvent::PathChosen` —
  event 33, the one the full role uses — with the advertised address as its
  local half. Nothing is sent before there is one (§12.1): a frame captured
  earlier is not sent anywhere. A later nomination moves the path, and the
  session's latches with it, as a full agent's re-selection does.
- **Consent.** RFC 7675 needs nothing of a lite end but answers: "No changes
  are required to ICE-lite implementations in order to respond to consent
  checks, as they are processed as normal ICE connectivity checks" (§1).
  They are answered like any other check. A lite end has no consent of its
  own to lose, so it has no timer: it asks the application to wake it for
  nothing, and spends no transaction id.
- **Restart.** A re-offer whose `ice-ufrag` and `ice-pwd` both changed is an
  ICE restart (§4.4.1.1.1). The user agent hands it up rather than answering
  it from a copy of the last description, and the answer carries new
  credentials of this end's own, as §4.4.2.1 requires of an answerer that
  accepts one; the candidate stays what it was (§4.4.1.3). The pair already
  selected keeps carrying the audio, and checks under the old credentials on
  it — the peer's consent checks — go on being answered, until the peer
  nominates under the new ones (RFC 8445 §9).

Proven four ways. `sipral-nat`'s own tests drive the lite agent through
authentication, role conflicts, nomination and a restart. In process, a
facade under `IcePolicy::Required` calls one under `IcePolicy::Lite`
(`crates/sipral/src/tests.rs`): the full end opens a stream only because the
answer said `a=ice-lite` and carried a candidate, both ends report the pair
the full end nominated, audio crosses it both ways, and a restart moves it.
And in the lab (`scripts/lab.sh ice`): the interop harness, as the full agent
a WebRTC gateway would be, places a call that requires ICE straight at
`headless-socket-agent --ice-lite` and the reference agent's echo comes back
on the chosen pair; then Asterisk's own ICE (`ice_support=yes` on an endpoint
of its own, in `interop/ice/`, mounted only for that step) calls the same
agent registered to it, and Asterisk's RTP debug has to show its audio going
out through its completed ICE session ("via ICE"). The application's own log
cannot show that: Asterisk nominates as it checks, and it sends to the lite
end's candidate, which is also its `c=`, whether its checks succeeded or not.
And through the C ABI: `sipral-ffi`'s own test answers a full offer under
`SIPRAL_ICE_LITE` and checks the answer, the check it answers without checking
back and the pair it takes; each binding's tests put a lite stack under a full
one that requires ICE and carry audio both ways (`test_referral.py`,
`NatTests.swift`, `NatCheck.kt`, `ReferralAndLiteTests.cs`); and in the lab
the interop harness places the same ICE-required call at `harness-c listen`
answering under `SIPRAL_ICE_LITE`, whose echo comes back on the chosen pair.

## ICE, full role

RFC 8445 in the full role, RFC 7675 for consent freshness, and the SDP side
from RFC 8839: `IceAgent` in `sipral-nat`, reached from a call through
`IcePolicy` on the catalogue. It has the shape of the STUN and TURN clients:
the application binds the sockets and names them, supplies transaction ids and
the time, hands in every datagram, and takes back what to send from which
socket to where. The facade does all four for it — the socket is the one the
call was placed on, the ids come from a `KeySource` of the call's own, and
every datagram goes through the agent before anything else reads it.

What it does, in the order a session meets it:

- **Gathering.** Host candidates from the sockets the application names, in
  its order of preference; addresses RFC 8445 §5.1.1.1 rules out (loopback,
  site-local, the deprecated IPv6 forms) are left out. Each host candidate is
  paired with every configured STUN server of its family for a server-reflexive
  candidate, and every TURN server for a relayed one plus the server-reflexive
  address the Allocate reports. The transactions are paced by Ta. Gathering
  ends when all of them have answered or after `gathering_timeout`, five
  seconds by default: a dead STUN server would otherwise hold the offer for the
  39.5 seconds of a whole STUN transaction.
- **Trickle, when asked for.** By default candidates are gathered to
  completion before the description is written, and the cost is the bounded
  wait above. Under trickle ICE (`IceConfig::trickle`) the description can go
  at once and the rest follow it, which "Trickle ICE" below describes, with
  the SIP usage of RFC 8840 that carries them and what it was measured to
  save.
- **Checklists.** One per data stream. Pairs of the same component and family,
  link-local only with link-local, prioritised by §6.1.2.3, reflexive local
  candidates replaced by their base and pruned, and held to `max_pairs` (100)
  across the set, taken off the longest checklists first and only from pairs
  no check has touched yet, so that a later exchange of candidates cannot
  discard a pair the valid list or a nomination depends on. The frozen algorithm
  starts one pair per foundation, lowest component first.
- **Checks.** Paced by Ta — the larger of the two agents' `a=ice-pacing`, a
  peer that writes none (every lite peer) counting as the default 50 ms,
  bounded at ten seconds, and **for one session**: a restart goes back to this
  agent's own proposal, because otherwise a peer that once asked for the ten
  seconds RFC 8839 §5.5 allows would slow every check this agent sends for the
  rest of its life, including across the restart a network change causes —
  carrying PRIORITY, USE-CANDIDATE when nominating,
  ICE-CONTROLLING or ICE-CONTROLLED with the tiebreaker, MESSAGE-INTEGRITY
  under the short-term credential, and FINGERPRINT. The RTO is RFC 5245's
  `Ta × (Waiting + In-Progress)`, floored at 500 ms and capped at five seconds,
  rather than RFC 8445 §14.3's formula with the extra factor N, which grows with
  the square of the checklist and reaches minutes at the default pair limit;
  §14.3 allows other mechanisms above the floor.
- **Responses.** Symmetric, or the pair fails. A response of any class is
  believed only when signed with the peer's password: an unsigned one, a 400
  or a 401 included, is discarded as if it never came (RFC 8489 §9.1.4),
  because anybody who saw the check could have written it, and the check
  retransmits until a signed answer or its timeout. A mapped address nobody
  knew is a peer-reflexive local candidate; a check from a source nobody knew
  is a peer-reflexive remote candidate and triggers a check back on the same
  pair. A check that arrives before the answer is answered at once, and its
  triggered check waits for the peer's credentials. A nomination the
  controlled side will not follow — its source over the remote-candidate
  bound, its pair over the pair limit, no place left among the checks waiting
  for the answer, a checklist that has Failed, a peer fragment the stream does
  not hold, or a component the stream no longer has — is refused with a signed
  400 rather than answered and dropped (§7.3.1.5).
- **Roles.** Both halves of the conflict rules: the larger tiebreaker
  controls, a 487 switches the role and draws a new tiebreaker, and every pair
  priority is recomputed.
- **Nomination.** Regular only. A controlling agent nominates a component's
  best valid pair once no pair of higher priority can still succeed, or
  `nomination_wait` (one second) after its first valid pair, whichever comes
  first. A later, higher nomination from a peer written to RFC 5245 is
  followed, as §8.1.1 asks. A stream whose checklist Failed sends nothing on
  any component and selects nothing more (§12.1); the application removes it
  or restarts.
- **Restarts.** New credentials, flushed state, the same role and candidates.
  The pair selected before keeps carrying data, and stays under consent with
  the old credentials, until the new session selects.
- **Consent and keepalives.** A consent check every four to six seconds on each
  selected pair, never retransmitted; thirty seconds without an authenticated
  answer, or an authenticated 403, ends consent and sending, and only a restart
  brings it back. A Binding indication goes out after Tr (15 s) without
  traffic, which consent at its default interval never lets happen.
  Server-reflexive mappings are refreshed every Tr until ICE concludes, and
  relayed candidates nobody selected are given back three seconds after it
  does.
- **RTP and RTCP multiplexed.** A stream normally has one component. The agent
  works over component ids, but pairs only the components both ends offered,
  which with `a=rtcp-mux` on both is component 1 alone (RFC 5761 §5.1.3).
  `ice_mismatch` reads `a=rtcp` (RFC 3605) for the RTCP default destination
  when RTCP is not multiplexed.
- **Bounds on the peer.** Remote candidates per stream (32), pairs (100), checks
  remembered from before the answer (32), cancelled transactions, and the
  pacing a peer may ask for. No input panics the agent.
- **The outbox, and a flood nobody drains.** Every Binding request that
  reaches a candidate is answered, a stranger's unsigned one with a 400, so
  what waits for `poll_transmit` grows with whatever anybody sends the port
  unless the application takes it. It is held to `TRANSMIT_CEILING`, 256
  datagrams; past that the datagram being queued is dropped, what is already
  queued goes out in order, and `IceAgent::transmits_dropped` counts it. The
  newest gives way rather than the oldest because every datagram there is
  sent again anyway: the peer's check comes again, the agent's own checks
  are retransmitted on their timer, and a consent check or a keepalive, sent
  once, is followed by the next. The refusals of requests that failed
  authentication — all a stranger can make it write — stop earlier, at
  `REFUSAL_CEILING`, half of it, so a flood that lands while the application
  is slow to drain never takes the room the call's own datagrams need: the
  answers carrying the peer's nomination and consent, and the agent's own
  checks and consent requests. An application that drains after every call,
  as it is told to, never reaches either. The facade's lite end holds its
  answers to the same two ceilings, telling a stranger's refusal from a
  signed answer by `LiteAgent::answer_binding_request`, and
  `MediaSession::ice_transmits_dropped` reads either count.

- **What a datagram comes back as.** `Received::Data` answers with a position
  in the datagram that was handed in, not with a borrow of it. A borrow would
  hold the caller's buffer shared for as long as it held the answer, and what
  a caller does next with a relayed packet is unprotect it in place — so the
  type that said "here it is" would be the type that stopped it. `TurnClient`
  answers the same way underneath, and the position comes from the layers that
  already knew it rather than from arithmetic on addresses.
- **Patience, and what it is not.** A checklist with nothing left to check is
  not a checklist that has failed. RFC 8863 is written for exactly that: the
  peer may still arrive with a check that forms a peer-reflexive pair and
  carries the call (§7.3.1.3), and the commonest reason there is nothing left
  to check is that it has not got here yet. So a checklist Fails
  `IceConfig::patience` after it was formed, not when its last pair does — the
  default being one whole STUN transaction, 39.5 seconds, long enough that a
  peer whose first check was lost has retransmitted every time it is going to.
  A checklist that never had a pair at all goes through the same door: it used
  to stay Running for the life of the call with `deadline()` answering `None`,
  so a caller that slept until the agent next had something to do slept for
  ever, on a call that was never going to carry a packet.
- **Checks that arrive before the session.** The peer starts checking the
  moment it sends its answer, so its first checks can reach this end's socket
  before the answer does, when a call's agent does not exist yet — a call
  without a relay builds it when the session opens. An application that
  reads the socket only through the session loses nothing: they wait in the
  socket. One that reads it earlier, as the C ABI's loop does for a socket
  named for STUN, hands them to `MediaEngine::receive_early`, which keeps a
  Binding request whose `USERNAME` names the call's fragment and whose
  `MESSAGE-INTEGRITY` checks out under the call's password, since nobody
  without the call's description can make one, and hands them to the agent
  the moment the session opens; the agent answers each and checks back on its
  pair (RFC 8445 §7.3). Dropped instead, each costs the pair the peer's next
  retransmission, half a second or more away (§14.3). What is kept is
  bounded three ways: the newest sixteen per socket, since the newest are the
  checks the peer is still waiting on, with a retransmission taking the place
  of the copy it repeats; none older than the peer's transaction for it,
  39.5 seconds with RFC 8489 §6.2.1's defaults, after which an answer
  reaches nobody; and nothing past the end of its call, so a call that ends
  before its session opens leaves nothing for the next call on the socket.
- **Receiving before the selection.** Until a pair is selected, each end
  sends on the best pair its own checks have proved valid (§12.1), and moves
  when they prove a better one; each receives on any pair (§12.2). The
  session's RTP latch — symmetric RTP's rule that, once a packet has arrived,
  one from any other address is refused — would close on the first of those
  and refuse the far end's audio from the second, until the selection opened
  it again, which on a regular nomination is up to `nomination_wait` later.
  The lab's relayed call through the C ABI lost about a second of the
  callee's audio to exactly that on every run: its first packets came through
  the caller's own relay, from the TURN server's address, and the rest
  straight from the callee's relayed address. So until the selection the
  latch follows the far end to whichever address its audio comes from
  (`RtpSession::set_following`) — moved only by a packet the stream took,
  past SRTP's authentication on a secured call and then the source, the
  sequence and the buffer, so a packet under an SSRC other than the far
  end's, or a copy of one already heard, leaves it where it is — and from the
  selection on it holds again, on the chosen path. On the lab VM on 25 September 2026 the same call refused 49
  packets before and 1 after, the one the stream's probation takes; the Rust
  caller in the same step got 197 of the callee's 198 back.

- **Restarts, from either end.** A peer's re-offer whose `ice-ufrag` and
  `ice-pwd` both changed is an ICE restart (RFC 8839 §4.4.1.1.1), and
  `MediaEngine::restart_ice` sends one from this end: the description this
  end last wrote, with the ICE lines written as for a first offer. Whichever
  end offered it, this end's half carries new credentials of its own
  (§4.4.1.1.1, §4.4.2.1), the role and tiebreaker it had, and the candidates
  its agent still holds — a relay ICE gave back when it concluded on another
  pair is not offered again. Nothing reaches the running agent until the
  exchange is complete: "Should a subsequent offer fail, ICE processing
  continues as if the subsequent offer had never been made" (§4.4). Then it
  restarts (RFC 8445 §9): checklist and valid list flushed, formed again from
  the peer's new description, checked again, while the pair it had selected
  goes on carrying the audio, and answering and sending consent checks under
  the old credentials, until the new session selects a pair, reported as a
  second `PathChosen` (§4.4.3.1.1, RFC 7675 §5.1). That is the remedy for
  `IcePathLost`, which forbids the old credentials on the pair. Over the C ABI
  it is `sipral_call_restart_ice`, and `restartIce()` / `restart_ice()` /
  `RestartIce()` in the four bindings.

  After a network change of this end's own the socket is gone and so are its
  candidates, and the restart is `MediaEngine::readdress`'s: the same offer
  from another socket, with that one's candidates. An agent is made of its
  socket, so the call runs a new one from the moment the offer has gone, and
  the old pair carries nothing meanwhile (`docs/16-lifecycle.md`,
  "network_changed").

  The far end checks under its new credentials as soon as it has answered,
  and those checks can reach this end before the answer does — every time,
  through a proxy that is slower than the media path. Until the restart is
  taken up they name credentials this end has offered but is not using, and
  answered then they are an unsigned 401 (RFC 8489 §9.1.3) that the far end
  discards and retransmits after, which costs the new session up to one RTO
  before it has a pair. So once this end has offered or answered a restart,
  its agent keeps a check signed with the new credentials — the newest
  thirty-two, full role or lite — and answers it, and checks back on it, the
  moment the restart is taken up; a restart refused drops what was kept, and
  so does waiting longer than the far end's transaction, 39.5 seconds.

Not done yet: `a=remote-candidates` (RFC 8839 §4.4.1.2.2). It is not
written because nothing yet writes an offer it would go in: it belongs in the updated offer a controlling agent sends after
nomination, when the selected pair differs from the default candidate pair.
With a reflexive candidate that can now happen in address — `c=` names the
reflexive address and the selected pair's local candidate is its base, the
same socket — and on the remote side whenever the peer offered more than one
candidate; a later re-offer from this stack (a hold, a codec change) still
names the reflexive address as default and carries no `a=remote-candidates`.
It comes with the pass that writes the updated offer.

It is proven against itself and against the lite agent over a simulated
network: endpoint-independent mapping with address-dependent filtering, a
symmetric NAT on both sides that leaves only the relay, a symmetric NAT facing
a filtering one that meets on a peer-reflexive candidate, role conflicts from
both starting roles, a restart, consent lost and revoked, a path losing 30%
of its packets, and a forked call: two agents on one socket behind a
symmetric NAT, holding one allocation, each finding a relayed path to its own
phone and carrying its own media, the branch that ends letting go of the
relay without taking it from the other, and the last giving it back. `fuzz/fuzz_targets/ice.rs` drives the same agent from the other
side — arbitrary datagrams from arbitrary sources on the media port, which is
what this port is open to before any key exists — seeded with checks signed the
way the agent will check them, because an unsigned datagram dies in the
authenticator and reaches none of the state machine. The facade's restart is
proven between two stacks in process (`crates/sipral/src/tests.rs`): one
restarts, both halves of the exchange carry new credentials and the same
candidates, both agents check again under them while the tone goes on
crossing the old pair, and both select again; a restart the far end refuses
leaves the pair and the credentials as they were; and the far end's checks
under a restart this end offered, delivered before its answer, are answered
when the answer comes rather than refused. A forked call is proven there the
same way: two phones answer the one offer, the caller reaches either only
through its relay, both branches find their paths over it and each hears its
own phone and not the other, and the desk hanging up leaves the relay with
the mobile's branch until that one hangs up too.

And it is proven in the lab (`scripts/lab.sh ice`), between two stacks each
behind a NAT of its own: the interop harness as caller behind `interop/nat`'s
NAT on one network, and again as callee behind a second NAT on another, with
coturn on the lab network between them. Both require ICE, and each asks
coturn where its media socket appears before the call, so each offers a host
candidate the other has no route to and a server-reflexive one. The callee's
NAT forwards its SIP port and nothing else. The call finds its path on the two
reflexive candidates — the caller fails any path that does not end at the
callee's NAT — and the tone crosses it both ways. The NATs map endpoint-
independently and filter by address and port, and they drop an unsolicited
datagram rather than let it into their own connection table: Linux's NAT
otherwise gives the inside host a new port for a peer whose check arrived
first, which is exactly what two agents checking each other at once produce
(`interop/nat/route.sh` says how).

### What ICE costs a call's start, measured

Nothing goes out on a call using ICE until its checks have proved a pair, and
a pair is only certain to carry the call once it is selected, so the time from
the offer to `MediaEvent::PathChosen` is the most audio a call can lose at its
start. The lab harness prints it on every ICE flow, twice: from the
moment `place_with` wrote the offer, and from the answer arriving. Measured on
the lab VM (Debian 13, 32 cores, Docker bridges, no impairment), 24 September
2026, seven runs of the lite flow, five of the two-NAT one and six of the
relayed one:

| Peer | Offer to path | Answer to path |
|---|---|---|
| ICE-lite (`headless-socket-agent --ice-lite`), same network | 66–70 ms | 57–59 ms |
| Full, each end behind a NAT of its own | 1115–1116 ms | 1112–1113 ms |
| Full, the two NATs blocking each other, through a TURN relay | 1114–1121 ms | 1112–1116 ms |

The relayed call chose the same path all six times: the caller's
server-reflexive candidate to the callee's relayed one, so the audio crossed
coturn once, on a channel bound on the callee's allocation — one relay is all
a path needs, and ICE ranks a pair with one relayed end above a pair with two.
The caller's own relay carried nothing and was given back. The relay adds
nothing measurable to ICE's own start-up, for the reason below; what it adds
is the Allocate, two round trips before the offer — 6 ms on this bridge on
every run at both ends, and twice the round trip to the TURN server on a real
network. The harness allocates just before it places the call, so there it is
added to the call's start; an application that allocates when it binds the
socket, while the user is still dialling, pays it before anyone is waiting.

The two differ by one setting, not by the network. Against a lite peer there
is one pair, and a controlling agent nominates it as soon as its check comes
back: one pacing interval for the check and one for the nomination, 50 ms
each. Through two NATs each end has two candidates, and the pair of host
candidates — unreachable here, but ranked above every reflexive pair — is
still being checked when the reflexive pair succeeds, so regular nomination
waits `nomination_wait`, one second, before settling for the pair it has
(RFC 8445 §8.1.1 leaves the wait to the agent). That second is the cost of ICE
in the full role between two NATted ends, and it is what a shorter
`nomination_wait` would buy back at the price of nominating a pair a better
one might have replaced.

### Trickle ICE

RFC 8838 in the full agent, and RFC 8840's SIP usage of it, from release 1.4.
Off by default: regular ICE gathers first and describes after, and a SIP
peer whose support is unknown is not asked to do anything new.

In the agent (`IceConfig::trickle`):

- **Checks start before gathering ends.** A description can go with the host
  candidates alone; the server-reflexive and relayed ones the agent finds
  later raise `IceEvent::NewCandidates`, are paired at once with every remote
  candidate already known, and their pairs join the checklist where they
  rank. A checklist may start empty (§8), and one with nothing left to check
  is given RFC 8863's wait from the last candidate either end added, not from
  its start.
- **The peer's late candidates** go in through `IceAgent::trickle_remote`,
  under the credentials of the description they belong to — another
  generation's are refused (`IceError::OtherGeneration`), so a candidate
  meant for an ICE session before a restart does not join this one. A
  candidate the agent had already learned as peer-reflexive from a check is
  replaced by the one signalled, with its kind and priority (§11.4).
- **Unfreezing.** A pair formed late starts by §12's three rules: Waiting
  when it is the first of its foundation across the checklists (first
  checklist, lowest component, highest priority) or when a pair of its
  foundation has already succeeded, Frozen otherwise — the same states the
  frozen algorithm gives a checklist formed whole, so a burst of late
  candidates does not start checks it would have held back.
- **The end.** `IceAgent::end_of_candidates` says this end has sent its last
  (§13), and `a=end-of-candidates` or an empty fragment says the peer has.
  Until both have, a controlling agent settles for the best pair it has only
  after `nomination_wait`, as it does while a better pair is still being
  checked: a candidate still to come might make a better one (§14). Once a
  pair is nominated nothing more is trickled.
- **Pair limit.** `max_pairs` still holds across the checklists; under
  trickle the pairs that have failed are the first to go when a late
  candidate needs room.

`IceTrickle` on the catalogue says how much a call assumes of its far end,
beside `IcePolicy`, and does nothing unless the policy offers full ICE:

| Stance | The description | Late candidates |
|---|---|---|
| `Off`, the default | Regular ICE: gathered first, no `trickle` | Refused: the INFO gets 469 |
| `Half` (RFC 8838 §16) | Gathered first, every candidate in it, `a=ice-options:trickle` and `a=end-of-candidates` | The far end's taken |
| `Full` | At once, with what is known; `Require: trickle-ice` on the INVITE (RFC 8840 §5.1) | Both ways |

Half trickle is for a peer whose support is unknown — every SIP trunk and
PBX line: a peer that does not trickle reads a whole description and answers
regular ICE, and one that does may answer at once and send the rest after.
Full trickle is for a peer known to trickle, a browser or another stack set
so: one that cannot answers 420, and the failure is plain rather than a call
that waits for candidates that never come. A far end that answers without
`trickle` gets regular ICE whatever the stance.

**Over SIP** (RFC 8840, `sipral_ua::trickle`). The candidates travel in INFO
requests of the `trickle-ice` Info Package (RFC 6086), each body an
`application/trickle-ice-sdpfrag` (`sipral_nat::ice::SdpFrag`) that repeats
every candidate sent before it, under the call's credentials and `a=mid`. A
call announces the package — `Supported: trickle-ice` and `Recv-Info:
trickle-ice` on its INVITE and on its responses — when its description says
`trickle`. An INFO goes only once the far end has listed the package in its
own `Recv-Info` and once the dialog exists at both ends (§4.3): for the
caller, from the first response that made the dialog; for the callee, from
the PRACK of a reliable provisional, the ACK of its 2xx, or the caller's own
first INFO. One INFO is pending at a time (§10.9); a body handed in while
one is in flight replaces any already waiting, which loses nothing because
every body repeats the ones before it. A 469 stops the package for the call.
An INFO received on a call that did not announce the package gets the 469
every unknown package gets; one in another content type, 415; one past 48
KB, 413.

The facade drives both halves from the call's `MediaEngine`:
`trickle_public_address` and `trickle_relay` hand it a mapping or a relay
that came after the description, and `end_of_candidates` its last word. The
C ABI does that itself (`docs/08-ffi.md`, "What ABI 1.4 added"): under full
trickle a call is placed or answered while its socket's STUN mapping or TURN
relay is still on its way, and each is trickled to the call as it comes.

**Measured** on the lab VM (Debian 13, Docker bridges, no impairment), 22
October 2026, `scripts/lab.sh trickle`: two Rust stacks, each behind a NAT
of its own, calling through Kamailio, each asking coturn and a second STUN
server that never answers — the server a regular gathering waits
`gathering_timeout`, five seconds, for. Times are from the caller's dial,
except the callee's, which are from the INVITE reaching it:

| Caller, callee | Offer sent | Answer back | Path chosen | Gathering over |
|---|---|---|---|---|
| `Off`, `Off` | 5504 ms | 11014 ms | 12127 ms | 5502 ms at each end |
| `Half`, `Full` | 5506 ms | 5509 ms | 6624 ms | 5504 ms at the caller; never, at the callee |
| `Full`, `Full` | 0 ms | 6 ms | 1118 ms | never, at either end |

Each call carried audio both ways on a pair ending at the other end's NAT
(137 to 140 of the 200 frames each end sent were heard; the rest went before
a path was chosen). With regular ICE each end pays the dead
server's five and a half seconds in turn, once before the offer and once
before the answer; half trickle at the caller pays it once; full trickle at
both ends pays it never, and the path came 1.1 seconds after the dial — the
one second of `nomination_wait` described above, and nothing for gathering.
The mapping from coturn came 2 to 3 ms after the dial and went in one INFO
each way. Half trickle against Asterisk's own ICE endpoint, which does not
trickle: regular ICE answered, nothing trickled, the echo heard on the chosen
pair 69 ms after the offer, and Asterisk's RTP debug showing 152 packets
sent through its ICE session.

## IPv6

Dual stack throughout. Address family follows the SDP `c=` line. Happy Eyeballs
is not implemented for media: the SDP already said which family the session uses.

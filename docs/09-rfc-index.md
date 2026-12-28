<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Specifications

The specifications Sipral implements, and the crate each one lives in: over a
hundred RFCs and ITU-T Recommendations, from the core of SIP to SRTP with
AES-256-GCM, DTLS-SRTP, ICE, SIPREC, STIR/SHAKEN and SIP-T. Look a number up
here before you ask whether Sipral speaks it.

Every line was written from these texts. Nothing in the tree is derived from
another implementation, so the code is ours to license to you
([02-clean-room.md](02-clean-room.md)).

Status names the phase of [10-roadmap.md](10-roadmap.md), or the release, that
delivered the row. *built* and *done* both mean implemented and reached from a
call.

## Signalling

| RFC | Title | Crate | Status |
|---|---|---|---|
| 3261 | SIP: Session Initiation Protocol | sipral-core | phase 1 |
| 3263 | Locating SIP servers: transport selection, the `maddr` target, the default port, and what counts as a failed hop | sipral-core | phase 1 |
| 3263 | Locating SIP servers: the NAPTR, SRV and A queries themselves | caller, asked one at a time (`UaEvent::LookupWanted`, `SIPRAL_EVENT_KIND_LOOKUP_WANTED`) and answered as records (`sipral_account_looked_up`); every binding answers with the platform's resolver, the networking component with hickory's (`sipral-net`, `docs/26-network.md`), and the reference loop does the A query | phase 1 |
| 3263 | Locating an account's server named by a URI (`Account::located`, `server_uri`): NAPTR when asked for, SRV for the account's transport, then A or AAAA; every target kept in §4.3's order for failover on a timeout, a lost transport or a 503; the name asked again when its time-to-live runs out or the recovery ladder wants an address | sipral-core, sipral-ua | phase 1; built |
| 2782 | SRV records: ordering candidates by priority and weight | sipral-core, over the records the caller's resolver returns | phase 1; built |
| 3264 | Offer/answer model with SDP | sipral-core | phase 1 |
| 4566 | SDP | sipral-core | phase 1 |
| 3581 | Symmetric response routing (`rport`) | sipral-core | phase 1 |
| 3262 | Reliability of provisional responses (PRACK) | sipral-core | phase 1 |
| 3311 | The UPDATE method | sipral-ua | phase 1 |
| 4028 | Session timers | sipral-ua | phase 1 |
| 8760 | Digest with SHA-256 and SHA-512/256 | sipral-core | phase 1 |
| 8898 | OAuth 2.0 in SIP: the `Bearer` challenge read (`realm`, `scope`, `authz_server`, `error`) and answered with the application's access token; the token itself is fetched by the application | sipral-core, sipral-ua | 1.2; built |
| 6750 | Bearer tokens: `Authorization: Bearer <b64token>` (§2.1), the `invalid_token` error (§3.1) | sipral-core | 1.2; built |
| 3515 | The REFER method: inside a call, and outside any dialog (§4.1) where the application turns it on (`allow_referrals`, `sipral_stack_config_t::referrals`), off and refused 403 by default | sipral-ua | phase 1 |
| 4488 | REFER without an implicit subscription: `Refer-Sub: false` granted, `norefersub` understood | sipral-ua | phase 1 |
| 3891 | The Replaces header | sipral-ua | phase 1 |
| 3892 | The `Referred-By` header, copied onto the INVITE a REFER triggers (§2.2). It is what the sender wrote: authorise a transfer by its target | sipral-ua | phase 1 |
| 6665 | Event notification framework: the subscriber, with the dialog the NOTIFY opens, refresh, expiry, Timer N, forking and re-subscription. The notifier for `refer` (RFC 3515): its `expires`, a subscriber's refresh and unsubscription, and the timeout that ends one nobody refreshed | sipral-ua | phase 2 |
| 3842 | Message waiting indication: the subscription is the framework's, and the `application/simple-message-summary` body is parsed into per-class counts, `UaEvent::MessagesWaiting` reporting the `voice-message` one | sipral-ua | phase 2, built |
| 3428 | The MESSAGE method, pager-mode instant messaging in both directions, in and out of a dialog, with the §8 size policy and 200/202/415/413 | sipral-ua | phase 2, built |
| 3608 | Service-Route, learned from the 200 OK to REGISTER and preloaded on the INVITEs and SUBSCRIBEs the account starts towards its registrar; not on the REGISTER itself | sipral-ua | phase 2, built |
| 4235 | Dialog event package, and the `application/dialog-info+xml` reader a busy lamp field is built on | sipral-ua | phase 2 |
| 3856 | Presence event package: the subscription is the framework's, and the PIDF body reaches the application whole | sipral-ua | phase 2 |
| 6026 | Correct transaction handling for 2xx | sipral-core | phase 1 |
| 5057 | Multiple dialog usages in one call: read for the one point this stack needs — a 503 that answers a single non-INVITE transaction ends only that transaction, not the dialog — to decide that the per-dialog ceiling on those refuses the transaction and nothing else | sipral-core | phase 1 |
| 5626 | Outbound: managing client connections | sipral-ua | phase 2 |
| 3327 | The Path header, which Outbound registrations travel on | sipral-ua | phase 2 |
| 5627 | Globally routable UA URIs (GRUU): asked for on REGISTER, learned from this instance's `Contact`, and used as the `Contact` of what opens a dialog, public or temporary as §3.3 says | sipral-ua | phase 2, built |
| 7315 | P-Associated-URI, reported to the application from the 200 OK to REGISTER (obsoletes RFC 3455) | sipral-ua | phase 2, built |
| 8599 | Push notification bindings: `pn-provider`, `pn-prid`, `pn-param`, and the 555 refusal | sipral-ua | phase 4 |
| 7118 | SIP over WebSocket: `WS` and `WSS` in `Via` and `transport=`, one message per WebSocket message, the `sip` subprotocol asked for and required, and a client's `Via` and `Contact` naming a random host under `.invalid` (Appendix B.1) | sipral-core, sipral-ua | phase 2, built |
| 6455 | The WebSocket protocol, client side, on a connection the application opened: the opening handshake and its `Sec-WebSocket-Accept`, masked frames, fragments reassembled, ping and pong, the closing handshake | sipral-ua | phase 2, built |
| 3323 / 3325 | Privacy, and asserted identity: `P-Asserted-Identity` read behind a per-account trust gate (§8), `Privacy` read and written, anonymous calls per account (§4.1.1.3) with the identity asserted only toward a trusted peer | sipral-ua | phase 2, built |
| 3326 | The Reason header: read on the BYE, the CANCEL or the refusal that ends a call, written on a hangup and on the BYE to a fork branch that answered too late | sipral-ua | phase 2, built |
| 6432 | Q.850 `Reason` values in responses: read on a refusal, written on this end's own | sipral-ua | phase 2, built |
| 5373 | Answer-Mode and Priv-Answer-Mode: read and handed to the application's policy, `answermode` understood | sipral-ua | phase 2, built |
| 7462 | Alert-Info URNs: `urn:alert:source:internal` and `external` read; the rest carried | sipral-ua | phase 2, built |
| 5806 | Diversion (historic, and what trunks still send): read, and written on this end's own 3xx | sipral-ua | phase 2, built |
| 7044 | History-Info: read, with RFC 4458's `cause` and the `Reason` escaped into each target | sipral-ua | phase 2, built |
| 4475 | SIP torture test messages | test corpus | phase 1 |
| 7616 | HTTP Digest: challenge, `qop`, nonce count restarted only for a new nonce (§3.4) | sipral-core | phase 1 |
| 6086 | The INFO framework: DTMF over SIP INFO, and the `Info-Package` and `Recv-Info` headers (§5.2.3, 469) of trickle ICE's package | sipral-ua | phase 2; Info Packages in 1.3 |
| 3903 | PUBLISH: the RFC 6035 report, an account's presence (`publish_presence`) and any package's state, refreshed and modified under the entity tag the compositor gave and removed with `Expires: 0` | sipral-ua | phase 2, built |
| 4575 | Conference event package: `application/conference-info+xml` read, full and partial documents merged as §4.6 says | sipral-ua | phase 2, built |
| 4579 | Conferencing for user agents: `isfocus` read from the far end's `Contact` and written on this end's, and the conference subscribed outside the call's dialog (§3.4) | sipral-ua | phase 2, built |
| 7866 / 7865 | SIPREC: a recording session placed to a recording server with `Require: siprec`, `+sip.src` and the metadata in a `multipart/mixed` body, new metadata always with an offer (§9.1), an encrypted call's copies kept encrypted unless the account allows otherwise (§12.2); and the recording server's side | sipral-ua, sipral | phase 2, built |
| 5621 / 2046 | Multipart bodies, read and written, for a recording session's offer and metadata, and for the SDP beside a carrier gateway's ISUP: every required part understood or the request refused 415 (§8.2), the SDP part the session description | sipral-core, sipral-ua | phase 2, built; ISUP beside it phase 7 |
| 3204 | The `application/ISUP` body, alone or in `multipart/mixed` beside the SDP: `version` and `base` read into a variant, the ITU-T and ETSI ones decoded, the `signal` disposition's `handling` honoured (§6), required by default | sipral-core, sipral-ua | phase 7, built |
| 3372 | SIP-T: an endpoint on a gateway's trunk reads the encapsulated ISUP and sends none (§4.1); mid-call ISUP in an INFO taken (§5.4) | sipral-ua | phase 7, built |
| 3398 | ISUP to SIP mapping, as an endpoint reads it: the IAM's calling party number into the asserted identity and `Privacy: id` (§8.2.1), its redirecting and original called numbers into the diversions, a REL's cause into the call's end with the `Reason` header preferred (§7.2.3) | sipral-ua | phase 7, built |
| ITU-T Q.763 | ISUP formats and codes: the general layout and pointers (§1, §2), IAM, ACM, CPG, ANM, CON, REL and RLC read and written, every other message type recognised by its Table 4 code; the calling, called, original called, redirecting, redirection, connected and generic numbers, redirection information, cause indicators, nature of connection, forward and backward call indicators and event information | sipral-core | phase 7, built |
| ITU-T Q.850 | The cause value and location of the cause indicators, octet 3a included; the names of the ITU-T cause values, written on a call's end | sipral-core | phase 7, built |
| ITU-T Q.1912.5 | SIP-I, as the endpoint a gateway's call reaches: the ISUP read where the SIP headers say less, the calling number behind the trust gate | sipral-ua | phase 7, built |
| 8224 | Authenticated identity: every INVITE an account places signed (§6.1), and the caller of every INVITE verified before the phone rings (§6.2), reported or refused with §6.2.2's response | sipral-stir, sipral-ua | phase 2, built |
| 8225 | PASSporT, in the full form a signer that reads its own clock must use | sipral-stir | phase 2, built |
| 8588 | SHAKEN's `attest` and `origid` | sipral-stir | phase 2, built |
| 8226 | STIR certificates and TNAuthList; a certificate naming only a service provider code accepted where the application says so (§9) | sipral-stir | phase 2, built |
| 5922 | Domain certificates in SIP: the identity a TLS server's certificate must carry (§7.1, §7.2), a `sip:` URI in `subjectAltName` included, with the name constraints of the authorities above it | sipral-core (`domain_certificate`), over the chain the caller's TLS verified; `docs/22-tls.md` shows the check per platform | phase 3 |
| 3841 | Caller preferences: `Accept-Contact`, `Reject-Contact` and `Request-Disposition` known to the parser, with their compact forms, and carried | sipral-core | phase 1 |
| 2543 | Backward compatibility: tagless `From`, branch without the magic cookie | sipral-core | phase 1 |

## Media

| RFC | Title | Crate | Status |
|---|---|---|---|
| 3550 | RTP and RTCP | sipral-rtp | phase 1 (send/receive), phase 2 (adaptive buffer) |
| 3551 | RTP profile for audio and video | sipral-rtp | phase 1 |
| 4733 | RTP payload for DTMF, both directions. The packet and the timestamp rules are `sipral-rtp`'s; the schedule is the facade's, because a packet per captured frame needs a frame boundary and the layer that writes the packet never sees one. `telephone-event` is offered on the clock of each codec offered | sipral-rtp, sipral | phase 2 |
| 3711 | SRTP | sipral-rtp | phase 2 |
| 6188 | AES-256 for SRTP: the `AES_256_CM_HMAC_SHA1_80` and `_32` suites and the `AES_256_CM_PRF` key derivation. Proved against §7's own AES-256-CM keystream and `AES_256_CM_PRF` test vectors | sipral-rtp | phase 2; done |
| 4568 | SDES key exchange in SDP | sipral-core | phase 2 |
| 7714 | AES-GCM for SRTP: `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM`, the RFC 7714 §8.1 IV formation for SRTP and §9.1 for SRTCP (the E bit and SRTCP index inside the associated data, not the cipher), and the SDES (§14.1) and DTLS-SRTP (§14.2, profiles `0x0007`/`0x0008`) registrations. Proved against every §16–§17 test vector, SRTP and SRTCP, both key widths, byte for byte | sipral-rtp, sipral-core, sipral-dtls | phase 2; done |
| 5764 | DTLS-SRTP: the `use_srtp` extension and the keys it exports. Negotiated by the handshake in `sipral-dtls` — required in both hellos, the profile chosen by the server from the client's list, no MKI agreed — and the key layout of §4.2 for `SRTP_AES128_CM_HMAC_SHA1_80`, `_32` and RFC 7714 §14.2's `SRTP_AEAD_AES_128_GCM`, `_256_GCM`, exported at each profile's own width once both Finished messages are verified; the server's own order of preference puts the two AEAD profiles first, so a clean handshake between two builds of this stack settles on `AEAD_AES_256_GCM` and a peer offering only the two AES-128-CM profiles still completes on one of those | sipral-dtls, sipral-rtp | phase 2; done, and keying `sipral-rtp` with the export is `sipral`'s `dtls` feature |
| 5763 | The DTLS-SRTP framework: a certificate from both ends, each checked against the fingerprint the other's signalling carried, and `a=setup` deciding which end sends the ClientHello. The handshake half is in `sipral-dtls` | sipral-dtls | phase 2; done, both halves — the facade writes the fingerprint and the role and starts the handshake |
| 8827 | WebRTC security, §6.5: the suite and curve every peer supports, no NULL SRTP profile, no MKI, renegotiation refused with `no_renegotiation` | sipral-dtls | phase 2; done |
| 6347 | DTLS 1.2, both roles, written in-tree over permissively licensed primitives, with a full handshake for every association: renegotiation is refused. The record layer with its epoch, 48-bit sequence number and anti-replay window; handshake fragmentation and bounded reassembly; the client and server state machines with the server's stateless HelloVerifyRequest cookie; flight retransmission on the timer of §4.2.4.1; alerts and closure | sipral-dtls | phase 2; done, driven from `MediaSession` |
| 5246 | TLS 1.2, where DTLS 1.2 defers to it: the PRF with SHA-256, the master secret, `verify_data`, the key block, AEAD record protection, the hello and key exchange messages and their checks, the alert protocol | sipral-dtls | phase 2; done |
| 7627 | The extended master secret, required in both hellos: a peer without it is refused, and the exporter refuses a master secret made without it, since §5.4 requires such a session to disable RFC 5705 | sipral-dtls | phase 2; done |
| 5288 | AES-GCM cipher suites: the nonce and the additional data of each protected record | sipral-dtls | phase 2; done |
| 5289 | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, the suite a server negotiates, and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, which a client also offers for a server certified with RSA | sipral-dtls | phase 2; done |
| 8422 | ECC cipher suites: named curves and point formats, the ServerKeyExchange and ClientKeyExchange of ECDHE, ECDSA signatures in DER, public key validation | sipral-dtls | phase 2; done |
| 5746 | `renegotiation_info`, empty on the initial handshake, which is the only one performed: sent empty by a client, echoed by a server, refused when it is not empty | sipral-dtls | phase 2; done |
| 4145 | `a=setup`, which end starts the handshake. The role it gives — the active end is the DTLS client, `actpass` decided by the answer — is `setup::dtls_role` in `sipral-dtls`; the attribute itself is read and written by `sipral-core` | sipral-core, sipral-dtls | phase 2; done — the facade remembers what it wrote, since the role reads the offer's value and the answer's together |
| 5705 | Keying material exporter, for the SRTP keys | sipral-dtls | phase 2; done |
| 8122 | `a=fingerprint`, the only thing a peer's certificate is checked against. `sha-256` fingerprints are written; `sha-512`, `sha-384`, `sha-256` and `sha-1` ones are read, the strongest offered checked, and compared in constant time, in `sipral-dtls` | sipral-core, sipral-dtls | phase 2; done, and every `a=fingerprint` of a description is carried rather than the first |
| 5280 | X.509 v3: a self-signed certificate written, a peer's read as far as its public key | sipral-dtls | phase 2; done |
| 5480 / 5758 / 3279 | An ECDSA P-256 key and signature in a certificate: `id-ecPublicKey` with the named curve, `ecdsa-with-SHA256`, `Ecdsa-Sig-Value` | sipral-dtls | phase 2; done |
| 3279 §2.3.1 / 8017 | An RSA key in a peer's certificate, `rsaEncryption` with NULL parameters, and RSASSA-PKCS1-v1_5 over SHA-256, verified only — this end never signs with RSA — under a modulus of 2048 to 8192 bits (RFC 9325 §4.5) | sipral-dtls | phase 2; done — proven in the lab against FreeSWITCH's own RSA-4096 certificate |
| 7983 | Telling DTLS, STUN and RTP apart on one socket | sipral-nat | phase 2; done — `Demux::Dtls` on the first octet, read by `MediaSession::receive`; the one 5-tuple a WebRTC line's bundled stream runs on (1.3) |
| 5761 | Multiplexing RTP and RTCP | sipral-rtp | phase 2 |
| 6716 | Opus | sipral-media | phase 2 |
| 7587 | RTP payload format for Opus | sipral-media | phase 2 |
| 3389 | Comfort noise payload | sipral-media | phase 2 |
| ITU-T G.711 | A-law and µ-law | sipral-media | phase 1 |
| ITU-T G.722 | 7 kHz at 64 kbit/s | sipral-media | phase 2 |
| ITU-T G.729 | 8 kbit/s CS-ACELP, written from the Recommendation and G.Imp729: Annex A's encoder and decoder, and Annex B over them — the voice activity detector, DTX with SID frames, and comfort noise — bit-exact against every ITU Annex A and Annex B conformance stream and input; RTP payload type 18 with any number of 10 ms frames a packet and at most one SID frame after them (RFC 3551 §4.5.6), offered only when an order names it. Annex B is used where the catalogue allows it and both descriptions say so; a SID frame received is always played as Annex B's comfort noise. The base patents are reported expired since 2017 and that is confirmed before it ships | sipral-media, sipral | phase 2; built, interoperable — the lab's `g729` flow, through Asterisk's echo extension untranscoded |
| 4856 | Media type registrations for the RTP audio payloads, among them `audio/G729` and its `annexb` parameter (§2.1.9, carried over from RFC 3555 §4.1.9): absent means yes | sipral | phase 2; done for G.729 — an offer states `annexb=yes` (or `no`, per `CodecCatalog::with_g729_annex_b`), an answer follows the offer, and the encoder uses Annex B only where both said yes; a re-offer the user agent answers by itself echoes the offer's value |
| 3611 | RTCP-XR: the XR packet and the VoIP Metrics report block (§4.7), including the Appendix A.2 burst/gap classification, negotiated with `a=rtcp-xr` (§5) on both offer and answer. The R factor and the two MOS fields come from the ITU-T G.107 E-model, simplified, with the codec's own G.113 Appendix I `Ie`/`Bpl` mapped in `sipral`; a codec G.113 does not tabulate reports §4.7.5's "unavailable" value, so a score is always one the standard backs | sipral-rtp, sipral-core, sipral | phase 2; done |
| 6035 | Quality reports published as `vq-rtcpxr` over a PUBLISH (RFC 3903) when an account names a collector, once per call on call end. `LocalMetrics` always; `RemoteMetrics` from the last RTCP XR VoIP Metrics block (RFC 3611 §4.7) the far end sent about this end's stream, left out when it sent none | sipral-ua, sipral | phase 2; done |
| 8842 | `a=setup` in re-offers | sipral | phase 2; done |
| 6184 | H.264 in RTP: single packets, aggregation and fragments, `packetization-mode` 0 and 1, the parameter sets in the description and in the stream | sipral-rtp, sipral-core | phase 6, built |
| 7741 | VP8 in RTP: the payload descriptor, frames split and joined, the far end's limits on size and rate | sipral-rtp, sipral-core | phase 6, built |
| 5104 / 5168 | A keyframe asked for with a Full Intra Request, and with a SIP INFO where the far end takes no RTCP for it | sipral-rtp, sipral | phase 6, built |
| 4585 / 5506 | RTP/AVPF with Generic NACKs and `trr-int`, and reduced-size RTCP, offered when a call asks for them and answered whenever offered | sipral-rtp, sipral | phase 2, built |
| 4103 / 2198 | Real-time text: T.140 on a stream of its own beside the audio, with two redundant generations | sipral-rtp, sipral | phase 2, built |
| 5124 | RTP/SAVPF, and `UDP/TLS/RTP/SAVPF` (RFC 5764 §8): offered by a WebRTC line (`CodecCatalog::with_webrtc`) and by a call that asks for feedback, answered on the offer's profile whenever offered | sipral | 1.3; built |
| 8843 | BUNDLE, for one audio stream: a WebRTC line offers it alone in a group (§7.2) with the MID extension (§9.1); any catalogue answers an offer that bundles with the tags back, the group of the streams it accepted in the offer's order (§7.3.1, §7.3.3), mux whatever its own setting (§9.3.1.2), the extension under the offer's number; the tag sent in the first fifty RTP packets and every RTCP report (§15) when both descriptions map it | sipral-core, sipral, sipral-rtp | 1.3; built |
| 5888 | `a=group` and `a=mid`, read and written for BUNDLE | sipral-core, sipral | 1.3; built |
| 8858 | Exclusive RTP/RTCP multiplexing: `a=rtcp-mux-only` offered by a WebRTC line (§4.2), an offer carrying it answered with `a=rtcp-mux` (§4.3) | sipral | 1.3; built |
| 8285 | RTP header extensions: the one-byte and two-byte forms written for the MID extension, `a=extmap` read; extensions received are skipped | sipral-rtp, sipral-core | 1.3; built |
| 7941 | SDES items carried in an RTP header extension, for the MID item (`urn:ietf:params:rtp-hdrext:sdes:mid`, RFC 8843 §14) | sipral-rtp | 1.3; built |
| 8830 | `a=msid`: written by a WebRTC line (§2), read past when a peer writes it | sipral | 1.3; built |
| 5576 | `a=ssrc` with `cname`, written by a WebRTC line and on any bundled answer; a peer's read past | sipral | 1.3; built |

## NAT

| RFC | Title | Crate | Status |
|---|---|---|---|
| 8489 | STUN | sipral-nat, sipral, sipral-ua | phase 2; done — the Binding client reached through `sipral::Mappings` and `SIPRAL_NAT_STUN`, its answer in the `Contact` and in `c=`/`m=` |
| 5389 | STUN, previous version, for compatibility | sipral-nat | phase 2; the same client, which reads a server that has not moved |
| 8656 | TURN | sipral-nat, sipral | phase 4; a relay allocated before the call by `sipral::Relays` (`turn_server` in the C ABI) and taken over by the full ICE agent as the relayed candidate, over UDP, TCP or TLS to the server (§3.1, `turn_transport`), the stream framed as §12.5 says and the connection the application's |
| 8445 | ICE, lite role | sipral-nat | phase 2; done: `IcePolicy::Lite`, in a build with the `ice-lite` feature or `headless` beside `ice`, and `SIPRAL_ICE_LITE` over the C ABI, for a host reachable at the address it advertises (the headless agent on a server) |
| 8445 | ICE, full role: gathering, checks, nomination, role conflicts, restarts. Off by default on a desktop | sipral-nat, sipral | phase 4; a host candidate, a server-reflexive one from the stack's own STUN mapping of the socket, and a relayed one from a TURN allocation, all in hand before the offer is written |
| 7675 | STUN consent freshness, for a session ICE established | sipral-nat, sipral | phase 4 |
| 5245 | ICE, previous version, for compatibility | sipral-nat | phase 2; the RFC 8445 agents answer an RFC 5245 peer (RFC 8445 §10) |
| 8863 | ICE patiently awaiting connectivity: a checklist with nothing left to check is waited on, not failed | sipral-nat, sipral | phase 4 |
| 8839 | SDP offer/answer procedures for ICE (`a=ice-lite`, `a=candidate`, `a=ice-pacing`, `a=ice-mismatch`) | sipral-nat, sipral, sipral-ua | phase 2; the facade writes the attributes and the user agent carries them onto an answer it writes itself |
| 8838 | Trickle ICE: candidates paired as they come, checklists that start empty, unfreezing by §12, `a=end-of-candidates`, half trickle (§16) | sipral-nat, sipral | 1.3, built: `IceConfig::trickle`, `IceTrickle` on the catalogue and `SIPRAL_ICE_TRICKLE_*` over the C ABI; off by default |
| 8840 | Trickle ICE for SIP: the `trickle-ice` Info Package, `application/trickle-ice-sdpfrag`, INFO in the early dialog once the far end's 18x or PRACK says it holds the dialog (§4.3), one INFO pending at a time (§10.9), `Require: trickle-ice` for a call that assumes it (§5.1) | sipral-ua, sipral-nat, sipral | 1.3, built: `sipral_ua::trickle` and `sipral_nat::ice::SdpFrag`; proven in the lab through Kamailio and two NATs, and half trickle against Asterisk |
| 7362 | Latching: hosted NAT traversal for media | sipral-rtp | phase 1 |

What comes next is in [10-roadmap.md](10-roadmap.md).

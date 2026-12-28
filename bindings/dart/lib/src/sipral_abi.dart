// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Printed from the declarations in crates/sipral-ffi by tools/abi-gen. Do
// not edit: `cargo run -p sipral-abi-gen` writes it again, and
// `scripts/check.sh` fails when what is committed is not what came out.
//
// The raw dart:ffi surface over the C ABI: one class per struct and
// union, laid out as `bindings/c/include/sipral.h` lays it out, the
// enumerations as integer constants, the callbacks as function types,
// and every entry point in `Sipral`, looked up in the library
// `Sipral.open` opened and checked. Names are Dart's: `SipralEvent`
// for `sipral_event_t`, `bindAddressLen` for `bind_address_len`,
// `stackCreate` for `sipral_stack_create`; a reserved word has a `$`
// after it.
//
// Nothing here is idiomatic. The stack, the account, the call and the
// event stream in `bindings/dart/lib/src/` are written against this
// file by hand, and are what an application reaches for.

// ignore_for_file: constant_identifier_names, non_constant_identifier_names

import 'dart:ffi' as ffi;
import 'dart:io' show File, FileSystemEntity, Platform;
import 'dart:isolate' show Isolate;

/// An opaque reference to something this library owns.
///
/// A number, not a pointer: nothing is read from it, and only this
/// library makes one. Zero is never a live handle.
///
/// An account or call handle is valid only on the stack that minted it;
/// on any other stack it is `SIPRAL_STATUS_INVALID_HANDLE`.
typedef SipralHandle = ffi.Uint64;

/// The one callback a stack has.
///
/// Called inside `sipral_stack_poll` on its thread, never concurrently
/// for one stack. Must not unwind. May call back into the library
/// (`docs/08-ffi.md`, "The shape").
typedef SipralEventCallback = ffi.Void Function(ffi.Pointer<SipralEvent> event, ffi.Pointer<ffi.Void> userData);

/// The Dart function a `NativeCallable<SipralEventCallback>` is built from.
typedef SipralEventCallbackDart = void Function(ffi.Pointer<SipralEvent> event, ffi.Pointer<ffi.Void> userData);

/// The screening policy: called once per INVITE, before it has any
/// effect. Installed with sipral_stack_screen.
///
/// **It runs with the stack's lock held** (see the module docs), unlike
/// SipralEventCallback. **It must
/// not call back into the stack it was given**, from any thread; such a
/// call is answered `SIPRAL_STATUS_BUSY`. Another stack is fine. It must
/// not unwind across the boundary.
///
/// `request` and what it points at are valid for this call only.
///
/// **The answer is a SIP status code.** `SIPRAL_SCREEN_ACCEPT` (200) lets
/// the INVITE through as if no policy were installed. 400 to 699 refuses
/// with that status. Anything else refuses with 500: zero (a listener that
/// threw), a 1xx (would leave the transaction open), another 2xx, or a 3xx
/// (no `Contact` to redirect to).
typedef SipralScreenCallback = ffi.Uint32 Function(ffi.Pointer<SipralScreenRequest> request, ffi.Pointer<ffi.Void> userData);

/// The Dart function a `NativeCallable<SipralScreenCallback>` is built from.
typedef SipralScreenCallbackDart = int Function(ffi.Pointer<SipralScreenRequest> request, ffi.Pointer<ffi.Void> userData);

/// The message hook: called once per SIP message out and once per message in. Installed
/// with sipral_stack_message_hook.
///
/// **It runs with the stack's lock held** (see the module docs). **It must not call back into
/// the stack it was given**, from any thread; such a call is answered `SIPRAL_STATUS_BUSY`.
/// It must not unwind across the boundary, and should return quickly: every message waits
/// for it.
///
/// `hooked` and what it points at are valid for this call only.
///
/// **The answer** is `SIPRAL_HOOK_KEEP`, `SIPRAL_HOOK_REPLACE` (after handing the new message
/// to `sipral_hooked_message_replace`) or `SIPRAL_HOOK_DROP`; any other value keeps the
/// message.
typedef SipralMessageHookCallback = ffi.Uint32 Function(ffi.Pointer<SipralHookedMessage> hooked, ffi.Pointer<ffi.Void> userData);

/// The Dart function a `NativeCallable<SipralMessageHookCallback>` is built from.
typedef SipralMessageHookCallbackDart = int Function(ffi.Pointer<SipralHookedMessage> hooked, ffi.Pointer<ffi.Void> userData);

/// Echo cancellation, gain control or noise suppression, run over one
/// frame, or told to forget what it has learned — SipralProcessorFrame
/// says which. Installed with sipral_media_attach_processor.
///
/// **It runs with this call's media locked** (see
/// sipral_media_attach_processor): it must not call into the media
/// handle it was attached through, on any thread, and must not unwind.
///
/// `frame` and what it points at are library-owned, valid only during the
/// call.
typedef SipralProcessorCallback = ffi.Void Function(ffi.Pointer<SipralProcessorFrame> frame, ffi.Pointer<ffi.Void> userData);

/// The Dart function a `NativeCallable<SipralProcessorCallback>` is built from.
typedef SipralProcessorCallbackDart = void Function(ffi.Pointer<SipralProcessorFrame> frame, ffi.Pointer<ffi.Void> userData);

/// Where the packets the engine encodes go: the application's, called
/// on the engine's thread with one `sipral_audio_transmit_t` per packet.
typedef SipralAudioTransmitCallback = ffi.Void Function(ffi.Pointer<SipralAudioTransmit> transmit, ffi.Pointer<ffi.Void> userData);

/// The Dart function a `NativeCallable<SipralAudioTransmitCallback>` is built from.
typedef SipralAudioTransmitCallbackDart = void Function(ffi.Pointer<SipralAudioTransmit> transmit, ffi.Pointer<ffi.Void> userData);

/// Where a stack's log lines go. Installed with
/// sipral_stack_log.
///
/// Called on the thread that just finished a call into this stack, with
/// nothing held, so it may call back into the library. One line at a
/// time, never on two threads at once. It must not unwind.
///
/// `record` and what it points at are valid for this call only.
typedef SipralLogCallback = ffi.Void Function(ffi.Pointer<SipralLogRecord> record, ffi.Pointer<ffi.Void> userData);

/// The Dart function a `NativeCallable<SipralLogCallback>` is built from.
typedef SipralLogCallbackDart = void Function(ffi.Pointer<SipralLogRecord> record, ffi.Pointer<ffi.Void> userData);

/// The result of a call across the C ABI.
///
/// The numbers are ABI: stable for the major version, new ones only at the
/// end. 17 is reserved forever and never returned.
///
/// Typed `int32_t`: zero is success, failures are positive, none negative.
/// Read an unknown status from a newer library as a failure.
abstract final class SipralStatus {
  /// The call did what it was asked to.
  static const int ok = 0;

  /// A pointer was null where one is required, a length disagreed with what
  /// it describes, or a value was outside what the call accepts.
  static const int invalidArgument = 1;

  /// The handle never came from this library, or it came from a stack
  /// other than the one it was used with.
  static const int invalidHandle = 2;

  /// The handle came from this library and what it named is gone: a use
  /// after free, or a second free.
  static const int staleHandle = 3;

  /// A versioned struct declared a size this build cannot work with, or a
  /// binding asked for an ABI this library does not provide.
  static const int unsupportedVersion = 4;

  /// The buffer supplied is too small. The length needed has been written to
  /// the out parameter, and nothing was written to the buffer.
  static const int bufferTooSmall = 5;

  /// The object is already in use by another call, including one further
  /// down the same call stack. Nothing was done, and nothing blocked.
  static const int busy = 6;

  /// No room: an object table is full, the RTP port range is spent, or a
  /// call's queue (DTMF, payload types, real-time text) is full. Nothing
  /// was done; the last error says which. `SIPRAL_STATUS_LIMIT_REACHED`
  /// is the application's own ceiling.
  static const int exhausted = 7;

  /// A panic was caught at the boundary. The call did not finish; the last
  /// error carries the panic's message.
  static const int panic = 8;

  /// Not possible in the object's current state, e.g. answering a call
  /// this end placed, or DTMF before there is a dialog.
  static const int wrongState = 9;

  /// The request could not be assembled or handed to a transport. Nothing
  /// went out, and the call did not change.
  static const int notSent = 10;

  /// The value is valid in this ABI but this build has no code for it.
  /// Nothing was applied, and retrying will not help. Unlike
  /// SipralStatus.invalidArgument, the value is not wrong; unlike
  /// SipralStatus.unsupportedVersion, it is not about struct shape.
  /// Exists so that nothing is ever silently accepted and ignored.
  static const int notSupported = 11;

  /// A byte stream carried something that starts no known message. A
  /// stream has no resync point: close the connection. The last error
  /// says what was lost.
  static const int streamBroken = 12;

  /// An audio device id the engine never listed. Refused before any
  /// platform call; `sipral_audio_device_at` lists the ids.
  static const int noSuchDevice = 13;

  /// The audio device cannot serve: no channels in that direction,
  /// unplugged, or the platform refused it. The last error says which.
  static const int deviceUnusable = 14;

  /// The platform did not answer about its audio devices within
  /// `sipral_stack_config_t::audio_probe_ms`. Nothing was done.
  static const int deviceTimedOut = 15;

  /// The stack already holds or awaits `sipral_stack_config_t::max_dialogs`
  /// calls. Nothing went out. An ended call makes room; a higher limit
  /// needs a new stack.
  static const int limitReached = 16;

  /// Refused by the security policy (ABI 0.31): unencrypted audio where
  /// SRTP is required, or a policy weaker than the account's. A refused
  /// INVITE was answered 488; an outgoing call never left.
  static const int securityPolicy = 18;

  /// The recording file would not take a write (disk full, volume gone).
  /// A bad path is `SIPRAL_STATUS_INVALID_ARGUMENT` instead. The recording
  /// stopped; the file holds audio up to the last checkpoint.
  static const int recordingFailed = 19;

  /// The call never negotiated this, e.g. text on a call with no `m=text`
  /// stream. Only a new accepted offer changes it.
  static const int notNegotiated = 20;

  /// The far end's Contact never carried `isfocus` (RFC 4579 §4.1), so
  /// there is no conference to name or subscribe to.
  static const int notAFocus = 21;

  /// The transport has failed or closed and was not bound again. Nothing
  /// went out. Reconnect, call `sipral_stack_transport_bind`, retry.
  static const int transportDown = 22;

  /// A local conference would not take the call (ABI 0.32): full, the
  /// call is already conferenced or joined with `sipral_call_join`, or its
  /// codec rate is not mixed. The last error says which.
  static const int conferenceRefused = 23;

  /// `now_ms` was more than 50 ms behind the last reading this stack saw
  /// (ABI 0.33). Nothing was done and the clock did not move; read the
  /// clock again and retry. Repeated, it means the clock went backwards.
  static const int clockBehind = 24;

  /// The TLS certificate's SHA-256 fingerprint differs from
  /// `sipral_account_config_t::tls_pin_sha256` (ABI 0.34). Refuse the
  /// handshake (`docs/22-tls.md`).
  static const int certificateRefused = 25;

  /// About to advertise an address the peer cannot reach (ABI 0.34):
  /// loopback to a remote peer, or the unspecified address in a `Contact`.
  /// Nothing was sent; the last error names both addresses.
  /// `sipral_advertised_address` finds the right one.
  static const int unreachableAddress = 26;
}

/// What a stack speaks. Names for `sipral_stack_config_t::transport`. Zero is
/// not one, so a caller who meant TLS is never put on the wire in the clear.
abstract final class SipralTransport {
  /// UDP.
  static const int udp = 1;

  /// TCP.
  static const int tcp = 2;

  /// TLS over TCP.
  static const int tls = 3;

  /// WebSocket.
  static const int ws = 4;

  /// WebSocket over TLS.
  static const int wss = 5;
}

/// Why a transport could not deliver. Names for sipral_stack_transport_failed's `error`.
///
/// Coarse on purpose: a client transaction terminates on every one of these (§17); the
/// detail belongs in the caller's log.
abstract final class SipralTransportError {
  /// Anything the caller could not classify.
  static const int other = 0;

  /// Nothing is listening at the far end.
  static const int connectionRefused = 1;

  /// An established connection was reset.
  static const int connectionReset = 2;

  /// No route, or an ICMP unreachable.
  static const int unreachable = 3;

  /// The connection attempt or the write timed out.
  static const int timedOut = 4;

  /// The connection was closed and cannot be written to again.
  static const int closed = 5;
}

/// Why a TLS connection was refused, as the TLS library that ran it said it. Names for
/// `sipral_transport_failure_t::tls` and `sipral_transport_failed_event_t::tls`.
///
/// The stack links no TLS library (`docs/22-tls.md`); it carries the classification of
/// whoever ran the connection: the application, a binding, or the networking component
/// (`sipral_network_start`). A connection never answered is
/// `SIPRAL_TRANSPORT_ERROR_CONNECTION_REFUSED` with this left at none.
abstract final class SipralTlsFailure {
  /// Not a TLS failure, or one the application could not classify.
  static const int none = 0;

  /// No trusted authority: self-signed, an unprovided private CA, or not the pinned one.
  static const int untrusted = 1;

  /// The certificate is trusted and names another server.
  static const int nameMismatch = 2;

  /// The certificate has expired, or is not valid yet.
  static const int expired = 3;

  /// The handshake failed: no common version or cipher, a server alert, or no TLS there.
  static const int handshakeRefused = 4;

  /// The server asked for a client certificate and this end had none to present.
  static const int clientCertificateRequired = 5;

  /// The server refused the client certificate this end presented: an authority it does
  /// not trust, a revoked certificate, or one it does not accept for this account.
  static const int clientCertificateRefused = 6;

  /// The client certificate's private key could not be used: not found, locked with the
  /// device, its use refused by the user, or invalidated by the platform.
  static const int clientKeyUnavailable = 7;

  /// The client certificate has expired or is not valid yet, as this end read its dates
  /// before connecting or as the server's alert said.
  static const int clientCertificateExpired = 8;
}

/// The three answers a setting can give in a struct that starts out zeroed.
///
/// Not a boolean: zero must mean "unset", so the library never turns a
/// control off because the caller left it zeroed.
abstract final class SipralToggle {
  /// Nothing was said; whatever this build defaults to.
  static const int default$ = 0;

  /// On.
  static const int on = 1;

  /// Off.
  static const int off = 2;
}

/// What a call or a stack says about SRTP. Names for
/// `sipral_stack_config_t::srtp` (the stack's default) and
/// `sipral_call_config_t::srtp` (a per-call override).
///
/// Zero means "unset": on the stack, the built-in default
/// SipralSrtp.notOffered; on a call, the stack's setting.
/// `docs/05-media.md` details each value.
abstract final class SipralSrtp {
  /// Do not offer it, but answer an offer on the secure profile with keys.
  static const int notOffered = 1;

  /// Offer it, and answer a plain offer plainly.
  static const int offered = 2;

  /// Offer it, and let no stream on this call carry audio unencrypted.
  static const int required = 3;

  /// Offer DTLS-SRTP (RFC 5764) on `UDP/TLS/RTP/SAVP`, and answer a plain
  /// offer plainly.
  ///
  /// The key never travels in the body, so this is sound over a readable
  /// SIP transport. Costs a round trip of silence at call start. The
  /// application **must** drain sipral_media_poll_transmit, or the
  /// call is up, silent, and reports no error.
  ///
  /// `SIPRAL_STATUS_NOT_SUPPORTED` in a build without
  /// `SIPRAL_FEATURE_DTLS_SRTP`.
  static const int dtls = 4;

  /// Offer DTLS-SRTP and allow no other keying, including an answer
  /// carrying `a=crypto`.
  static const int dtlsRequired = 5;

  /// DTLS-SRTP with SDES fallback, never unencrypted. The offer is one
  /// `RTP/SAVP` stream with both fingerprint and crypto lines; the answer
  /// decides. An incoming offer is answered the way it was keyed; a plain
  /// one is refused with 488.
  ///
  /// `SIPRAL_STATUS_NOT_SUPPORTED` in a build without
  /// `SIPRAL_FEATURE_DTLS_SRTP`.
  static const int dtlsOrSdes = 6;

  /// Offer SDES on plain `RTP/AVP` ("SRTP optional"): encrypted when the
  /// answer takes an `a=crypto` line, plain otherwise. For servers that
  /// reject `RTP/SAVP` with 488. Not standard (RFC 4568 defines the
  /// attribute for secure profiles). An incoming `RTP/AVP` offer with a
  /// usable line is answered with a key, anything else as `Offered`.
  static const int bestEffort = 7;
}

/// What a call or a stack says about ICE. Names for
/// `sipral_stack_config_t::ice` (the stack's default) and
/// `sipral_call_config_t::ice` (a per-call override).
///
/// Zero means "unset": on the stack, the built-in default
/// SipralIce.off; on a call, the stack's setting.
///
/// A call that offers ICE also asks for RFC 5761 multiplexing, whatever
/// `offer_rtcp_mux` says: this ABI names one address per stream.
abstract final class SipralIce {
  /// Do not offer it, and do not answer a peer that does. The default;
  /// `docs/06-nat.md` says why.
  static const int off = 1;

  /// Offer it, and use it against a peer that offers it back.
  ///
  /// A peer without ICE gets the call on the signalled address and
  /// symmetric RTP. The application **must** drain
  /// sipral_media_poll_transmit, or no path is ever chosen.
  ///
  /// `SIPRAL_STATUS_NOT_SUPPORTED` in a build without
  /// `SIPRAL_FEATURE_ICE`.
  static const int offered = 2;

  /// Offer it, and let no stream carry audio on a path ICE did not check.
  ///
  /// A peer that fails ICE ends the call's media with
  /// `SIPRAL_EVENT_KIND_MEDIA_FAILED` instead of falling back.
  static const int required = 3;

  /// Be an ICE-lite endpoint (RFC 8445 §2.5): `a=ice-lite`, one host
  /// candidate, answer a full peer's checks, use the pair it nominates.
  ///
  /// **Only for a server reachable at the address it advertises** (its
  /// own, or a one-to-one NAT's via `sipral_stack_nat_map`); never for a
  /// softphone. RFC 8445 Appendix A: lite "will not function when a lite
  /// implementation is placed behind a NAT". A peer with no ICE, or lite
  /// itself, gets the signalled address. The application still drains
  /// `sipral_media_poll_transmit` for check answers.
  ///
  /// `SIPRAL_STATUS_NOT_SUPPORTED` in a build without
  /// `SIPRAL_FEATURE_ICE`.
  static const int lite = 4;
}

/// One codec this ABI has a number for.
///
/// Values are permanent. Whether this build contains a codec is answered by
/// `SIPRAL_FEATURE_*` and `sipral_codec_at`, not by this list.
abstract final class SipralCodec {
  /// No codec: the call has none, or the event is not about one.
  static const int unknown = 0;

  /// G.711 mu-law, payload type 0.
  static const int pcmu = 1;

  /// G.711 A-law, payload type 8.
  static const int pcma = 2;

  /// G.722, wideband at the price of a narrowband stream.
  static const int g722 = 3;

  /// Opus. Declared in every build; presence is `SIPRAL_FEATURE_OPUS`.
  static const int opus = 4;

  /// G.729 Annex A, payload type 18. Offered only when a codec order names
  /// `G729`; offers `annexb=yes`, answers with the offer's `annexb`.
  static const int g729 = 5;

  /// L16 at 8 kHz mono, dynamic payload type `L16/8000`. Offered only
  /// when a codec order names it.
  static const int l16Narrowband = 6;

  /// L16 at 16 kHz mono, `L16/16000`. Offered only when a codec order
  /// names it.
  static const int l16Wideband = 7;
}

/// What became of one codec this call's catalogue could have used. Names
/// for SipralCodecCandidate.outcome.
abstract final class SipralCodecOutcome {
  /// Not an outcome: unknown to this ABI, or the struct was never filled.
  static const int unknown = 0;

  /// What the call agreed on. Exactly one candidate carries it, the same
  /// codec as `sipral_media_info_t::codec`.
  static const int chosen = 1;

  /// The far end's description did not name it.
  static const int notNamed = 2;

  /// The far end named it and this end had something better: the codec
  /// in `outranked_by` came first in this call's order.
  static const int outranked = 3;
}

/// Whether a SipralPathCandidate is a candidate pair or a relay.
abstract final class SipralPathKind {
  /// Not a kind: the struct was never filled in.
  static const int unknown = 0;

  /// A candidate pair the call's ICE checklist held (RFC 8445
  /// §6.1.2).
  static const int pair = 1;

  /// An allocation on a TURN server the call's agent held (RFC 8656).
  static const int relay = 2;
}

/// The kind of an ICE candidate (RFC 8445 §5.1.1). Names for
/// SipralPathCandidate.localKind and `remote_kind`.
abstract final class SipralCandidateKind {
  /// Not known: a relay's server, which is no candidate, or the far
  /// end of a pair a lite end took from a nomination and never learned
  /// the kind of.
  static const int unknown = 0;

  /// An address a socket of the host's own is bound to.
  static const int host = 1;

  /// The address a NAT maps the host's socket to, as a STUN or TURN
  /// server saw it.
  static const int serverReflexive = 2;

  /// An address a connectivity check revealed (RFC 8445 §7.3.1.3).
  static const int peerReflexive = 3;

  /// An address on a TURN server that relays for the host.
  static const int relayed = 4;
}

/// What became of one path a call's ICE agent tried. Names for
/// SipralPathCandidate.outcome.
abstract final class SipralPathOutcome {
  /// Not an outcome: unknown to this ABI, or the struct was never filled.
  static const int unknown = 0;

  /// The path the call's media takes: the selected pair (RFC 8445
  /// §8.1.2), or the relay it runs through.
  static const int selected = 1;

  /// A pair whose check succeeded, with nothing selected yet.
  static const int valid = 2;

  /// Nothing has decided it yet: a pair frozen, waiting its turn or
  /// with its check on the wire; a relay still being allocated.
  static const int waiting = 3;

  /// A pair whose check succeeded, with a pair of higher priority
  /// selected over it.
  static const int outranked = 4;

  /// A pair another was nominated ahead of: its check had not finished
  /// when the selection took it off the checklist (RFC 8445 §8.1.2),
  /// or it succeeded after a lower one was nominated.
  static const int nominatedElsewhere = 5;

  /// A pair whose check was never answered (RFC 8489 §6.2.1).
  static const int timedOut = 6;

  /// A pair the far end refused; `code` is the STUN error code (RFC
  /// 8445 §7.2.5.2.4).
  static const int refused = 7;

  /// A pair whose answer came from an address other than the one its
  /// check went to (RFC 8445 §7.2.5.2.1): a NAT between rewriting it.
  static const int notSymmetric = 8;

  /// A pair whose answer named no address to form a valid pair from.
  static const int unusable = 9;

  /// A relayed pair the relay would not let the far end through for,
  /// or a relay whose allocation the server refused; `code` is the
  /// TURN server's error code, zero when it gave none (RFC 8656 §9,
  /// §7.3).
  static const int relayRefused = 10;

  /// A pair never checked: the pair limit discarded it (RFC 8445
  /// §6.1.2.5), or its checklist ended before its turn came.
  static const int notChecked = 11;

  /// A relay held, that no selected pair runs through — or none yet.
  static const int held = 12;

  /// A relay given back: ICE concluded on a pair that does not use it
  /// (RFC 8445 §8.3.1), or this branch of a forked call let go of it.
  static const int released = 13;

  /// A relay the server took back; `code` is its error code, zero when
  /// a refresh went unanswered (RFC 8656 §8).
  static const int lost = 14;
}

/// Which way audio may flow, as seen from here. Names for every `direction`.
abstract final class SipralDirection {
  /// Not negotiated.
  static const int unknown = 0;

  /// Both ways.
  static const int sendRecv = 1;

  /// This end sends and does not receive, which is what holding the far end
  /// looks like from here.
  static const int sendOnly = 2;

  /// This end receives and does not send.
  static const int recvOnly = 3;

  /// Neither way, and the stream stays in the session.
  static const int inactive = 4;
}

/// Where control traffic goes. Names for SipralMediaInfo.rtcp.
abstract final class SipralRtcp {
  /// Not negotiated.
  static const int unknown = 0;

  /// One port carries both (RFC 5761), which happens only where both ends
  /// asked for it.
  static const int muxed = 1;

  /// A port of its own at each end.
  static const int separatePort = 2;

  /// None at all: the peer said it is not using RTCP.
  static const int off = 3;
}

/// Why media failed, for a machine to act on. Names for
/// `sipral_media_event_t::fault`.
abstract final class SipralMediaFault {
  /// Nothing failed.
  static const int none = 0;

  /// The peer answered with a format this build cannot encode or decode.
  static const int unsupportedCodec = 1;

  /// The two descriptions agree on nothing that can carry audio.
  static const int noCommonCodec = 2;

  /// One end refused the stream with a port of zero. The call is up and
  /// carries no audio, which is a thing a peer is allowed to want.
  static const int streamRefused = 3;

  /// There is no session description to work from.
  static const int noDescription = 4;

  /// A description could not be read.
  static const int badDescription = 5;

  /// The recording stopped writing: the disk filled, the file went away.
  static const int recording = 6;

  /// The codec refused a frame.
  static const int codec = 7;

  /// Something else the layer below reported and this ABI has no word for.
  static const int other = 8;

  /// ICE could not carry this call: the far end described none this
  /// stack could use and the policy was `SIPRAL_ICE_REQUIRED`, the far
  /// end took `a=rtcp-mux` out of an answer to an ICE offer, or consent
  /// to send on the pair that was chosen was withdrawn part-way through
  /// (RFC 7675 §5). Signalling is still sound; an application may fall
  /// back to a non-ICE profile.
  static const int ice = 9;

  /// The SRTP policy refused the far end's description: a plain answer
  /// (hung up with `Reason` 488) or a plain re-offer (refused with 488,
  /// old keys kept).
  static const int securityPolicy = 10;
}

/// What a datagram handed to sipral_media_receive turned out to be.
abstract final class SipralArrival {
  /// Something this ABI has no word for.
  static const int unknown = 0;

  /// Audio, held for playout.
  static const int queued = 1;

  /// Audio that was not used: malformed, late, duplicated, from the wrong
  /// address, or on a payload type nobody negotiated. The counters in
  /// SipralStreamStats say which, over the call.
  static const int dropped = 2;

  /// A reception or sender report, folded into the statistics.
  static const int control = 3;

  /// The far end says it is leaving the session (RFC 3550 §6.6). Audio will
  /// stop; the call has not ended until signalling says so.
  static const int goodbye = 4;

  /// Control traffic that was not believed: from the wrong address, or not a
  /// well-formed compound packet.
  static const int controlRefused = 5;

  /// A DTLS-SRTP handshake record, taken. Drain
  /// sipral_media_poll_transmit for the reply.
  static const int handshake = 6;

  /// Arrived on an encrypted call before its keys exist; usually a peer
  /// that sends as soon as its half of the handshake ends.
  static const int notKeyed = 7;
}

/// The SRTP transform a call is running. Names for
/// `sipral_media_event_t::suite`.
abstract final class SipralSrtpSuite {
  /// No transform: the event is not about one, or the call is not
  /// encrypted.
  static const int unknown = 0;

  /// `AES_CM_128_HMAC_SHA1_80`, the one every implementation has.
  static const int aesCm80 = 1;

  /// `AES_CM_128_HMAC_SHA1_32`, the same cipher with a shorter tag.
  static const int aesCm32 = 2;

  /// `F8_128_HMAC_SHA1_80`, which is what 3GPP asks for. Reachable by
  /// SDES only; RFC 5764 §4.1.2 defines no DTLS-SRTP profile for it.
  static const int aesF8 = 3;

  /// `AES_256_CM_HMAC_SHA1_80` (RFC 6188). SDES only.
  static const int aes256Cm80 = 4;

  /// `AES_256_CM_HMAC_SHA1_32` (RFC 6188). SDES only.
  static const int aes256Cm32 = 5;

  /// `AEAD_AES_128_GCM` (RFC 7714). DTLS-SRTP profile 0x0007.
  static const int aeadAes128Gcm = 6;

  /// `AEAD_AES_256_GCM` (RFC 7714). DTLS-SRTP profile 0x0008, preferred
  /// between two ends of this stack.
  static const int aeadAes256Gcm = 7;
}

/// Where the frame sipral_media_playback just produced came from.
abstract final class SipralPlayback {
  /// Something this ABI has no word for.
  static const int unknown = 0;

  /// A packet the far end sent.
  static const int packet = 1;

  /// One it sent and this end did not get, filled in by the concealment.
  static const int concealed = 2;

  /// Comfort noise, from an RFC 3389 payload the far end sent instead of
  /// audio.
  static const int comfortNoise = 3;

  /// Nothing was due: the buffer is still filling, or the far end has
  /// stopped.
  static const int silence = 4;
}

/// Which way a digit goes to the far end: sipral_call_send_dtmf's `via`. Chosen per
/// send, since it is a fact about the peer, and a peer ignores an unsupported one silently.
abstract final class SipralDtmf {
  /// In the media, as an RFC 4733 telephone event: the one to reach for, carried end to
  /// end and surviving transcoding. One, not zero: zero is an unfilled field, refused.
  static const int rtp = 1;

  /// An INFO per digit carrying `application/dtmf-relay`, which states the
  /// signal and how long it was held.
  static const int infoRelay = 2;

  /// An INFO per digit carrying `application/dtmf`, whose whole body is the
  /// character. Some switches take only this one.
  static const int infoPlain = 3;

  /// In the media, as the key's two tones written into the audio in place of the microphone,
  /// for a far end that listens only to the audio. `SIPRAL_DTMF_RTP` falls back to this on a
  /// call with no telephone event.
  static const int inBand = 4;
}

/// What an event is about. Numbers are only ever added; a binding must
/// ignore a kind it does not know.
///
/// Numbers already spent on features this build does not have:
/// - 16: held for the set of audio devices changed (A2), which shipped as 43 in the wave that allocated its number; spent all the same
/// - 44: held for a second audio device event, which the audio engine did not need; spent all the same
abstract final class SipralEventKind {
  /// The stack is running on this thread: the first event, delivered
  /// once by the first poll.
  static const int started = 1;

  /// A registration moved. `payload.registration` says how, and
  /// `account` says whose.
  static const int registrationChanged = 2;

  /// Somebody is calling. Answer, ring, or reject it.
  static const int incomingCall = 3;

  /// A call this end placed is getting somewhere short of an answer.
  static const int callProgress = 4;

  /// A proxy forked the INVITE and a second phone is ringing.
  /// `payload.call.other` is the branch that has just appeared.
  static const int callForked = 5;

  /// The call is up.
  static const int callConfirmed = 6;

  /// The session inside a live call changed: a hold, a resume, or an offer
  /// either end made and had accepted.
  static const int sessionChanged = 7;

  /// The far end offered a change this stack has no policy for. The
  /// transaction is held open: answer it or refuse it, or the call ends.
  static const int sessionOffered = 8;

  /// A change this end offered was refused. The session stands as it was.
  static const int sessionChangeFailed = 9;

  /// The far end asked this one to call somebody else.
  static const int transferRequested = 10;

  /// A transfer this end asked for is under way.
  static const int transferProgress = 11;

  /// And how it ended: the far end's final status, a 2xx hanging this
  /// call up. A refused REFER (RFC 3515 §2.4.2) ends here with its status,
  /// a timeout as 408, a transport failure as 503; the call stays up.
  static const int transferDone = 12;

  /// A call arrived carrying a `Replaces` and took over one already up.
  /// `payload.call.other` is the one being replaced.
  static const int callReplaced = 13;

  /// The call is over; its handle is stale from here on. `message` is
  /// the refusal, or the far end's BYE or CANCEL, or null.
  static const int callEnded = 14;

  /// A1. A subscription moved: asked for, granted, on probation,
  /// retrying, or ended. `payload.subscription` says which and where it
  /// is, `reason` why it is not live. Not sent per refresh or per NOTIFY.
  static const int subscriptionChanged = 15;

  /// A6. What one call's media cost, once, after
  /// `SIPRAL_EVENT_KIND_CALL_ENDED`. `payload.media.statistics` points
  /// at the record, library-owned and valid for the callback.
  static const int mediaStatistics = 17;

  /// B1. A request grew too large for a datagram (RFC 3261 §18.1.1) and
  /// no stream transport is open to its destination; it was refused with
  /// `SIPRAL_STATUS_NOT_SENT`. `payload.transport_wanted` says where.
  /// Bind with
  /// sipral_stack_transport_bind
  /// and ask again. Raised too for an account's own connection, and,
  /// since ABI 1.11, once for each identity a connection there is to be
  /// checked against, said before connecting with
  /// sipral_stack_stream_opening.
  static const int transportWanted = 18;

  /// B5. No media has arrived for longer than the configured threshold.
  /// `payload.media.silent_for_ms` says how long. The call is left up.
  static const int mediaStalled = 19;

  /// C2. A call a push announced never arrived: the device woke and
  /// refreshed, and no INVITE followed. `payload.announce` says which
  /// announcement and how long it was waited for.
  static const int announcedCallMissing = 20;

  /// A4, D5. Audio is running; `payload.media.codec` is the agreed codec.
  /// Mint the media handle now with `sipral_call_media`.
  static const int mediaStarted = 21;

  /// The session changed under a live call: a hold, a resume, a peer that
  /// moved its media address, or a re-negotiation onto another codec.
  static const int mediaChanged = 22;

  /// Packets are arriving again. `payload.media.silent_for_ms` says how long
  /// the gap turned out to be.
  static const int mediaResumed = 23;

  /// Media could not be started or could not be kept. The call itself is
  /// untouched; `payload.media.fault` and `payload.media.reason` say why.
  static const int mediaFailed = 24;

  /// A recording stopped on its own (disk full, file gone).
  /// `payload.media.recorded_ms` says how much was written.
  static const int recordingStopped = 25;

  /// The far end pressed a key (RFC 4733 event, or INFO with
  /// `application/dtmf-relay` or `application/dtmf`), one per press.
  /// `payload.media` gives `digit`, `event_code`, `held_ms` and `source`.
  /// `held_ms` zero means no duration or `Duration=0`, not told apart.
  static const int digitReceived = 26;

  /// An INFO from `sipral_call_send_dtmf` got a final answer:
  /// `payload.call.digit` and `payload.call.status_code` (415: try the
  /// other INFO form). An unsendable queued digit reports 503 and stops
  /// the rest.
  static const int dtmfSent = 27;

  /// The lifecycle ladder settled: a path proved again, or every rung
  /// failed. `payload.recovery` says which (`docs/16-lifecycle.md`).
  static const int recovery = 28;

  /// A dialog's next hop is a name to resolve (RFC 3263 §4 TARGET).
  /// Answer with
  /// sipral_stack_resolved
  /// and `payload.resolve.dialog`. **Ignoring it is fine**: the dialog
  /// keeps its first flow (§8.1.2), which survives a NAT.
  static const int resolveNeeded = 29;

  /// A1. A notification arrived and was answered; the NOTIFY is in
  /// `message`. `payload.subscription.has_dialog_info` says the body was
  /// readable dialog-info, read via
  /// sipral_subscription_dialog_count.
  /// An unreadable body arrives with it zero; the old picture is kept.
  static const int notified = 30;

  /// C2. The INVITE for a call a push announced arrived (RFC 8599),
  /// queued just before its SipralEventKind.incomingCall.
  /// `payload.announce.announcement` is now spent:
  /// `sipral_announcement_forget` answers `SIPRAL_STATUS_WRONG_STATE`.
  static const int callAnnounced = 31;

  /// The DTLS-SRTP handshake finished and audio can move (RFC 5764).
  /// `payload.media.suite` is the chosen transform. SDES calls never
  /// raise it; a failed handshake raises `SIPRAL_EVENT_KIND_MEDIA_FAILED`
  /// and leaves the call up.
  static const int mediaSecured = 32;

  /// ICE chose this call's media path (RFC 8445 §8.1.1), and audio can
  /// move; again if a higher-priority pair replaces it. Addresses are not
  /// carried: each outgoing packet names its destination. Never raised
  /// without ICE (default `SIPRAL_ICE_OFF`).
  static const int mediaPathChosen = 33;

  /// A MESSAGE arrived (RFC 3428 §7) and was answered 200.
  /// `payload.message` carries the body; `call` is set if it was in-dialog.
  static const int messageReceived = 34;

  /// A MESSAGE from `sipral_account_message` got its final answer:
  /// `payload.message.status_code` (408/503 for timeout or transport).
  static const int messageSent = 35;

  /// A `message-summary` NOTIFY reported a mailbox (RFC 3842 §3.9);
  /// `payload.message` has the `voice-message` counts.
  static const int messagesWaiting = 36;

  /// The RFC 6035 quality report PUBLISH was attempted once, after
  /// `SIPRAL_EVENT_KIND_CALL_ENDED`, if `quality_report_uri` was set.
  /// `payload.media.quality_report_sent` says it left, not that it landed.
  static const int qualityReportSent = 37;

  /// The call this one was joined to ended. `call` is the survivor and
  /// carries on unjoined, fed directly rather than by `sipral_media_mix`.
  static const int mediaUnjoined = 38;

  /// A STUN server reported, moved or never answered for a socket
  /// (RFC 8489). Only with `SIPRAL_NAT_STUN`. `payload.nat` says which.
  /// Signalling sockets are already re-registered; a media socket from
  /// `sipral_stack_nat_map` is now usable for calls (before, that is
  /// `SIPRAL_STATUS_WRONG_STATE`). `account`, `call`: none.
  static const int natMapping = 39;

  /// A TURN server allocated a relay for a `sipral_stack_nat_map` socket,
  /// or gave none (RFC 8656). Only with a `turn_server`. `payload.relay`
  /// says which; once allocated, calls may use it (before, that is
  /// `SIPRAL_STATUS_WRONG_STATE`). `account`, `call`: none.
  static const int natRelay = 40;

  /// An out-of-dialog REFER asks this end to place a call (RFC 3515),
  /// with `sipral_stack_config_t::referrals` on. `call` is the referral's
  /// handle, taken only by `sipral_call_accept_transfer` (202, places the
  /// call) or `sipral_call_reject_transfer`; either spends it. `account`
  /// is the line, `message` the REFER, `payload.referral` the target.
  /// **The application decides each time**: `referred_by` is unverified.
  /// If left unanswered, raised again with only `status_code` set, and
  /// the handle is stale.
  static const int referral = 41;

  /// A media socket's TCP/TLS connection to a TURN server
  /// (`turn_transport`, RFC 8656 §3.1) is to be opened or closed.
  /// `payload.turn_stream` says which. On `SIPRAL_TURN_STREAM_OPEN`, open
  /// it (TLS checked against the server name), then call
  /// `sipral_stack_turn_connected`, `sipral_stack_turn_receive` and
  /// `sipral_stack_turn_closed`. On `SIPRAL_TURN_STREAM_CLOSE`, flush and
  /// close. `account`, `call`: none.
  static const int turnStream = 42;

  /// The audio engine's devices moved (with `SIPRAL_AUDIO_DEVICE`).
  /// `payload.audio` says what and whether the system or the engine did
  /// it. `account`, `call`: none.
  static const int audioDevicesChanged = 43;

  /// The network changed and this call's media address is gone. Raised
  /// per call by `sipral_stack_network_changed` on
  /// `SIPRAL_RECOVERY_REBUILD`: after `sipral_account_rebind`, pass a new
  /// socket address to `sipral_call_media_readdress`. Raised too, since
  /// ABI 1.16, for each call on an account whose signalling mapping a
  /// STUN refresh found moved from one public address to another (the
  /// NAT gave the socket another port): name a new media socket with
  /// `sipral_stack_nat_map` and pass it with its public address.
  static const int callAddressWanted = 45;

  /// The STUN server in use changed, or all failed
  /// (`payload.stun_server`). A server fails after 5.5 s of silence, while
  /// a socket with no address yet asks the next one too after 0.5 s; it is
  /// skipped for 30 s, doubling up to ten minutes. Sockets move on by
  /// themselves.
  /// `account`, `call`: none.
  static const int stunServer = 46;

  /// Caller verification (RFC 8224, RFC 8588); `payload.verification`.
  /// `CERTIFICATE_WANTED`: fetch `certificate_url` and pass it (or
  /// nothing) to `sipral_call_stir_certificate`; the call waits.
  /// `VERIFIED`: the verdict, just before the call's
  /// `SIPRAL_EVENT_KIND_INCOMING_CALL`, or with `refused` set before its
  /// `SIPRAL_EVENT_KIND_CALL_ENDED`. `message` is the INVITE.
  static const int callerVerification = 47;

  /// A keypad digit heard as tones (with DTMF detection enabled), once
  /// per press. A press also sent as a named event is reported once as
  /// `SIPRAL_EVENT_KIND_DIGIT_RECEIVED`; tones alone wait 250 ms.
  static const int inBandDigit = 48;

  /// What `sipral_call_detect_progress` heard: a progress tone, the
  /// special information tone, who answered, or a machine's beep
  /// (`payload.progress`).
  static const int progressDetected = 49;

  /// A `conference` subscription's picture changed or the conference
  /// ended (RFC 4575 §4.6); `payload.conference`. Read the picture with
  /// `sipral_subscription_conference`. Out-of-order documents raise
  /// nothing; after a loss the stack asks for full state.
  static const int conferenceChanged = 50;

  /// Real-time text from the far end (RFC 4103), in order, UTF-8 in
  /// `payload.text`: BACKSPACE erases, U+2028 is a new line, BELL alerts,
  /// U+FFFD marks each unrecovered lost block (§5.3), counted in `missing`.
  static const int textReceived = 51;

  /// Presence moved: a `presence` subscription's PIDF (RFC 3856), or this
  /// account's publication (RFC 3903). `payload.presence.kind` says
  /// which.
  static const int presenceChanged = 52;

  /// A signalling transport stopped: reported failed or closed, bad
  /// stream bytes, or a keep-alive unanswered for ten seconds (RFC 5626
  /// §4.4.1). `payload.transport_failed` says why. Until
  /// `sipral_stack_transport_bind` restores it, requests get
  /// `SIPRAL_STATUS_TRANSPORT_DOWN`. `account`, `call`: none.
  static const int transportFailed = 53;

  /// A local conference changed: membership, talkers, or recording
  /// (`payload.local_conference`). `account`, `call`: none.
  static const int localConferenceChanged = 54;

  /// A DNS lookup is wanted to locate an account's server (RFC 3263).
  /// Pass every answer, failures included, to `sipral_account_looked_up`.
  static const int lookupWanted = 55;

  /// An account's server was located: `payload.locate.targets`, the
  /// address in use first.
  static const int located = 56;

  /// Locating an account's server failed; `retry_in_ms` says when it
  /// retries. An earlier address stays in use.
  static const int locateFailed = 57;

  /// A challenge was not answered because it came from outside the
  /// account's protection domain (RFC 3261 §22.1): an answer would feed
  /// an offline password guess. `payload.challenge` says who and why.
  static const int challengeDeclined = 58;

  /// The account's server wants an OAuth 2.0 token (RFC 8898) and has
  /// none acceptable. Check `payload.token.authz_server` against trusted
  /// servers (§2.1.1), then pass a token to
  /// `sipral_account_set_access_token`.
  static const int tokenRequired = 59;

  /// A `sipral_stack_network_test` finished; `payload.network_test`.
  static const int networkTest = 60;
}

/// Where a registration is. Names for `sipral_registration_event_t::state`.
abstract final class SipralRegistrationState {
  /// The account is gone, or has never been asked about.
  static const int unknown = 0;

  /// Configured and not registered. Nothing has been sent.
  static const int idle = 1;

  /// A REGISTER is in flight and there is no binding yet.
  static const int registering = 2;

  /// The registrar holds a binding.
  static const int registered = 3;

  /// A refresh is in flight. The binding stands until it is answered.
  static const int refreshing = 4;

  /// Something recoverable went wrong and the next attempt is scheduled.
  static const int retrying = 5;

  /// The binding was given up on purpose.
  static const int unregistered = 6;

  /// The registrar refused in a way that trying again cannot fix.
  static const int failed = 7;

  /// A binding a registrar granted, over a transport since suspended or
  /// lost, which nothing has proved since.
  ///
  /// A monotonic clock does not advance while a machine sleeps, so after
  /// sleep every binding would otherwise look valid. Do not show the line
  /// as ready in this state.
  static const int unverified = 8;

  /// A binding read back from a snapshot rather than granted in this
  /// process. It has not been proved either.
  static const int restored = 9;

  /// The account has no registrar and never registers (a trunk that
  /// knows this end by address). `sipral_account_register` refuses it.
  static const int notRegistering = 10;
}

/// Why a registration is not live. Names for
/// `sipral_registration_event_t::failure`.
abstract final class SipralRegistrationFailure {
  /// Nothing failed.
  static const int none = 0;

  /// The registrar refused, and will refuse the same request again.
  static const int rejected = 1;

  /// The password was wrong, or there was none to answer with.
  static const int badCredentials = 2;

  /// The registrar is not answering, or says it cannot serve this now.
  static const int unreachable = 3;

  /// The registrar moved. Following it needs an address, which is the
  /// caller's to resolve.
  static const int redirected = 4;

  /// The account's `Contact` is unreachable for the registrar (loopback
  /// or unspecified); nothing was sent. Fix with `sipral_account_rebind`.
  static const int unreachableContact = 5;
}

/// Where a call is. Names for `sipral_call_event_t::state`, and what
/// `sipral_call_state` writes.
abstract final class SipralCallState {
  /// The call is gone, or has never been asked about.
  static const int unknown = 0;

  /// The INVITE has gone and nothing has come back.
  static const int calling = 1;

  /// Somebody is calling and this end has not answered.
  static const int incoming = 2;

  /// The far end is ringing, or this end said it is.
  static const int ringing = 3;

  /// There is audio before anybody answered.
  static const int earlyMedia = 4;

  /// Up.
  static const int confirmed = 5;

  /// Up, in order to be transferred: the second leg of an attended transfer.
  static const int consulting = 6;

  /// A CANCEL or a BYE has gone and is not answered yet.
  static const int terminating = 7;

  /// Over.
  static const int terminated = 8;
}

/// Why a call is over. Names for `sipral_call_event_t::end_reason`.
abstract final class SipralCallEndReason {
  /// The call is not over.
  static const int none = 0;

  /// This end hung up.
  static const int localHangup = 1;

  /// The far end hung up.
  static const int remoteHangup = 2;

  /// The far end refused it: busy, declined, not found.
  static const int refused = 3;

  /// Given up before it was answered, from either end.
  static const int cancelled = 4;

  /// Nothing came back, or the transport died.
  static const int unreachable = 5;

  /// Another branch of the same fork was kept and this one was not.
  static const int forkLost = 6;

  /// The branch was still ringing when the answer window closed.
  static const int abandoned = 7;

  /// The session timer ran out and no refresh arrived.
  static const int expired = 8;
}

/// Which way a digit arrived. Names for `sipral_media_event_t::source`.
abstract final class SipralDigitSource {
  /// RFC 4733: a named telephone event in the RTP stream.
  static const int rtp = 0;

  /// RFC 3261's INFO method (RFC 6086), carrying `application/dtmf-relay`
  /// or `application/dtmf`.
  static const int info = 1;

  /// The two tones themselves, heard in the far end's audio, for
  /// SipralEventKind.inBandDigit.
  static const int inBand = 2;
}

/// What a SipralEventKind.recovery reports, for
/// `payload.recovery.state`.
abstract final class SipralRecoveryOutcome {
  /// Never written by this build.
  static const int unknown = 0;

  /// A registrar answered again: what was distrusted is proved.
  static const int running = 1;

  /// Every rung was climbed and none of them worked.
  static const int gaveUp = 2;
}

/// The last rung tried before giving up, for `payload.recovery.rung`.
abstract final class SipralRecoveryRung {
  /// The ladder did not give up.
  static const int none = 0;

  /// Nothing was believed any more, and nothing was sent.
  static const int distrust = 1;

  /// A REGISTER, and a re-SUBSCRIBE for what was demoted alongside it,
  /// went out or could not.
  static const int reregister = 2;

  /// The application was asked for a transport.
  static const int wantTransport = 3;

  /// The application was asked for an address.
  static const int wantAddress = 4;
}

/// Why a recovery ladder gave up, for SipralEventKind.recovery's
/// `payload.recovery.reason`.
abstract final class SipralRecoveryFailure {
  /// The ladder did not give up.
  static const int none = 0;

  /// Every REGISTER that could be sent was sent and none of them was
  /// answered.
  static const int unreachable = 1;

  /// A transport was asked for and the application did not bind one.
  static const int noTransport = 2;

  /// An address was asked for and the application did not supply one.
  static const int unresolved = 3;
}

/// What kind of link the application is on: `from_link` and `to_link` on
/// sipral_stack_network_changed.
///
/// Only SipralLink.down changes what is done. The rest makes a change
/// of kind over an unchanged address (a tunnel, Wi-Fi to cellular) visible.
abstract final class SipralLink {
  /// There is no usable interface.
  static const int down = 0;

  /// Cable.
  static const int wired = 1;

  /// Wireless local network.
  static const int wifi = 2;

  /// A mobile network.
  static const int cellular = 3;

  /// A tunnel over one of the others.
  static const int tunnel = 4;
}

/// What a change of network is worth doing about:
/// sipral_stack_network_changed's `out_recovery`. Returned directly, so
/// a laptop flipping access points gets SipralRecovery.nothing without
/// reading an event or sending a REGISTER.
abstract final class SipralRecovery {
  /// Never written by this build.
  static const int unknown = 0;

  /// Nothing this stack uses is different; nothing is done or sent.
  static const int nothing = 1;

  /// The address stands, so the transports do; what is upstream may not.
  static const int reregister = 2;

  /// A wake: the existing transport is tried first, a new one asked for
  /// only if it is dead. Started by sipral_stack_resumed, never
  /// returned here.
  static const int reprove = 3;

  /// The address is gone; the application must open a transport again.
  static const int rebuild = 4;

  /// Packets can leave and names cannot be turned into addresses.
  static const int resolve = 5;

  /// There is no interface. Nothing is tried until there is one.
  static const int detach = 6;
}

/// What a stack does about a NAT in front of it. Names for
/// `sipral_stack_config_t::nat`. Zero means the built-in default, SipralNat.off.
abstract final class SipralNat {
  /// Ask nobody: every address written is the one the application gave.
  static const int off = 1;

  /// Ask `stun_server` where each socket appears from and write that instead.
  /// `SIPRAL_STATUS_NOT_SUPPORTED` without `SIPRAL_FEATURE_STUN`.
  static const int stun = 2;
}

/// What a socket's mapping came to. Names for `sipral_nat_event_t::mapping`.
abstract final class SipralNatMapping {
  /// The first answer: the socket appears at `public`.
  static const int learned = 1;

  /// A later answer named another address; `previous` is the old one. Signalling socket, or a
  /// media socket still waiting for its call.
  static const int moved = 2;

  /// No answer within five and a half seconds, or refused. The socket is described by its own
  /// address; a signalling socket asks again at its next refresh.
  static const int unanswered = 3;
}

/// What a media socket's relay came to. Names for `sipral_nat_relay_event_t::outcome`.
abstract final class SipralNatRelay {
  /// The relay exists at `relayed`; later calls on the socket offer it as an ICE candidate.
  static const int allocated = 1;

  /// No relay: refused (see `code`), no answer in 5.5 seconds, or allocation lost. Calls on
  /// the socket go without one.
  static const int failed = 2;
}

/// What to do with a media socket's TURN connection. Names for
/// `sipral_turn_stream_event_t::state`.
abstract final class SipralTurnStream {
  /// Open a connection from `local` to `server` over `protocol` (TLS verified by the
  /// platform), then call `sipral_stack_turn_connected`, or `sipral_stack_turn_closed` on failure. Calls
  /// on the socket before that answer `SIPRAL_STATUS_WRONG_STATE`.
  static const int open = 1;

  /// Nothing more will be written for `local`: flush `sipral_stack_poll_farewell` and
  /// `sipral_stack_poll_stun` for it, then close it.
  static const int close = 2;
}

/// What happened to the STUN servers. Names for `sipral_stun_server_event_t::state`.
abstract final class SipralStunServerState {
  /// Another server is in use now: failover, an earlier one answering again, or a new list.
  static const int changed = 1;

  /// Every server failed and is backing off; `server` is the last. Sockets keep what they
  /// learned. Said once until a server answers again.
  static const int allFailed = 2;
}

/// Where a subscription is: `sipral_subscription_event_t::state` and
/// sipral_subscription_state's `out_state`.
abstract final class SipralSubscriptionState {
  /// The handle names nothing: never minted here, or ended and let go.
  static const int unknown = 0;

  /// A SUBSCRIBE is on its way and nothing has answered it yet.
  static const int requesting = 1;

  /// The notifier has not decided (RFC 6665 §4.1.3 `pending`); nothing
  /// is known until SipralSubscriptionState.active.
  static const int pending = 2;

  /// Granted, and notifications are arriving.
  static const int active = 3;

  /// Not live, and a fresh attempt is scheduled (§4.1.2.2: new
  /// `Call-ID` and `From` tag). The handle stays valid across both.
  static const int retrying = 4;

  /// Over, nothing more coming. The handle names nothing from here on.
  static const int ended = 5;
}

/// Why a subscription is not live: `sipral_subscription_event_t::reason`.
///
/// Zero unless SipralSubscriptionState.retrying or
/// SipralSubscriptionState.ended. The first eight are the `reason` of
/// `Subscription-State: terminated` (RFC 6665 §4.1.3); the rest happened
/// here.
abstract final class SipralSubscriptionEnd {
  /// Never written by this build.
  static const int unknown = 0;

  /// `deactivated`: the notifier wants it started again at once.
  static const int deactivated = 1;

  /// `probation`: started again, but not immediately.
  static const int probation = 2;

  /// `rejected`: the notifier will not serve it; do not ask again.
  static const int rejected = 3;

  /// `timeout`: it ran out rather than being refreshed.
  static const int timeout = 4;

  /// `giveup`: the notifier could not decide and stopped trying.
  static const int gaveUp = 5;

  /// `noresource`: what was being watched does not exist any more.
  static const int noResource = 6;

  /// `invariant`: the watched thing cannot change.
  static const int invariant = 7;

  /// `terminated` with no reason parameter at all.
  static const int unstated = 8;

  /// This end gave it up with sipral_subscription_end. Wins over
  /// the notifier's closing reason.
  static const int unsubscribed = 9;

  /// The notifier answered 489: it does not know this event package.
  static const int badEvent = 10;

  /// Refused with a status a retry cannot fix.
  static const int refused = 11;

  /// Redirected; this stack does not follow redirects for SUBSCRIBE.
  static const int redirected = 12;

  /// Nothing answered: the notifier could not be reached at all.
  static const int unreachable = 13;

  /// Answered, but the first NOTIFY never came (§4.1.2.4's timer N,
  /// 64·T1).
  static const int noNotify = 14;

  /// What the notifier granted ran out with no refresh answered.
  static const int expired = 15;
}

/// What one watched dialog is doing, and what a lamp shows:
/// `sipral_watched_dialog_t::phase` and sipral_subscription_lamp's
/// `out_phase`. RFC 4235 §3.7.1's states, ranked as §3.7.2 ranks them.
abstract final class SipralDialogPhase {
  /// No dialog, or all terminated: an idle lamp.
  static const int idle = 0;

  /// A request went out and nothing has answered.
  static const int trying = 1;

  /// Something answered without ringing yet.
  static const int proceeding = 2;

  /// Ringing.
  static const int early = 3;

  /// A call is up.
  static const int confirmed = 4;

  /// This dialog is over. Never sipral_subscription_lamp's answer,
  /// which is SipralDialogPhase.idle then.
  static const int terminated = 5;

  /// The notifier named a state this build has no number for.
  static const int unknown = 6;
}

/// Which end started a watched dialog: `sipral_watched_dialog_t::direction`.
abstract final class SipralDialogDirection {
  /// The notifier did not say.
  static const int unknown = 0;

  /// The watched end placed the call.
  static const int locally = 1;

  /// The watched end was called.
  static const int remotely = 2;
}

/// How a watched dialog ended: `sipral_watched_dialog_t::ended`, zero
/// while it has not.
abstract final class SipralDialogEnded {
  /// It has not ended, or the notifier did not say how.
  static const int unknown = 0;

  /// The caller gave up before it was answered.
  static const int cancelled = 1;

  /// The called end refused it.
  static const int rejected = 2;

  /// A `Replaces` took it over.
  static const int replaced = 3;

  /// The watched end hung up.
  static const int localBye = 4;

  /// The far end hung up.
  static const int remoteBye = 5;

  /// Something went wrong with it.
  static const int error = 6;

  /// Nothing answered in time.
  static const int timeout = 7;
}

/// Which text sipral_subscription_dialog_text reads. Each is what the
/// notifier wrote, unparsed.
abstract final class SipralDialogText {
  /// Never asked for.
  static const int unknown = 0;

  /// The notifier's own id for this dialog.
  static const int id = 1;

  /// The dialog's `Call-ID`, when the notifier sent one.
  static const int callId = 2;

  /// Who the watched end is, as a URI.
  static const int localIdentity = 3;

  /// And the display name beside it.
  static const int localDisplay = 4;

  /// Who the other end is, as a URI: what a lamp shows when ringing.
  static const int remoteIdentity = 5;

  /// And the display name beside it.
  static const int remoteDisplay = 6;

  /// Where requests for the watched end would be sent.
  static const int localTarget = 7;

  /// And for the other end.
  static const int remoteTarget = 8;
}

/// Who pumps a stack's audio: `sipral_stack_config_t::audio`.
///
/// Zero is application mode, so a configuration written against an
/// earlier header keeps pumping its own frames.
abstract final class SipralAudio {
  /// The application opens the devices and pumps frames through
  /// `sipral_media_capture` and `sipral_media_playback`.
  static const int application = 0;

  /// The library opens the devices and pumps every managed call; the
  /// packets reach the application through `audio_transmit_callback`.
  /// `SIPRAL_STATUS_NOT_SUPPORTED` without a backend for the platform,
  /// as `SIPRAL_FEATURE_AUDIO_DEVICE` says.
  static const int device = 1;
}

/// When the devices are opened, in device mode:
/// `sipral_stack_config_t::audio_activation`.
abstract final class SipralAudioActivation {
  /// With the first managed call placed or answered, its media or a
  /// ring, so that a greeting from the far end finds them running;
  /// closed with the last.
  static const int automatic = 0;

  /// Only between `sipral_audio_activate` and `sipral_audio_deactivate`:
  /// for CallKit and the telecom framework, which own the audio session.
  static const int manual = 1;
}

/// What a device is used for.
abstract final class SipralAudioRole {
  /// The call's microphone.
  static const int microphone = 1;

  /// The call's loudspeaker or earpiece.
  static const int speaker = 2;

  /// Where an incoming call is announced, which may differ from where
  /// it is answered.
  static const int ringer = 3;
}

/// Which way audio flows, for gain, mute and the meter.
abstract final class SipralAudioDirection {
  /// From the microphone. Its gain is the microphone gain.
  static const int input = 1;

  /// To the loudspeaker. Its gain is the volume.
  static const int output = 2;
}

/// What changed, on `SIPRAL_EVENT_KIND_AUDIO_DEVICES_CHANGED`.
abstract final class SipralAudioChange {
  /// A device arrived or left. Every valid id stays valid: a device
  /// that left keeps its row, marked absent.
  static const int listChanged = 1;

  /// The system's default for `direction` moved. A role on a chosen
  /// device stays; one on the system's route follows with
  /// `SIPRAL_AUDIO_CHANGE_REOPENED`.
  static const int defaultChanged = 2;

  /// `role` is on `device` because `sipral_audio_select` said so.
  static const int selected = 3;

  /// The device `role` ran on went away; the reopen is reported apart.
  static const int lost = 4;

  /// `role` is running on `device` again.
  static const int reopened = 5;

  /// `role` could not be opened on anything; that direction is
  /// silence until a device arrives.
  static const int unavailable = 6;
}

/// Who made a change. An application must not answer either by
/// re-applying its own choice.
abstract final class SipralAudioOrigin {
  /// The operating system, or a person at a socket.
  static const int system = 1;

  /// The engine.
  static const int engine = 2;
}

/// The verdict a terminating network reached on the caller's number
/// (3GPP TS 24.229's `verstat`, the mark STIR/SHAKEN leaves). Names for
/// `sipral_call_event_t::verstat`.
abstract final class SipralVerstat {
  /// Nothing said, or said by a peer the account does not trust.
  static const int none = 0;

  /// `TN-Validation-Passed`.
  static const int passed = 1;

  /// `TN-Validation-Failed`.
  static const int failed = 2;

  /// `No-TN-Validation`.
  static const int notValidated = 3;

  /// Some other value.
  static const int other = 4;
}

/// `Answer-Mode` and `Priv-Answer-Mode` (RFC 5373 §3). Names for
/// `sipral_call_event_t::answer_mode` and `priv_answer_mode`.
abstract final class SipralAnswerMode {
  /// The INVITE carried no such field.
  static const int none = 0;

  /// `Manual`: wait for the user.
  static const int manual = 1;

  /// `Auto`: answer without waiting for the user.
  static const int auto = 2;

  /// Any other value, which RFC 5373 has ignored.
  static const int other = 3;
}

/// Where the ring says the caller is. Names for
/// `sipral_call_event_t::ring_source`.
abstract final class SipralRingSource {
  /// Nothing said.
  static const int unknown = 0;

  /// Another extension of the same switch.
  static const int internal = 1;

  /// The outside world.
  static const int external = 2;
}

/// Which list, and which piece of each entry, sipral_call_identity_count
/// and sipral_call_identity_text are asked about.
abstract final class SipralIdentityText {
  /// Never asked for.
  static const int unknown = 0;

  /// `P-Asserted-Identity`: the URI of each asserted party.
  static const int asserted = 1;

  /// And each one's display name.
  static const int assertedDisplay = 2;

  /// `Remote-Party-ID`: the URI of each party named.
  static const int remoteParty = 3;

  /// And each one's display name.
  static const int remotePartyDisplay = 4;

  /// `Diversion`, most recent first: who the call was diverted from.
  static const int diversion = 5;

  /// And the display name beside it.
  static const int diversionDisplay = 6;

  /// And why: `no-answer`, `user-busy`, `unconditional` and the rest.
  static const int diversionReason = 7;

  /// `History-Info`: the URI of each target the request was sent to.
  static const int history = 8;

  /// And each entry's `index`.
  static const int historyIndex = 9;

  /// Every `Alert-Info` URI.
  static const int alertInfo = 10;

  /// Every `info=` value on `Alert-Info`.
  static const int alertName = 11;

  /// The canonical calling number a valid PASSporT was found for
  /// (RFC 8224 §6.2): one entry, or none. ABI 0.31.
  static const int verifiedOrig = 12;

  /// Its origination identifier (RFC 8588 §5), a UUID.
  static const int verifiedOrigid = 13;

  /// The URL of the certificate it was verified against, or that could
  /// not be had.
  static const int verificationCertificate = 14;

  /// Why it did not verify, in words, for a log.
  static const int verificationDetail = 15;

  /// The calling party number of the ISUP IAM a carrier gateway carried
  /// beside the offer (SIP-T, SIP-I): `+` and the digits for an
  /// international number, the digits alone for any other. One entry,
  /// or none. Its presentation, restricted or not, is in the privacy
  /// bits already (`SIPRAL_PRIVACY_ID`). ABI 1.4.
  static const int isupCalling = 16;

  /// Each additional calling party number of that IAM (a generic
  /// number): what a caller with a special arrangement presents. ABI 1.4.
  static const int isupAdditionalCalling = 17;

  /// The IAM's original called number: who the call was first placed
  /// to. One entry, or none. ABI 1.4.
  static const int isupOriginalCalled = 18;

  /// The IAM's redirecting number: who the call was last diverted from.
  /// One entry, or none. ABI 1.4.
  static const int isupRedirecting = 19;
}

/// How an account's calls ask for a session timer (RFC 4028). Names for
/// `sipral_account_config_t::session_timer`.
abstract final class SipralSessionTimer {
  /// The stack's default: thirty minutes, RFC 4028 §4's recommendation.
  static const int default$ = 0;

  /// Ask for none. A far end that insists on one is still honoured.
  static const int off = 1;

  /// Ask for `session_interval_seconds`, at least 90 (§5's floor).
  static const int interval = 2;
}

/// Log verbosity, for sipral_stack_log and SipralLogRecord.level.
/// Each level includes the ones below it.
abstract final class SipralLogLevel {
  /// The log is off; the initial state.
  static const int off = 0;

  /// A failure the application is likely to notice.
  static const int error = 1;

  /// Something worked around or about to matter: a registration
  /// refused, audio that stopped arriving.
  static const int warn = 2;

  /// Operator-level: registrations, calls arriving, confirmed or ending,
  /// media starting.
  static const int info = 3;

  /// Every event raised, every diagnostic decision, every refused ABI call.
  static const int debug = 4;

  /// Every SIP message in and out, whole and redacted.
  static const int trace = 5;
}

/// How a stream's SRTP keys were exchanged
/// (`sipral_stream_encryption_t::key_exchange`, `sipral_media_event_t::key_exchange`).
abstract final class SipralKeyExchange {
  /// None: the stream is not encrypted, or the event is not about one.
  static const int none = 0;

  /// In the SDP (RFC 4568 `a=crypto`): as protected as the signalling.
  static const int sdes = 1;

  /// DTLS on the media path (RFC 5764), checked against the signalled
  /// fingerprint.
  static const int dtls = 2;
}

/// What a stream carries. Names for `sipral_stream_encryption_t::media`.
abstract final class SipralMediaKind {
  /// Something this ABI has no word for.
  static const int unknown = 0;

  /// `m=audio`.
  static const int audio = 1;
}

/// What an account does with incoming `Identity` header fields
/// (RFC 8224 §6.2). Values of `sipral_account_config_t::stir_verification`.
abstract final class SipralStirVerification {
  /// This build's default, which is `REPORT`.
  static const int default$ = 0;

  /// Verify nothing.
  static const int off = 1;

  /// Verify, report the verdict, deliver every call. Active only once
  /// the stack has trust anchors (`sipral_stack_stir`).
  static const int report = 2;

  /// Verify and refuse what does not verify (RFC 8224 §6.2.2): 428 no
  /// `Identity`, 436 certificate unavailable, 437 untrusted, 438 bad
  /// signature, 403 "Stale Date". Active even with no anchors, where
  /// nothing verifies.
  static const int strict = 3;
}

/// SHAKEN attestation level (RFC 8588 §4), for
/// `sipral_account_config_t::stir_attestation` and the verdict fields.
abstract final class SipralAttestation {
  /// None said: on an account, full attestation; on a verdict, a
  /// PASSporT with no SHAKEN claims, or no valid one.
  static const int none = 0;

  /// Full: the signer knows the caller and that the number is theirs.
  static const int a = 1;

  /// Partial: the signer knows the caller, not the number.
  static const int b = 2;

  /// Gateway: the signer knows only where the call entered its network.
  static const int c = 3;
}

/// What a verification came to (`sipral_verification_event_t::outcome`,
/// `sipral_call_event_t::verification`).
abstract final class SipralVerificationOutcome {
  /// Nothing verified: the account does not verify, or no anchors.
  static const int none = 0;

  /// Signed by a certificate with authority over the calling number,
  /// fresh, for the numbers the request names.
  static const int valid = 1;

  /// One was there and does not hold: `failure` says why.
  static const int invalid = 2;

  /// Nothing to verify: no `Identity`, or only unsupported extensions.
  static const int absent = 3;
}

/// Why a verification did not hold (`sipral_verification_event_t::failure`,
/// `sipral_call_event_t::verification_failure`).
abstract final class SipralVerificationFailure {
  /// Nothing failed.
  static const int none = 0;

  /// No `Identity` header field.
  static const int noIdentity = 1;

  /// Only ones naming a `ppt` this end does not support.
  static const int unsupportedPpt = 2;

  /// The header field or its PASSporT is not well formed.
  static const int malformed = 3;

  /// Signed with an algorithm other than ES256.
  static const int unsupportedAlgorithm = 4;

  /// `iat` outside the freshness window.
  static const int stale = 5;

  /// The certificate could not be fetched, or did not arrive in time.
  static const int certificateUnavailable = 6;

  /// What the `info` URL yielded is not a chain this end can read.
  static const int certificateUnreadable = 7;

  /// The chain leads to no trust anchor.
  static const int untrusted = 8;

  /// A certificate in it is outside its validity period.
  static const int expired = 9;

  /// The chain breaks a rule of path validation.
  static const int invalidChain = 10;

  /// The signature does not verify.
  static const int badSignature = 11;

  /// The certificate has no authority over the calling number.
  static const int numberNotCovered = 12;

  /// Signed for another calling number than the request names.
  static const int origMismatch = 13;

  /// Signed for another called number.
  static const int destMismatch = 14;
}

/// Which half of a verification an event reports
/// (`sipral_verification_event_t::stage`).
abstract final class SipralVerificationStage {
  /// Never sent.
  static const int unknown = 0;

  /// Fetch the certificate at `certificate_url` and pass it to
  /// `sipral_call_stir_certificate` (or nothing, if unavailable). The
  /// call waits unannounced until then or `certificate_wait_ms`.
  static const int certificateWanted = 1;

  /// The verdict. `SIPRAL_EVENT_KIND_INCOMING_CALL` follows, or
  /// `SIPRAL_EVENT_KIND_CALL_ENDED` when `refused` is set.
  static const int verified = 2;
}

/// What a SipralEventKind.progressDetected heard. Names for
/// `sipral_progress_event_t::what`.
abstract final class SipralProgressKind {
  /// Never written by this build.
  static const int unknown = 0;

  /// A call-progress tone: `tone`, and `at_ms` when its first burst began.
  static const int tone = 1;

  /// The special information tone (the call failed): `sit_hz_*` and
  /// `sit_ms_*` as measured, `at_ms` when the first began.
  static const int specialInformation = 2;

  /// Who answered: `verdict`, `reason`, `at_ms` after answer,
  /// `initial_silence_ms`, `greeting_ms` and `words`.
  static const int answeredBy = 3;

  /// A machine's record beep: `frequency_hz`, `length_ms`, and `at_ms`
  /// when it ended, after answer.
  static const int beep = 4;
}

/// A call-progress tone. Names for `sipral_progress_event_t::tone`.
abstract final class SipralProgressTone {
  /// Not a tone, or one this build has no name for.
  static const int unknown = 0;

  /// The exchange is ready for digits.
  static const int dial = 1;

  /// The far end is being alerted.
  static const int ringback = 2;

  /// The far end is busy.
  static const int busy = 3;

  /// The network is congested: congestion, or reorder.
  static const int congestion = 4;

  /// A second call is waiting.
  static const int callWaiting = 5;

  /// The special information tone.
  static const int specialInformation = 6;
}

/// Who answered. Names for `sipral_progress_event_t::verdict`.
abstract final class SipralAmdVerdict {
  /// Not a verdict.
  static const int unknown = 0;

  /// A person.
  static const int human = 1;

  /// An answering machine or a voice mailbox.
  static const int machine = 2;

  /// The evidence does not say.
  static const int notSure = 3;
}

/// Which rule decided who answered. Names for
/// `sipral_progress_event_t::reason`.
abstract final class SipralAmdReason {
  /// Not a verdict.
  static const int none = 0;

  /// A short greeting, then silence: somebody said hello and waits.
  static const int shortGreeting = 1;

  /// More words than a person answers with.
  static const int tooManyWords = 2;

  /// A greeting longer than a person gives.
  static const int longGreeting = 3;

  /// Nobody spoke.
  static const int initialSilence = 4;

  /// No rule decided in the time allowed.
  static const int timeout = 5;
}

/// When a call listens for keypad digits in the far end's audio. Names
/// for `sipral_stack_config_t::dtmf_detection` and
/// sipral_call_dtmf_detection's `mode`.
abstract final class SipralDtmfDetection {
  /// Only when no telephone event was negotiated, since the far end
  /// then has no other way to send a digit.
  static const int auto = 0;

  /// Never. Digits arrive only as RFC 4733 events or by INFO.
  static const int off = 1;

  /// On every call. A press the far end sends both as an event and in
  /// the audio is reported once, as the event.
  static const int always = 2;
}

/// Whose call-progress tones to listen for. Names for
/// `sipral_progress_config_t::region`.
abstract final class SipralToneRegion {
  /// The 425 Hz tones common to the CEPT administrations.
  static const int europe = 0;

  /// The United States and Canada.
  static const int northAmerica = 1;

  /// The United Kingdom.
  static const int unitedKingdom = 2;
}

/// The file format of a recording. Names for
/// `sipral_recording_options_t::format`.
abstract final class SipralRecordingFormat {
  /// Sixteen-bit PCM in RIFF/WAVE, becoming RF64 past four gibibytes.
  static const int wav = 0;

  /// Opus in Ogg (RFC 7845), where `SIPRAL_FEATURE_OPUS` says the build
  /// has the encoder; `SIPRAL_STATUS_NOT_SUPPORTED` where it does not.
  static const int oggOpus = 1;
}

/// How the two directions of a call share a recording. Names for
/// `sipral_recording_options_t::layout`.
abstract final class SipralRecordingLayout {
  /// One channel: both directions, each at half level, summed.
  static const int mixed = 0;

  /// Two channels: this end on the left, the far end on the right.
  static const int stereo = 1;
}

/// What one conference document did. Names for
/// `sipral_conference_event_t::update`.
abstract final class SipralConferenceUpdate {
  /// Never written by this build.
  static const int unknown = 0;

  /// It was merged into the picture.
  static const int applied = 1;

  /// Deleted by the focus; the subscription ends (RFC 4575 §4.6).
  static const int ended = 2;
}

/// Where one endpoint of a conference is (RFC 4575 §5.7.2). Names for
/// `sipral_conference_user_t::status`.
abstract final class SipralEndpointStatus {
  /// Absent or not in the schema.
  static const int unknown = 0;

  /// `pending`: waiting for policy or for the focus.
  static const int pending = 1;

  /// `dialing-out`: the focus is calling it.
  static const int dialingOut = 2;

  /// `dialing-in`: it is calling the focus.
  static const int dialingIn = 3;

  /// `alerting`: it is ringing.
  static const int alerting = 4;

  /// `on-hold`.
  static const int onHold = 5;

  /// `connected`: it is in the conference.
  static const int connected = 6;

  /// `muted-via-focus`: in, and muted by the focus.
  static const int mutedViaFocus = 7;

  /// `disconnecting`.
  static const int disconnecting = 8;

  /// `disconnected`: it has left.
  static const int disconnected = 9;
}

/// Which text sipral_subscription_conference_text reads, as the focus
/// wrote it. The first three ignore `index`; the rest are about that user.
abstract final class SipralConferenceText {
  /// Never asked for.
  static const int unknown = 0;

  /// The conference's URI, the `entity` of `conference-info`.
  static const int entity = 1;

  /// Its `subject`.
  static const int subject = 2;

  /// Its `display-text`.
  static const int displayText = 3;

  /// A user's `entity`: the address of record it takes part as.
  static const int userEntity = 4;

  /// A user's `display-text`.
  static const int userDisplayText = 5;

  /// The `entity` of a user's first endpoint: the device it is on.
  static const int userEndpoint = 6;
}

/// What a SipralEventKind.presenceChanged is about.
/// Names for `sipral_presence_event_t::kind`.
abstract final class SipralPresenceKind {
  /// Never written by this build.
  static const int unknown = 0;

  /// A `presence` subscription was told about the presentity.
  static const int watched = 1;

  /// This account's own published presence moved.
  static const int publication = 2;
}

/// PIDF's `basic` (RFC 3863 §4.1.4). Names for `sipral_presence_t::basic`
/// and `sipral_presence_event_t::basic`.
abstract final class SipralBasic {
  /// Not said. A document published with this is refused, since
  /// §4.1.3 wants one.
  static const int unknown = 0;

  /// Reachable.
  static const int open = 1;

  /// Not reachable.
  static const int closed = 2;
}

/// What the person behind a presentity is doing: the RPID activities
/// (RFC 4480 §3.2) phones show. Names for `sipral_presence_t::activity`
/// and `sipral_presence_event_t::activity`.
abstract final class SipralActivity {
  /// None said. Published, the document carries no person at all.
  static const int none = 0;

  /// `away`.
  static const int away = 1;

  /// `busy`.
  static const int busy = 2;

  /// `on-the-phone`.
  static const int onThePhone = 3;

  /// `meeting`.
  static const int meeting = 4;

  /// `vacation`.
  static const int vacation = 5;

  /// Another activity, which this ABI has no number for.
  static const int other = 6;
}

/// What became of this account's published presence. Names for
/// `sipral_presence_event_t::publication_state`.
abstract final class SipralPublicationState {
  /// Not a publication event.
  static const int unknown = 0;

  /// The compositor holds it: published, modified or refreshed.
  static const int published = 1;

  /// It was taken away (`sipral_account_unpublish_presence`).
  static const int removed = 2;

  /// Its lifetime ran out with no refresh; the next publish starts it
  /// afresh.
  static const int expired = 3;

  /// The compositor refused, or never answered.
  static const int failed = 4;
}

/// Why a publication failed. Names for `sipral_presence_event_t::failure`.
abstract final class SipralPublishFailure {
  /// Nothing failed.
  static const int none = 0;

  /// 489: the compositor does not know the `presence` package. Nothing
  /// more is sent.
  static const int badEvent = 1;

  /// 423 with no `Min-Expires` this stack could meet.
  static const int intervalTooBrief = 2;

  /// A 2xx without the `SIP-ETag` every one must carry.
  static const int noEntityTag = 3;

  /// Any other refusal, a challenge nothing could answer among them;
  /// `status_code` says which.
  static const int refused = 4;

  /// No answer at all.
  static const int unreachable = 5;
}

/// What a `SIPRAL_EVENT_KIND_LOCAL_CONFERENCE_CHANGED` reports
/// (`sipral_local_conference_event_t::change`).
abstract final class SipralLocalConferenceChange {
  /// Never written by this build.
  static const int unknown = 0;

  /// `member` joined (a call, or this end at creation).
  static const int joined = 1;

  /// `member` left, for the reason `departure` gives.
  static const int left = 2;

  /// The talkers changed: see `talkers`, `loudest` and
  /// `sipral_local_conference_talker_at`.
  static const int talkers = 3;

  /// The recording stopped because the file refused a write; it holds
  /// audio up to its last checkpoint.
  static const int recordingStopped = 4;
}

/// Why a member left (`sipral_local_conference_event_t::departure`).
abstract final class SipralDeparture {
  /// Nobody left.
  static const int none = 0;

  /// `sipral_local_conference_remove` took it out.
  static const int removed = 1;

  /// Its call's media ended.
  static const int ended = 2;

  /// Its call moved to a codec the conference cannot mix.
  static const int incompatible = 3;
}

/// Which kind of DNS record a lookup asks for. Names for
/// `sipral_locate_event_t::record` and `sipral_account_looked_up`'s
/// `record`.
abstract final class SipralDnsRecordType {
  /// Not a lookup: the value on a `SIPRAL_EVENT_KIND_LOCATED` or a
  /// `SIPRAL_EVENT_KIND_LOCATE_FAILED`.
  static const int none = 0;

  /// RFC 3403: which services a domain offers, and under which names.
  static const int naptr = 1;

  /// RFC 2782: which hosts, at which ports, serve one service.
  static const int srv = 2;

  /// An IPv4 address.
  static const int a = 3;

  /// An IPv6 address.
  static const int aaaa = 4;
}

/// What the application's resolver said to a lookup. Names for
/// `sipral_account_looked_up`'s `answer`.
abstract final class SipralDnsAnswer {
  /// The records it returned, in `records`. None at all reads as
  /// `SIPRAL_DNS_ANSWER_NOTHING`.
  static const int records = 1;

  /// No record of that kind, or no such name. Also the answer from a
  /// resolver that cannot ask for that kind (NAPTR, SRV).
  static const int nothing = 2;

  /// The resolver could not answer: no server reachable, a timeout, a
  /// server failure.
  static const int failed = 3;
}

/// Why a lookup of an account's server named no address. Names for
/// `sipral_locate_event_t::failure`.
abstract final class SipralLocateFailure {
  /// Nothing failed.
  static const int none = 0;

  /// The DNS named no reachable address: no record, or an SRV target
  /// of `.`.
  static const int notFound = 1;

  /// The resolver failed on every lookup that could give an address.
  static const int unanswered = 2;

  /// The transport has no RFC 3263 procedure (WebSocket); only a
  /// numeric host or a host with a port works.
  static const int unsupported = 3;
}

/// Why an account's password did not answer a challenge. Names for
/// `sipral_challenge_event_t::refusal`.
abstract final class SipralChallengeRefusal {
  /// Never written by this build.
  static const int unknown = 0;

  /// The challenge came from beyond the account's own server.
  static const int notTheAccountsServer = 1;

  /// The account's server asked for a realm not the account's (e.g. a
  /// proxy relaying a far end's challenge).
  static const int notTheAccountsRealm = 2;
}

/// What the server said was wrong with the token (RFC 6750 §3.1).
abstract final class SipralTokenError {
  /// The server named no error: no token was offered yet.
  static const int none = 0;

  /// `invalid_request`: the request was malformed.
  static const int invalidRequest = 1;

  /// `invalid_token`: the token is expired, revoked, malformed or
  /// otherwise invalid. A new one is needed.
  static const int invalidToken = 2;

  /// `insufficient_scope`: the token does not cover what was asked;
  /// `scope` says what would.
  static const int insufficientScope = 3;

  /// `invalid_scope`.
  static const int invalidScope = 4;

  /// Another code, as written in `error_code`.
  static const int other = 5;
}

/// What a network test, or one part of it, comes to. Names for
/// `sipral_network_test_event_t::verdict` and `echo_verdict`.
abstract final class SipralNetworkVerdict {
  /// Nothing was tested.
  static const int unknown = 0;

  /// Calls should work and sound right.
  static const int good = 1;

  /// Calls should work, perhaps not everywhere or at best quality.
  static const int acceptable = 2;

  /// Calls are likely to fail or to sound bad.
  static const int poor = 3;
}

/// Whether a part of a network test was tried, and how it went. Names
/// for `sipral_network_test_event_t::stun`, `turn` and `echo`.
abstract final class SipralNetworkProbe {
  /// Not part of this test.
  static const int notTested = 0;

  /// The server answered; for the echo, audio came back and was measured.
  static const int succeeded = 1;

  /// It did not.
  static const int failed = 2;
}

/// What a STUN answer says about the NAT in front of this end. Names for
/// `sipral_network_test_event_t::nat`. Approximate: says nothing about
/// filtering (RFC 4787).
abstract final class SipralNatKind {
  /// No answer to read.
  static const int unknown = 0;

  /// No translation: the server saw the socket's own address.
  static const int open = 1;

  /// The address was translated and the port kept.
  static const int portPreserved = 2;

  /// The port was changed too.
  static const int portChanged = 3;
}

/// What the account's server did with the test's `OPTIONS`. Names for
/// `sipral_network_test_event_t::server`.
abstract final class SipralServerReach {
  /// Not part of this test.
  static const int notTested = 0;

  /// Any final answer; see `server_status` and `server_round_trip_ms`.
  static const int answered = 1;

  /// No answer before the request, or the test, timed out.
  static const int timedOut = 2;

  /// The transport refused the request or failed under it.
  static const int transportFailed = 3;
}

/// What a held party is sent: `sipral_stack_config_t::held_audio`.
abstract final class SipralHeldAudio {
  /// Silence, in either mode.
  static const int default$ = 0;

  /// Silence.
  static const int silence = 1;

  /// The frames the application hands over, as they are.
  static const int application = 2;
}

/// Whether a call trickles its ICE candidates (RFC 8838, carried in SIP by
/// RFC 8840's INFO requests). Names for `sipral_stack_config_t::ice_trickle`
/// (the stack's default) and `sipral_call_config_t::ice_trickle` (a per-call
/// override). Added in ABI 1.4.
///
/// Zero means "unset": on the stack, SipralIceTrickle.off; on a call,
/// the stack's setting. Nothing happens without a `SipralIce` that offers
/// full ICE, and nothing for `SIPRAL_ICE_LITE`. A far end that answers
/// without trickle gets regular ICE whatever this says.
abstract final class SipralIceTrickle {
  /// Regular ICE: candidates gathered before the description, no INFO,
  /// and a far end's trickled candidates refused. The default.
  static const int off = 1;

  /// Half trickle (RFC 8838 §16): the description is written as for
  /// `Off`, once the socket's mapping and relay are in, and says
  /// `trickle`; a far end that trickles may send its own candidates
  /// later, which are taken. Right for a peer whose support is unknown.
  ///
  /// `SIPRAL_STATUS_NOT_SUPPORTED` in a build without `SIPRAL_FEATURE_ICE`.
  static const int half = 2;

  /// Full trickle: a call on a socket whose STUN mapping or TURN relay
  /// has not come back yet is placed or answered at once, with the
  /// candidates known then, under `Require: trickle-ice` for a call
  /// placed (RFC 8840 §5.1); the stack trickles the mapping and the
  /// relay to the call when they come, and then the end of its
  /// candidates. For a far end known to trickle.
  ///
  /// `SIPRAL_STATUS_NOT_SUPPORTED` in a build without `SIPRAL_FEATURE_ICE`.
  static const int full = 3;
}

/// Which number of an ISUP message sipral_isup_number writes out.
abstract final class SipralIsupNumber {
  /// Never asked for.
  static const int unknown = 0;

  /// The calling party number (Q.763 §3.10).
  static const int calling = 1;

  /// The called party number of an IAM (§3.9).
  static const int called = 2;

  /// The original called number (§3.39): who the call was first placed
  /// to.
  static const int originalCalled = 3;

  /// The redirecting number (§3.44): who it was last diverted from.
  static const int redirecting = 4;

  /// The redirection number (§3.46): where an ACM, a CPG or an ANM says
  /// it is diverted to.
  static const int redirection = 5;

  /// The connected number (§3.16) of an ANM, a CON or a CPG.
  static const int connected = 6;

  /// The first generic number qualified as an additional calling party
  /// number (§3.26).
  static const int additionalCalling = 7;
}

/// Which servers a TLS connection the component makes trusts. Names for
/// `sipral_network_config_t::trust`; an account's `tls_pin_sha256` wins over it for the
/// connections to that account's server.
abstract final class SipralNetworkTrust {
  /// The authorities in the platform's trust store.
  static const int platform = 0;

  /// The platform's, and those in `authority_pem` beside them.
  static const int platformAndAuthority = 1;

  /// Only those in `authority_pem`.
  static const int onlyAuthority = 2;

  /// Only the certificate whose SHA-256 fingerprint is `pin_sha256`; chain, name and
  /// dates are not checked (`docs/22-tls.md`).
  static const int pinned = 3;
}

/// Which rules a SIP server's certificate is read by for its name, once the platform has
/// verified its chain (RFC 5922 §7.1, §7.2; `docs/22-tls.md`).
abstract final class SipralDomainRules {
  /// The platform's, the rules HTTPS uses, with a `sip:` URI in `subjectAltName` that
  /// names the domain accepted besides. What other SIP clients accept, a wildcard
  /// included, is accepted.
  static const int platform = 0;

  /// RFC 5922 alone: a `sip:` URI that names the domain, or, where the certificate has
  /// none, a `dNSName` that is the domain itself; never a wildcard.
  static const int rfc5922 = 1;
}

/// How a certificate names a SIP domain, as RFC 5922 §7.1 and §7.2 read it.
abstract final class SipralDomainIdentity {
  /// Nothing RFC 5922 reads names it: the certificate's `sip:` URIs name other domains,
  /// or neither they nor its `dNSName`s cover it.
  static const int unnamed = 0;

  /// A `sip:` URI with no user part in `subjectAltName` names it.
  static const int sipUri = 1;

  /// There is no such URI, and a `dNSName` is the domain itself.
  static const int dnsName = 2;

  /// There is no such URI, and only a wildcard `dNSName` covers it.
  static const int wildcard = 3;
}

/// A video codec.
abstract final class SipralVideoCodec {
  /// None yet, or one this ABI has no number for.
  static const int unknown = 0;

  /// VP8 (RFC 7741).
  static const int vp8 = 1;

  /// H.264, packetization mode 1 (RFC 6184).
  static const int h264 = 2;
}

/// How the application's H.264 encoder writes a frame.
abstract final class SipralH264Input {
  /// Annex B.
  static const int default$ = 0;

  /// NAL units behind start codes, as Android's MediaCodec writes them.
  static const int annexB = 1;

  /// Each NAL unit behind its length in four bytes, big-endian, as
  /// VideoToolbox writes them. It leaves the parameter sets in the format
  /// description: put them in front of the keyframes, in the same form.
  static const int lengthPrefixed = 2;
}

/// What a video handle has to say (sipral_video_next).
abstract final class SipralVideoNews {
  /// Nothing.
  static const int none = 0;

  /// A frame for the decoder.
  static const int frame = 1;

  /// The far end needs a keyframe: the encoder's next frame should be one.
  static const int keyframeRequested = 2;

  /// The encoder is to aim for `bit_rate` from now on
  /// (sipral_video_adapt_bit_rate).
  static const int bitRate = 3;
}

/// What became of a call's video (sipral_stack_poll_video_event).
abstract final class SipralVideoChange {
  /// Nothing happened.
  static const int none = 0;

  /// The call has video: sipral_call_video gives its handle.
  static const int started = 1;

  /// It was agreed again: a camera on or off, a hold, another format.
  /// sipral_video_info has what stands now.
  static const int changed = 2;

  /// The call goes on without video. Not said for a call that ends. A
  /// SipralVideoChange.started right after it is the same video under
  /// other keys, on the same socket: release the handle, take the new one,
  /// and keep the socket until both were read.
  static const int ended = 3;

  /// The far end took the call, or the change, without the video offered.
  /// The offer stands: should the far end add its video later, it is
  /// answered with this one, at the same socket. A phone that asks its
  /// user first does so within seconds, so give the offer that long before
  /// taking it back. An application that closes the socket or gives the
  /// camera up says so with sipral_call_remove_video, which nothing
  /// answers here.
  static const int refused = 4;

  /// The far end added video to a call this end gave none.
  /// sipral_call_add_video offers it back.
  static const int offered = 5;

  /// The video could not start or go on; `fault` says why. The audio is
  /// not touched. With `SIPRAL_MEDIA_FAULT_ICE`, of a video that had
  /// started, its path is lost and its handle stays good:
  /// `sipral_call_restart_ice` looks for another. After any other fault,
  /// and for one that never started, it is over: the library takes it out
  /// of the call with a re-INVITE of its own, nothing is left to remove,
  /// and sipral_call_add_video offers another once that is answered.
  static const int failed = 6;

  /// The far end asked for a keyframe by SIP: sipral_video_next says
  /// it, and no datagram of the video's came to wake its thread.
  static const int keyframeRequested = 7;

  /// A video whose path was lost has another, after an ICE restart of
  /// either end: its pictures go on under the same handle.
  static const int pathFound = 8;
}

/// The version of the ABI this library provides.
///
/// Set `size` to `sizeof(sipral_abi_version_t)` before the call.
final class SipralAbiVersion extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// Nothing built against another major version will work.
  @ffi.Uint32()
  external int major;

  /// A build with a higher minor has everything a lower one had.
  @ffi.Uint32()
  external int minor;

  /// A fix that changed no declaration.
  @ffi.Uint32()
  external int patch;

  /// Zero. Pads to alignment so later members never land in padding.
  @ffi.Uint32()
  external int reserved;
}

/// What this build can do: codecs, signalling transports, optional features.
///
/// Not configuration: `sipral_stack_settings` answers what a stack has on.
///
/// Set `size` to `sizeof(sipral_capabilities_t)` before the call.
final class SipralCapabilities extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// How many codecs this build contains (same as `sipral_codec_count`).
  @ffi.Size()
  external int codecCount;

  /// Transports for signalling, as `SIPRAL_TRANSPORT_BIT_*` bits.
  @ffi.Uint32()
  external int transports;

  /// Compiled-in features, as `SIPRAL_FEATURE_*` bits.
  @ffi.Uint32()
  external int features;
}

/// D3's flat set of health counters for one stack, since it was created.
/// All monotonic except the gauge `active_calls`. Set `size` to
/// `sizeof(sipral_counters_t)` before the call.
final class SipralCounters extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// A REGISTER went out, counted once per attempt including a retry.
  @ffi.Uint64()
  external int registrationsAttempted;

  /// The registrar granted a binding.
  @ffi.Uint64()
  external int registrationsSucceeded;

  /// The registrar refused, and will refuse the same request again.
  @ffi.Uint64()
  external int registrationsFailedRejected;

  /// The password was wrong, or there was none to answer a challenge with.
  @ffi.Uint64()
  external int registrationsFailedBadCredentials;

  /// The registrar did not answer, or said it could not serve this now.
  @ffi.Uint64()
  external int registrationsFailedUnreachable;

  /// The registrar moved.
  @ffi.Uint64()
  external int registrationsFailedRedirected;

  /// This end hung up.
  @ffi.Uint64()
  external int callsEndedLocalHangup;

  /// The far end hung up.
  @ffi.Uint64()
  external int callsEndedRemoteHangup;

  /// The far end refused it: busy, declined, not found.
  @ffi.Uint64()
  external int callsEndedRefused;

  /// Given up before it was answered, from either end.
  @ffi.Uint64()
  external int callsEndedCancelled;

  /// Nothing came back, or the transport died.
  @ffi.Uint64()
  external int callsEndedUnreachable;

  /// Another branch of the same fork was kept and this one was not.
  @ffi.Uint64()
  external int callsEndedForkLost;

  /// The branch was still ringing when the answer window closed.
  @ffi.Uint64()
  external int callsEndedAbandoned;

  /// The session timer ran out and no refresh arrived.
  @ffi.Uint64()
  external int callsEndedExpired;

  /// Inbound audio stopped past the threshold while signalling was fine (B5).
  @ffi.Uint64()
  external int mediaGaps;

  /// Jitter buffer shrink or stretch adjustments.
  @ffi.Uint64()
  external int jitterBufferEvents;

  /// A request too big for a datagram with no stream to its destination,
  /// so one was requested (RFC 3261 §18.1.1, B1). Reuse of an existing
  /// connection does not count.
  @ffi.Uint64()
  external int streamTransportWanted;

  /// Calls with media running now; the only gauge.
  @ffi.Uint64()
  external int activeCalls;

  /// Events dropped because the outbox was at its ceiling (task 8.4.21).
  @ffi.Uint64()
  external int eventsDropped;

  /// RTCP goodbyes dropped, oldest first, because
  /// `sipral_stack_poll_farewell` was not keeping up.
  @ffi.Uint64()
  external int farewellsDropped;

  /// INVITEs a `sipral_stack_screen` policy refused (A8, D7).
  @ffi.Uint64()
  external int screenedRefusedByPolicy;

  /// INVITEs refused for exceeding `sipral_stack_invite_limit`.
  @ffi.Uint64()
  external int screenedRefusedByRate;

  /// INVITEs refused because every tracked-source seat was taken: a
  /// flood from many addresses.
  @ffi.Uint64()
  external int screenedRefusedByCrowding;

  /// INVITEs refused 403 for an unauthorised Replaces (RFC 3891 §3).
  @ffi.Uint64()
  external int screenedRefusedByReplaces;

  /// Requests resent by RFC 3261 timers A and E, plus ACKs resent for a
  /// repeated 2xx. UDP only; a rising value means packet loss.
  @ffi.Uint64()
  external int requestsRetransmitted;

  /// Responses resent: timer G, reliable provisional timer, and repeats
  /// for a retransmitted request.
  @ffi.Uint64()
  external int responsesRetransmitted;

  /// Transactions ended by timers B, F, H and L, or an unPRACKed
  /// reliable provisional response.
  @ffi.Uint64()
  external int transactionsTimedOut;

  /// Requests answered `503` because the stack was at
  /// `max_server_transactions`, or an INVITE was at `max_dialogs`.
  @ffi.Uint64()
  external int requestsRefusedAtLimit;
}

/// What a stack is created with. Set `size` to `sizeof(sipral_stack_config_t)`
/// and zero the rest first. Required: the callback, the transport, the reachable
/// address, the entropy, and a media seed different from the entropy.
final class SipralStackConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Where events go. Required.
  external ffi.Pointer<ffi.NativeFunction<SipralEventCallback>> eventCallback;

  /// Handed back to the callback untouched. The library never reads it.
  external ffi.Pointer<ffi.Void> eventUserData;

  /// A SipralTransport.
  @ffi.Uint32()
  external int transport;

  /// The address the far end reaches this one at, as `host:port`, UTF-8 and
  /// not NUL-terminated. It goes in every `Via`.
  external ffi.Pointer<ffi.Char> bindAddress;

  /// How many bytes of it.
  @ffi.Size()
  external int bindAddressLen;

  /// `User-Agent` for every REGISTER and INVITE this stack originates, or null
  /// for none (optional per §20 Table 3).
  external ffi.Pointer<ffi.Char> userAgent;

  /// How many bytes of it.
  @ffi.Size()
  external int userAgentLen;

  /// Thirty-two bytes from the platform's generator. Every branch, tag and
  /// `Call-ID` derives from it, and §19.3 wants a tag unguessable. Never
  /// shared between stacks. Media keys come from `media_seed`.
  external ffi.Pointer<ffi.Uint8> entropy;

  /// How many bytes of it. Thirty-two.
  @ffi.Size()
  external int entropyLen;

  /// T1 in milliseconds, or zero for the 500 ms of §17.1.1.1.
  @ffi.Uint64()
  external int timerT1Ms;

  /// T2 in milliseconds, or zero for four seconds. UDP only; set on another
  /// transport it is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  @ffi.Uint64()
  external int timerT2Ms;

  /// T4 in milliseconds, or zero for five seconds. UDP only, like T2.
  @ffi.Uint64()
  external int timerT4Ms;

  /// The codecs to offer, in order (A4, RFC 3264 §6.1): comma-separated names,
  /// UTF-8, not NUL-terminated; null for every codec built in. An unknown name is
  /// `SIPRAL_STATUS_NOT_SUPPORTED`, with the known names in the last error.
  external ffi.Pointer<ffi.Char> codecs;

  /// How many bytes of it.
  @ffi.Size()
  external int codecsLen;

  /// Frame length in milliseconds, or zero for twenty. Must suit Opus if offered.
  @ffi.Uint32()
  external int frameMs;

  /// Whether to offer RFC 4733 named events, as a `SipralToggle`. On by default.
  @ffi.Uint32()
  external int offerDtmf;

  /// Whether to ask for RFC 5761 multiplexing (§5.1.1), as a `SipralToggle`.
  /// Off by default.
  @ffi.Uint32()
  external int offerRtcpMux;

  /// Whether to stop sending during silence, as a `SipralToggle`. Off by
  /// default: with no comfort noise, the gap looks like a dead stream.
  @ffi.Uint32()
  external int silenceSuppression;

  /// Whether inbound audio that stops is reported (B5), as a `SipralToggle`.
  /// On by default.
  @ffi.Uint32()
  external int mediaStallWatchdog;

  /// How long inbound audio may stop before it is reported, in milliseconds,
  /// or zero for the default. Refused with the watchdog off.
  @ffi.Uint64()
  external int mediaStallMs;

  /// The wall clock at creation, in seconds since the Unix epoch, for RFC 3550
  /// §6.4.1 sender reports; zero to wait for `sipral_stack_stir`'s `unix_seconds`.
  @ffi.Uint64()
  external int mediaClockUnixSeconds;

  /// Thirty-two more bytes for the media keys, **not the same bytes as
  /// `entropy`**, which recordings write in clear. The same bytes are refused.
  external ffi.Pointer<ffi.Uint8> mediaSeed;

  /// How many bytes of it. Thirty-two.
  @ffi.Size()
  external int mediaSeedLen;

  /// Default SRTP for every call: a `SipralSrtp`, or zero for
  /// `SIPRAL_SRTP_NOT_OFFERED`. `sipral_call_config_t::srtp` overrides it.
  @ffi.Uint32()
  external int srtp;

  /// Default ICE for every call: a `SipralIce`, or zero for `SIPRAL_ICE_OFF`
  /// (`docs/06-nat.md`). `sipral_call_config_t::ice` overrides it.
  @ffi.Uint32()
  external int ice;

  /// A `SipralNat`, or zero for `SIPRAL_NAT_OFF`. `SIPRAL_NAT_STUN` asks
  /// `stun_server` where each socket appears from (`docs/06-nat.md`).
  @ffi.Uint32()
  external int nat;

  /// The STUN server, as a `host:port` address. Required with and only with
  /// `SIPRAL_NAT_STUN`. Copied.
  external ffi.Pointer<ffi.Char> stunServer;

  /// How many bytes of it.
  @ffi.Size()
  external int stunServerLen;

  /// Whether G.729 Annex B is allowed, as a `SipralToggle`. On by default (RFC
  /// 4856 §2.1.9); off, SDP says `annexb=no` (RFC 3551 §4.5.6).
  @ffi.Uint32()
  external int g729AnnexB;

  /// A TURN server (RFC 8656), as `host:port`, to relay every media socket
  /// `sipral_stack_nat_map` names (`docs/06-nat.md`). Only with `SIPRAL_NAT_STUN`,
  /// needs `turn_username` and `turn_password`, and `SIPRAL_FEATURE_ICE`. Copied.
  external ffi.Pointer<ffi.Char> turnServer;

  /// How many bytes of it.
  @ffi.Size()
  external int turnServerLen;

  /// The TURN long-term credential's user name (RFC 8489 §9.2).
  external ffi.Pointer<ffi.Char> turnUsername;

  /// How many bytes of it.
  @ffi.Size()
  external int turnUsernameLen;

  /// Its password. Copied, wiped at destroy, never logged.
  external ffi.Pointer<ffi.Char> turnPassword;

  /// How many bytes of it.
  @ffi.Size()
  external int turnPasswordLen;

  /// Whether an out-of-dialog REFER (RFC 3515 §4.1) reaches the application, as
  /// a `SipralToggle`. **Off by default**: each is refused 403, since an
  /// unauthenticated peer could make the phone dial anywhere. On, each is raised
  /// as `SIPRAL_EVENT_KIND_REFERRAL`.
  @ffi.Uint32()
  external int referrals;

  /// Whether an account behind a NAT sends a double CRLF to its registrar every
  /// `registrar_keepalive_ms` over UDP, as a `SipralToggle`. **On by default.**
  /// Without it an address-and-port filtering NAT (RFC 4787 §5) drops a later
  /// INVITE; registrars ignore it (RFC 3261 §7.5). See `docs/06-nat.md`.
  @ffi.Uint32()
  external int registrarKeepalive;

  /// Keep-alive interval in milliseconds, or zero for 25 s (RFC 5626 §4.4.2),
  /// jittered to 80-100%. From 1 000 to 120 000 (RFC 4787 REQ-5), and only with
  /// `registrar_keepalive` on.
  @ffi.Uint64()
  external int registrarKeepaliveMs;

  /// How media sockets reach `turn_server`, as a `SipralTransport`: UDP (or
  /// zero), TCP, or TLS (RFC 8656 §4.1). Over TCP or TLS the application opens a
  /// connection when `SIPRAL_EVENT_KIND_TURN_STREAM` asks.
  @ffi.Uint32()
  external int turnTransport;

  /// Who pumps audio, as a `SipralAudio`: zero or `SIPRAL_AUDIO_APPLICATION`
  /// for the application; `SIPRAL_AUDIO_DEVICE` for the library, which needs
  /// `audio_transmit_callback` and `SIPRAL_FEATURE_AUDIO_DEVICE`.
  @ffi.Uint32()
  external int audio;

  /// When devices open in device mode: a `SipralAudioActivation`, or zero for
  /// `SIPRAL_AUDIO_ACTIVATION_AUTOMATIC`.
  @ffi.Uint32()
  external int audioActivation;

  /// Device mode: receives each encoded packet on the engine's thread.
  /// Required with `SIPRAL_AUDIO_DEVICE`.
  external ffi.Pointer<ffi.NativeFunction<SipralAudioTransmitCallback>> audioTransmitCallback;

  /// Handed back to `audio_transmit_callback` unread.
  external ffi.Pointer<ffi.Void> audioTransmitUserData;

  /// How long a device call may block before `SIPRAL_STATUS_DEVICE_TIMED_OUT`,
  /// in milliseconds; zero for three seconds.
  @ffi.Uint64()
  external int audioProbeMs;

  /// The device rate in device mode; zero for 48000.
  @ffi.Uint32()
  external int audioDeviceRateHz;

  /// The most calls at once, either direction, or zero for 128. Past it an
  /// INVITE gets `503` with `Retry-After: 2` (RFC 3261 §21.5.4), and a placed
  /// call is `SIPRAL_STATUS_LIMIT_REACHED`. See `docs/19-numbers.md`.
  @ffi.Uint32()
  external int maxDialogs;

  /// The most server transactions (RFC 3261 §17.2) at once, or zero for 256;
  /// past it a stateless `503`. A BYE is never refused.
  @ffi.Uint32()
  external int maxServerTransactions;

  /// D1: how many decisions each diagnostic record keeps, or zero for 64.
  @ffi.Uint32()
  external int diagnosticDecisions;

  /// D1: how many calls have a diagnostic record at once, or zero for 32; the
  /// oldest is dropped and counted.
  @ffi.Uint32()
  external int diagnosticRecords;

  /// When a call listens for in-band keypad digits, as a
  /// SipralDtmfDetection; zero for calls with no telephone event. Placed
  /// here to avoid tail padding.
  @ffi.Uint32()
  external int dtmfDetection;

  /// Fallback STUN servers, comma-separated `host:port`, tried in order when
  /// `stun_server` fails; a failed one is skipped from 30 s up to ten minutes.
  /// Only with `stun_server`. Copied.
  external ffi.Pointer<ffi.Char> stunFallbacks;

  /// How many bytes of it.
  @ffi.Size()
  external int stunFallbacksLen;

  /// The lowest RTP port handed out (`sipral_stack_rtp_port_reserve`), or zero
  /// with `rtp_port_max` for none. Even ports only (RFC 3550 §11).
  @ffi.Uint32()
  external int rtpPortMin;

  /// The highest port of that range, or zero with `rtp_port_min`.
  @ffi.Uint32()
  external int rtpPortMax;

  /// The SRTP suites calls offer and accept unless the account names its own:
  /// names from RFC 4568 section 6.2 and RFC 7714 section 14.2, comma-separated,
  /// preferred first; null for the build's order.
  external ffi.Pointer<ffi.Char> srtpSuites;

  /// How many bytes of it.
  @ffi.Size()
  external int srtpSuitesLen;

  /// The path MTU in bytes, or zero for unknown (RFC 3261 section 18.1.1).
  /// At least 576 (RFC 791).
  @ffi.Uint32()
  external int pathMtu;

  /// Largest request sent over UDP once no stream can be had, in bytes; zero
  /// for never. **A deliberate deviation from RFC 3261 section 18.1.1**, for
  /// UDP-only servers. At most 65 507.
  @ffi.Uint32()
  external int datagramWithoutStreamBytes;

  /// A per-installation salt (at least 16 bytes) so pseudonyms match across
  /// runs; null keys them from `media_seed`. Secret. Copied.
  external ffi.Pointer<ffi.Uint8> pseudonymSalt;

  /// How many bytes of it.
  @ffi.Size()
  external int pseudonymSaltLen;

  /// A `SipralToggle`: whether the trace writes SIP messages unpseudonymised;
  /// off by default. Credentials and keys are always removed.
  @ffi.Uint32()
  external int diagnosticTrace;

  /// Zero.
  @ffi.Uint32()
  external int reserved;

  /// A `SipralToggle`: whether device mode uses the platform's echo
  /// cancellation; on by default.
  @ffi.Uint32()
  external int systemEchoCancellation;

  /// Zero.
  @ffi.Uint32()
  external int reserved35;

  /// A SipralHeldAudio: what a held party is sent (RFC 3264 §8.4). Zero
  /// is silence.
  @ffi.Uint32()
  external int heldAudio;

  /// Zero.
  @ffi.Uint32()
  external int reserved36;

  /// Default trickle ICE for every call: a `SipralIceTrickle`, or zero for
  /// `SIPRAL_ICE_TRICKLE_OFF`. `sipral_call_config_t::ice_trickle` overrides
  /// it. Anything but off also takes an INVITE that requires trickle ICE
  /// rather than refusing it 420 (`docs/06-nat.md`, "Trickle ICE"). Added
  /// in ABI 1.4.
  @ffi.Uint32()
  external int iceTrickle;

  /// Zero.
  @ffi.Uint32()
  external int reserved14;
}

/// What one call to sipral_stack_poll did. Set `size` first.
final class SipralPollResult extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// Events handed to the callback during this poll.
  @ffi.Size()
  external int eventsDelivered;

  /// Events this ABI has no word for yet. Counted, not delivered.
  @ffi.Size()
  external int eventsUnclaimed;

  /// Bytes this build had nowhere to send; zero, kept for ABI stability.
  @ffi.Size()
  external int transmitsDiscarded;

  /// Whether there is a deadline. Zero: wait for input.
  @ffi.Uint32()
  external int hasDeadline;

  /// Milliseconds from `now_ms` until the stack is due. Zero: due now.
  @ffi.Uint64()
  external int nextPollInMs;
}

/// What a stack is running with, defaults filled in. Set `size` first.
final class SipralStackSettings extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The SipralTransport this stack speaks.
  @ffi.Uint32()
  external int transport;

  /// Whether this stack retransmits; zero on every transport but UDP.
  @ffi.Uint32()
  external int retransmits;

  /// T1 in milliseconds, with the default filled in.
  @ffi.Uint64()
  external int timerT1Ms;

  /// T2 in milliseconds, with the default filled in.
  @ffi.Uint64()
  external int timerT2Ms;

  /// T4 in milliseconds, with the default filled in.
  @ffi.Uint64()
  external int timerT4Ms;

  /// How many codecs this stack offers (`sipral_stack_codec_order`).
  @ffi.Size()
  external int codecCount;

  /// How long a frame is, with the default filled in.
  @ffi.Uint32()
  external int frameMs;

  /// Whether named events are offered, as a `SipralToggle`.
  @ffi.Uint32()
  external int offerDtmf;

  /// Whether RTCP multiplexing is asked for, as a `SipralToggle`.
  @ffi.Uint32()
  external int offerRtcpMux;

  /// Whether sending stops during silence, as a `SipralToggle`.
  @ffi.Uint32()
  external int silenceSuppression;

  /// The media stall interval in milliseconds; zero when the watchdog is off.
  @ffi.Uint64()
  external int mediaStallMs;

  /// Whether G.729 Annex B is allowed, as a `SipralToggle`.
  @ffi.Uint32()
  external int g729AnnexB;

  /// Whether an out-of-dialog REFER reaches the application, as a `SipralToggle`.
  @ffi.Uint32()
  external int referrals;

  /// The registrar keep-alive in milliseconds; zero when off.
  @ffi.Uint64()
  external int registrarKeepaliveMs;

  /// The most calls the stack holds at once.
  @ffi.Uint32()
  external int maxDialogs;

  /// The most server transactions at once.
  @ffi.Uint32()
  external int maxServerTransactions;

  /// How many decisions a diagnostic record keeps.
  @ffi.Uint32()
  external int diagnosticDecisions;

  /// How many diagnostic records the stack keeps.
  @ffi.Uint32()
  external int diagnosticRecords;

  /// The RTP port range, as given; both zero for none.
  @ffi.Uint32()
  external int rtpPortMin;

  /// See `rtp_port_min`.
  @ffi.Uint32()
  external int rtpPortMax;

  /// The path MTU as given, zero for unknown (ABI 0.34).
  @ffi.Uint32()
  external int pathMtu;

  /// The largest request sent over UDP once no stream is coming; zero for never.
  @ffi.Uint32()
  external int datagramWithoutStreamBytes;

  /// How many SRTP suites calls use by default (`sipral_stack_srtp_suite_order`).
  @ffi.Uint32()
  external int srtpSuiteCount;

  /// A `SipralToggle`: whether a `pseudonym_salt` was given. Never the salt.
  @ffi.Uint32()
  external int pseudonymSalted;

  /// A `SipralToggle`: whether the trace writes whole messages now.
  @ffi.Uint32()
  external int diagnosticTrace;

  /// A `SipralToggle`: whether the platform's echo cancellation is asked for.
  @ffi.Uint32()
  external int systemEchoCancellation;
}

/// One header field an application hands over: a name and a value, UTF-8,
/// neither NUL-terminated.
///
/// No `size` member: it is an array element, so it never grows.
final class SipralHeader extends ffi.Struct {
  /// The field name, `X-Conversation-Id`. A compact form is the field it
  /// abbreviates.
  external ffi.Pointer<ffi.Char> name;

  /// How many bytes of it.
  @ffi.Size()
  external int nameLen;

  /// The value, as it goes on the line after the colon. Null or empty
  /// for a field with an empty value.
  external ffi.Pointer<ffi.Char> value;

  /// How many bytes of it.
  @ffi.Size()
  external int valueLen;
}

/// What an account is configured with. Set `size` to
/// `sizeof(sipral_account_config_t)` and zero the rest first.
final class SipralAccountConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// The address of record, `sip:alice@example.com`. UTF-8, not
  /// NUL-terminated.
  external ffi.Pointer<ffi.Char> aor;

  /// How many bytes of it.
  @ffi.Size()
  external int aorLen;

  /// Where the REGISTER is addressed, `sip:example.com`, no user part.
  /// A `registrar_len` of zero makes a trunk that never registers: its
  /// state stays `SIPRAL_REGISTRATION_STATE_NOT_REGISTERING`, and
  /// `sipral_account_register` refuses it.
  external ffi.Pointer<ffi.Char> registrar;

  /// How many bytes of it.
  @ffi.Size()
  external int registrarLen;

  /// Where this endpoint can be reached, as it goes in `Contact`.
  external ffi.Pointer<ffi.Char> contact;

  /// How many bytes of it.
  @ffi.Size()
  external int contactLen;

  /// Where this account's requests go, as `host:port`: the registrar, or
  /// the outbound proxy for an account with no registrar. Calls without
  /// a destination go here too. Required unless `server_uri` is given;
  /// an address, not a name.
  external ffi.Pointer<ffi.Char> registrarAddress;

  /// How many bytes of it.
  @ffi.Size()
  external int registrarAddressLen;

  /// The display name that goes in `From`, or null for none.
  external ffi.Pointer<ffi.Char> displayName;

  /// How many bytes of it.
  @ffi.Size()
  external int displayNameLen;

  /// The user name to answer a challenge with, or null for none.
  external ffi.Pointer<ffi.Char> authUser;

  /// How many bytes of it.
  @ffi.Size()
  external int authUserLen;

  /// The password that goes with it, copied.
  external ffi.Pointer<ffi.Char> authPassword;

  /// How many bytes of it.
  @ffi.Size()
  external int authPasswordLen;

  /// The `+sip.instance` URN of RFC 5626 §4.1, or null for none.
  external ffi.Pointer<ffi.Char> instanceId;

  /// How many bytes of it.
  @ffi.Size()
  external int instanceIdLen;

  /// How long a binding to ask for, or zero for an hour.
  ///
  /// Above 2³²−1 is refused (§20.19 `delta-seconds`). The registrar's
  /// grant wins, and is read back in
  /// `sipral_registration_event_t::expires_ms`.
  @ffi.Uint64()
  external int expiresSeconds;

  /// Header fields for every REGISTER of this account, in order, or null.
  ///
  /// Checked on add as `sipral_call_config_t::headers` is: `Expires` is
  /// the stack's (`expires_seconds`), `Supported` the application's (for
  /// GRUU). Refused for an account with no registrar.
  external ffi.Pointer<SipralHeader> headers;

  /// How many elements `headers` has.
  @ffi.Size()
  external int headersLen;

  /// The transport for this account's REGISTER and requests:
  /// SIPRAL_TRANSPORT_MAIN
  /// for zero, or a number
  /// sipral_stack_transport_bind
  /// has bound. An unbound number is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  @ffi.Uint32()
  external int transport;

  /// The push service to be woken through, by registered name: `apns`,
  /// `fcm`, `webpush` (RFC 8599 §4.1.1). Null for no push.
  ///
  /// The push parameters go only on this account's REGISTER `Contact`
  /// (§4.1): on an INVITE `pn-prid` would let the far end wake this
  /// device at will. De-registration leaves the identifier out (§4.1.2).
  external ffi.Pointer<ffi.Char> pushProvider;

  /// How many bytes of it.
  @ffi.Size()
  external int pushProviderLen;

  /// The device token the service issued. Required with
  /// `push_provider`, and refused without it. Percent-escaped where SIP
  /// needs it (§8.7): APNs tokens carry `=`, Web Push ids are URLs.
  external ffi.Pointer<ffi.Char> pushPrid;

  /// How many bytes of it.
  @ffi.Size()
  external int pushPridLen;

  /// The extra value a service needs: the bundle for Apple, the sender
  /// for Firebase. Optional; §4.1.1 lets the service decide.
  external ffi.Pointer<ffi.Char> pushParam;

  /// How many bytes of it.
  @ffi.Size()
  external int pushParamLen;

  /// Nonzero when this device can refresh its binding without a push,
  /// declared with `+sip.pnsreg` (§4.1.4). Only the application knows:
  /// a suspended process runs no timer, and a false claim stops the
  /// registrar's wake-ups.
  @ffi.Uint32()
  external int pushWakesItself;

  /// Where end-of-call quality reports go (RFC 6035 over PUBLISH, RFC
  /// 3903), or null for none.
  external ffi.Pointer<ffi.Char> qualityReportUri;

  /// How many bytes of it.
  @ffi.Size()
  external int qualityReportUriLen;

  /// A SipralSessionTimer: how this account's calls ask for a
  /// session timer (RFC 4028). Zero is the default, thirty minutes.
  @ffi.Uint32()
  external int sessionTimer;

  /// The interval to ask for under `SIPRAL_SESSION_TIMER_INTERVAL`, in
  /// seconds: at least 90, RFC 4028 §5's floor. Read for nothing else.
  @ffi.Uint64()
  external int sessionIntervalSeconds;

  /// `SIPRAL_PRIVACY_*` bits: place every call anonymously (RFC 3323).
  /// `From` becomes `"Anonymous" <sip:anonymous@anonymous.invalid>`,
  /// `Privacy` carries the bits, and `P-Asserted-Identity` goes only to
  /// a peer in `trusted_peers`. Zero asks for none.
  @ffi.Uint32()
  external int privacy;

  /// Trusted peers (RFC 3325's trust domain), comma-separated IP
  /// addresses. Only their asserted identity is read
  /// (`sipral_call_event_t::asserted_uri`). Once any are named, calls to
  /// other peers carry no `P-Asserted-Identity` or `P-Preferred-Identity`.
  /// Null trusts nobody.
  external ffi.Pointer<ffi.Char> trustedPeers;

  /// How many bytes of it.
  @ffi.Size()
  external int trustedPeersLen;

  /// A `SipralSrtp` over the stack's `srtp`, or zero for the stack's.
  /// A call may be stricter, never looser
  /// (`SIPRAL_STATUS_SECURITY_POLICY`); an INVITE it cannot meet gets
  /// 488.
  @ffi.Uint32()
  external int srtp;

  /// The SRTP suites, most preferred first, comma-separated, as RFC 4568
  /// §6.2 and RFC 7714 §14.2 name them:
  /// `AEAD_AES_256_GCM,AES_CM_128_HMAC_SHA1_80`. Used for SDES and the
  /// DTLS-SRTP profiles; GCM only if named. Null for this build's own.
  /// Each line goes in the INVITE: more than two or three need a stream
  /// transport.
  external ffi.Pointer<ffi.Char> srtpSuites;

  /// How many bytes of it.
  @ffi.Size()
  external int srtpSuitesLen;

  /// A `SipralStirVerification`: what to do with received `Identity`
  /// fields (RFC 8224 §6.2). Zero reports, once `sipral_stack_stir` gave
  /// trust anchors.
  @ffi.Uint32()
  external int stirVerification;

  /// The P-256 key this account signs calls with (RFC 8224 §6.1): the
  /// bare 32-octet scalar, or `EC PRIVATE KEY` / `PRIVATE KEY` in DER or
  /// PEM. Null signs nothing. Needs the wall clock from
  /// `sipral_stack_stir`, else `SIPRAL_STATUS_WRONG_STATE`.
  external ffi.Pointer<ffi.Uint8> stirKey;

  /// How many bytes of it.
  @ffi.Size()
  external int stirKeyLen;

  /// Where the chain for `stir_key` is published (`x5u` and `info`).
  /// Required with `stir_key`, and only with it.
  external ffi.Pointer<ffi.Char> stirCertificateUrl;

  /// How many bytes of it.
  @ffi.Size()
  external int stirCertificateUrlLen;

  /// The number this account signs as, canonicalised by RFC 8224 §8.3's
  /// first step, or null for `aor`'s user part.
  external ffi.Pointer<ffi.Char> stirOrig;

  /// How many bytes of it.
  @ffi.Size()
  external int stirOrigLen;

  /// The origination id every signed call claims (RFC 8588 §5), a UUID,
  /// or null for one the stack draws.
  external ffi.Pointer<ffi.Char> stirOrigid;

  /// How many bytes of it.
  @ffi.Size()
  external int stirOrigidLen;

  /// A `SipralAttestation` (RFC 8588 §4); zero is full, `A`.
  @ffi.Uint32()
  external int stirAttestation;

  /// A `SipralToggle`: whether an encrypted call may be recorded
  /// (`sipral_call_record_to`) in the clear. Off by default: copies go as
  /// SRTP with SDES keys (RFC 4568), and a stream the server refuses
  /// that way gets nothing (RFC 7866 §12.2).
  ///
  /// Sixty-four bits wide so it starts past an older layout's trailing
  /// padding, which old callers may leave unwritten.
  @ffi.Uint64()
  external int recordingInClear;

  /// How often, in milliseconds, to keep the flow to the registrar (or
  /// outbound proxy) open regardless of STUN; zero defers to
  /// `sipral_stack_config_t::registrar_keepalive`.
  ///
  /// For a NAT that forgets UDP flows before the REGISTER refresh. UDP
  /// sends a lone double CRLF (RFC 3261 §7.5); TCP and TLS ping at this
  /// interval (RFC 5626 §4.4.1). Jittered to 80-100%. From 1 000 to
  /// 120 000, else `SIPRAL_STATUS_INVALID_ARGUMENT`.
  @ffi.Uint64()
  external int keepaliveMs;

  /// The server as a URI whose host RFC 3263 locates
  /// (`sip:pbx.example.com`, `sips:example.com:5061`), in place of
  /// `registrar_address`: exactly one is given. The registrar, or the
  /// outbound proxy for an account that does not register.
  ///
  /// Lookups go to the application's resolver via
  /// `SIPRAL_EVENT_KIND_LOOKUP_WANTED` and `sipral_account_looked_up`;
  /// ordering, SRV ranking and fallback are the stack's. The first
  /// REGISTER waits for the first answer; a call before it with no
  /// destination is `SIPRAL_STATUS_WRONG_STATE`. An out-of-dialog
  /// request that times out, fails its transport or gets 503 moves to
  /// the next address (§4.3). The name is looked up again when the TTL
  /// runs out or recovery asks. A port skips SRV; a numeric host asks
  /// nothing.
  external ffi.Pointer<ffi.Char> serverUri;

  /// How many bytes of it.
  @ffi.Size()
  external int serverUriLen;

  /// The SHA-256 fingerprint of the one TLS certificate this account
  /// trusts, for a self-signed PBX: 64 hex digits, any case, colons and
  /// spaces ignored, bare or after `sha256 Fingerprint=` (openssl),
  /// `sha-256 ` (RFC 8122) or `SHA256=`, any case. Anything else is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`. Null for none.
  ///
  /// The application's verifier asks `sipral_account_check_certificate`;
  /// with a pin the fingerprint is the whole verdict (`docs/22-tls.md`).
  external ffi.Pointer<ffi.Char> tlsPinSha256;

  /// How many bytes of it.
  @ffi.Size()
  external int tlsPinSha256Len;

  /// A `SipralToggle`: ask NAPTR before SRV for `server_uri`'s domain
  /// (RFC 3263 §4.1). Off by default; refused without `server_uri`.
  @ffi.Uint32()
  external int serverNaptr;

  /// Zero.
  @ffi.Uint32()
  external int reserved;

  /// A SipralTransport: the protocol of a connection of this
  /// account's own to its server, which the application opens, or zero.
  ///
  /// For an account on TCP or TLS beside one on the stack's UDP, in one
  /// stack. With TCP, TLS, WS or WSS the stack raises
  /// `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` with the protocol and address
  /// (`request_bytes` and `limit_bytes` zero); the account then uses
  /// whatever transport of that protocol the application binds there with
  /// `sipral_stack_transport_bind`, including one bound before. Until
  /// then the REGISTER waits; after ten seconds it fails as unreachable
  /// and the retry asks again. A non-registering account asks on add;
  /// any account asks again when the connection fails or closes. A call
  /// before the bind is `SIPRAL_STATUS_TRANSPORT_DOWN`. In-call requests
  /// keep their INVITE's connection, and requests arriving on it match
  /// this account first. `SIPRAL_TRANSPORT_UDP` only describes
  /// `transport`.
  @ffi.Uint32()
  external int streamProtocol;

  /// Zero.
  @ffi.Uint32()
  external int reserved35;

  /// The realms the password answers, one per line (a realm may hold a
  /// comma, never a line break), or null for the default.
  ///
  /// The password answers only the account's own server (RFC 3261
  /// §22.1). By default that is the realms of the server's first
  /// challenge and of every REGISTER challenge; a proxy relaying a far
  /// end's 401 gets nothing, and `SIPRAL_EVENT_KIND_CHALLENGE_DECLINED`
  /// says so. When calls are challenged under a realm REGISTERs never
  /// see (an SBC or proxy with its own realm), name all of them here.
  /// Empty lines are skipped; realms compare exactly (§22.1).
  external ffi.Pointer<ffi.Char> realms;

  /// How many bytes of it.
  @ffi.Size()
  external int realmsLen;

  /// The `Host` of the WebSocket handshake (RFC 6455 §4.1) when
  /// `stream_protocol` is `SIPRAL_TRANSPORT_WS` or `_WSS`, as
  /// `host[:port]`, or null for the server's address. ABI 1.2.
  external ffi.Pointer<ffi.Char> websocketHost;

  /// How many bytes of it.
  @ffi.Size()
  external int websocketHostLen;

  /// The resource the handshake asks for, a path from `/` with any
  /// query (`/ws`, `/sip?tenant=7`), no space or fragment, or null for
  /// `/ws`. Refused with `SIPRAL_STATUS_INVALID_ARGUMENT` like a host
  /// that cannot go in the request, and when `stream_protocol` is not a
  /// WebSocket. ABI 1.2.
  external ffi.Pointer<ffi.Char> websocketResource;

  /// How many bytes of it.
  @ffi.Size()
  external int websocketResourceLen;

  /// A `SipralToggle`: whether the account is a PBX WebRTC line
  /// (Asterisk's `webrtc=yes`, a gateway in front of a WebRTC
  /// service). On, its calls offer and require DTLS-SRTP on
  /// `UDP/TLS/RTP/SAVPF` with ICE, `a=rtcp-mux-only` and the stream in
  /// a BUNDLE group, whatever `srtp` says, and a plain offer is refused
  /// with 488. Zero or off: as before. On in a build without
  /// `SIPRAL_FEATURE_DTLS_SRTP` is `SIPRAL_STATUS_NOT_SUPPORTED`.
  /// ABI 1.4.
  @ffi.Uint32()
  external int webrtc;

  /// Zero.
  @ffi.Uint32()
  external int reserved14;

  /// A `SipralToggle`: whether a `message-summary` NOTIFY no
  /// subscription asked for is taken, from the address the account
  /// registers with and addressed to it, for a PBX that ties the
  /// mailbox to the extension and notifies unasked. On, it is answered
  /// 200 and raised as `SIPRAL_EVENT_KIND_MESSAGES_WAITING` with the
  /// account's handle and no subscription. Zero or off: refused 481, as
  /// RFC 6665 §4.1.3 asks. ABI 1.10.
  @ffi.Uint32()
  external int unsolicitedMwi;

  /// Zero.
  @ffi.Uint32()
  external int reserved110;

  /// What tells apart the TLS client certificate the application
  /// presents for this account, or null for its default one, or none:
  /// text the application derives from the certificate the same way
  /// each time (a digest of its DER, a key store's alias), never the
  /// certificate. One line of UTF-8, compared exactly; the stack reads
  /// nothing else in it. A TLS connection presents one certificate,
  /// so accounts whose tags differ never share one: each tag is asked
  /// for apart in `sipral_transport_wanted_event_t::tls_client_tag`,
  /// and said back in `sipral_stream_opening_t`. Read only on TLS and
  /// WSS. ABI 1.12.
  external ffi.Pointer<ffi.Char> tlsClientTag;

  /// How many bytes of it.
  @ffi.Size()
  external int tlsClientTagLen;

  /// The longest, in seconds, a subscription of this account waits
  /// before trying again after failing: the wait starts under 30
  /// seconds and doubles with each failure in a row up to this, for
  /// a busy-lamp panel that wants its lamps back within minutes. Zero
  /// for RFC 5626 §4.5's 1800; under 30 is taken as 30. A
  /// `Retry-After` the notifier sends is still honoured above it.
  /// ABI 1.13.
  @ffi.Uint32()
  external int subscriptionRetryMaxSeconds;

  /// Zero.
  @ffi.Uint32()
  external int reserved113;

  /// The longest, in seconds, the account's registration waits before
  /// trying again after failing: the wait starts under 30 seconds and
  /// doubles with each failure in a row up to this, so that a phone is
  /// reachable again soon after a long outage of its registrar. Zero
  /// for RFC 5626 §4.5's 1800; under 30 is taken as 30. A
  /// `Retry-After` the registrar sends is still honoured above it.
  /// ABI 1.18.
  @ffi.Uint32()
  external int registrationRetryMaxSeconds;

  /// Zero.
  @ffi.Uint32()
  external int reserved118;
}

/// What a call is placed with.
///
/// Set `size` to `sizeof(sipral_call_config_t)` and zero the rest before filling it in.
final class SipralCallConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Who to call, as a URI. UTF-8, not NUL-terminated.
  external ffi.Pointer<ffi.Char> target;

  /// How many bytes of it.
  @ffi.Size()
  external int targetLen;

  /// The session description to offer, for a call whose audio the application runs.
  /// Exactly one of this and `media_address` is set.
  external ffi.Pointer<ffi.Uint8> sdp;

  /// How many bytes of it.
  @ffi.Size()
  external int sdpLen;

  /// Where to send the INVITE, as `host:port`, or null for where the account registers
  /// (the outbound proxy of a registered line).
  external ffi.Pointer<ffi.Char> destination;

  /// How many bytes of it.
  @ffi.Size()
  external int destinationLen;

  /// Nonzero keeps every branch a proxy forks the INVITE into. Zero keeps the first that
  /// answers and hangs up the rest.
  @ffi.Uint32()
  external int keepAllForks;

  /// Where this end receives media, as `host:port`, for a call whose audio this stack runs.
  ///
  /// Set, the offer is written from this stack's codec order and the call gets a media
  /// session the `sipral_media_*` entry points reach. Null: set `sdp` instead.
  external ffi.Pointer<ffi.Char> mediaAddress;

  /// How many bytes of it.
  @ffi.Size()
  external int mediaAddressLen;

  /// Header fields to put on the INVITE, in order, or null for none.
  ///
  /// Each is checked first: the name a token, the value one line, and not a field the
  /// stack writes itself (`docs/04-ua.md`; `User-Agent` too when
  /// `sipral_stack_config_t::user_agent` is set). A refusal is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` naming the element, and no call.
  external ffi.Pointer<SipralHeader> headers;

  /// How many elements `headers` has.
  @ffi.Size()
  external int headersLen;

  /// What this call does about SRTP, overriding `sipral_stack_config_t::srtp`: a
  /// `SipralSrtp`, or zero for the stack's setting. Any other value is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`. Read only with `media_address` set.
  @ffi.Uint32()
  external int srtp;

  /// Which transport the INVITE goes out on, read only with `destination`:
  /// SIPRAL_TRANSPORT_MAIN for zero, or a
  /// number sipral_stack_transport_bind
  /// has bound. Nonzero with `destination` null is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  @ffi.Uint32()
  external int transport;

  /// What this call offers and in what order, overriding `sipral_stack_config_t::codecs`:
  /// codec names separated by commas, as `sipral_codec_info_t::name` spells them, UTF-8,
  /// not NUL-terminated. Null for the stack's order.
  ///
  /// The rest of the stack's catalogue (frame length, events, multiplexing, SRTP) is kept.
  /// An unknown name, a repeated name or a stray comma is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  /// Applied only with `media_address` set, but the names are checked either way.
  external ffi.Pointer<ffi.Char> codecs;

  /// How many bytes of it.
  @ffi.Size()
  external int codecsLen;

  /// What this call does about ICE, overriding `sipral_stack_config_t::ice`: a `SipralIce`,
  /// or zero for the stack's setting. Any other value is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  /// Read only with `media_address` set.
  @ffi.Uint32()
  external int ice;

  /// Where this call's real-time text arrives (RFC 4103), as `host:port` of a second
  /// socket the application bound, not NUL-terminated; null for no text. Set, the
  /// description carries an `m=text` stream for T.140 with redundancy, carried by
  /// `sipral_media_send_text`, `sipral_media_poll_text` and `sipral_media_receive_text`.
  ///
  /// Read only with `media_address`. Not offered with SRTP, DTLS-SRTP or ICE: the text
  /// stream has no key or candidates of its own, and clear text beside encrypted audio is
  /// worse.
  external ffi.Pointer<ffi.Char> textAddress;

  /// How many bytes of it.
  @ffi.Size()
  external int textAddressLen;

  /// Whether this call asks for RTCP feedback: a `SipralToggle`. On offers RTP/AVPF
  /// (RFC 4585) with Generic NACKs and reduced-size RTCP (RFC 5506). Off by default,
  /// because a far end that knows only RTP/AVP refuses the profile. Read only with
  /// `media_address`. An offer on a feedback profile is answered on it regardless
  /// (RFC 4585 §4.1); the NACKs and reduced-size RTCP are agreed only when this is on.
  @ffi.Uint32()
  external int feedback;

  /// Nonzero to say this end is the focus of a conference (RFC 4579
  /// §3.3): `isfocus` goes on the Contact of every message this call
  /// sends from here on.
  @ffi.Uint32()
  external int focus;

  /// Nonzero to follow a 3xx to its `Contact` targets (RFC 3261 §8.1.3.4), most preferred
  /// first, as new INVITEs of the same call. Not followed: a target already tried, a 380, a
  /// 6xx, a forked call, past eight redirections. Zero (default) ends the call with
  /// `SIPRAL_EVENT_KIND_CALL_ENDED` carrying the 3xx status and readable `Contact` addresses.
  /// Added in ABI 1.2.
  @ffi.Uint32()
  external int followRedirects;

  /// Zero. Pads the struct to a multiple of its alignment, so a member a later version
  /// appends never lands in padding. The library reads nothing from it.
  @ffi.Uint32()
  external int reserved;

  /// Whether this call trickles its ICE candidates, overriding
  /// `sipral_stack_config_t::ice_trickle`: a `SipralIceTrickle`, or zero for the stack's
  /// setting. Any other value is `SIPRAL_STATUS_INVALID_ARGUMENT`. Read only with
  /// `media_address` set. Added in ABI 1.4.
  @ffi.Uint32()
  external int iceTrickle;

  /// Zero, as `reserved`.
  @ffi.Uint32()
  external int reserved14;

  /// The URI this call's `From` names, with the account's display name, in place of the
  /// account's address of record, UTF-8, not NUL-terminated; null for the account's own.
  /// For a line whose carrier reads the calling number from `From` alone: only `From`
  /// changes, the account still authenticates as itself, and a call signed under
  /// STIR/SHAKEN names the account's own `orig`. Under privacy `From` is anonymous anyway,
  /// and this is what `P-Asserted-Identity` asserts to a trusted peer. Not a URI is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`. Added in ABI 1.15.
  external ffi.Pointer<ffi.Char> caller;

  /// How many bytes of it.
  @ffi.Size()
  external int callerLen;

  /// This call's privacy (RFC 3323) in place of the account's
  /// (`sipral_account_config_t::privacy`): zero for the account's, `SIPRAL_PRIVACY_*` bits
  /// to place this call anonymously as an account with those bits does, or
  /// `SIPRAL_PRIVACY_NONE` alone to place it identified from an account that withholds its
  /// number. `SIPRAL_PRIVACY_NONE` beside another bit, or an unknown bit, is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`. Added in ABI 1.15.
  @ffi.Uint32()
  external int privacy;

  /// Zero, as `reserved`.
  @ffi.Uint32()
  external int reserved115;
}

/// One codec this build contains.
///
/// Set `size` to `sizeof(sipral_codec_info_t)` before the call.
final class SipralCodecInfo extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// A SipralCodec.
  @ffi.Uint32()
  external int codec;

  /// The RTP timestamp clock, in hertz, which is what goes on the
  /// `a=rtpmap` line.
  @ffi.Uint32()
  external int clockRate;

  /// The codec's own rate, which the samples crossing this ABI use. G.722's
  /// differs from its clock (RFC 3551 §4.5.2).
  @ffi.Uint32()
  external int sampleRate;

  /// The payload type RFC 3551 table 4 assigns it, when it has one.
  @ffi.Uint32()
  external int staticPayloadType;

  /// Whether it has one. Opus does not.
  @ffi.Uint32()
  external int hasStaticPayloadType;

  /// Zero. Pads to the alignment so later members start past this
  /// header's length. Written zero, never read.
  @ffi.Uint32()
  external int reserved;
}

/// One codec this call could have used, and what became of it.
///
/// Set `size` to `sizeof(sipral_codec_candidate_t)` before the call.
///
/// Recorded when the negotiation decided, never recomputed.
final class SipralCodecCandidate extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// A SipralCodec: the candidate itself.
  @ffi.Uint32()
  external int codec;

  /// A SipralCodecOutcome: what became of it.
  @ffi.Uint32()
  external int outcome;

  /// A SipralCodec: what beat it, when `outcome` is
  /// `SIPRAL_CODEC_OUTCOME_OUTRANKED`; `SIPRAL_CODEC_UNKNOWN` otherwise.
  @ffi.Uint32()
  external int outrankedBy;

  /// Zero. Pads to the alignment so later members start past this
  /// header's length. Written zero, never read.
  @ffi.Uint32()
  external int reserved;
}

/// One path a call's ICE agent tried — a candidate pair it checked, or a
/// relay it held — and what became of it, with its two addresses written
/// into the caller's own buffers.
///
/// The caller fills in `size`, the two pointers and the two capacities;
/// the library fills in the rest. Null with capacity zero skips an address.
/// Recorded as each outcome happened, since RFC 8445 §8.1.2 drops losing
/// pairs from the checklist on selection.
final class SipralPathCandidate extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// The pair's priority (RFC 8445 §6.1.2.3), as this end's role
  /// computes it; zero for a relay.
  @ffi.Uint64()
  external int priority;

  /// A SipralPathKind.
  @ffi.Uint32()
  external int kind;

  /// A SipralPathOutcome.
  @ffi.Uint32()
  external int outcome;

  /// For `SIPRAL_PATH_OUTCOME_REFUSED`, the STUN error code the far end
  /// answered with; for `SIPRAL_PATH_OUTCOME_RELAY_REFUSED` and
  /// `SIPRAL_PATH_OUTCOME_LOST`, the TURN server's, zero when it gave
  /// none. Zero otherwise.
  @ffi.Uint32()
  external int code;

  /// A SipralCandidateKind: what `local` is.
  @ffi.Uint32()
  external int localKind;

  /// A SipralCandidateKind: what `remote` is, when it is a
  /// candidate at all.
  @ffi.Uint32()
  external int remoteKind;

  /// Zero. Keeps the layout identical on 32- and 64-bit targets. Written
  /// zero, never read.
  @ffi.Uint32()
  external int reserved;

  /// Where to write the local address, `host:port` with a trailing NUL:
  /// for a pair, the candidate its checks left from; for a relay, the
  /// relayed address.
  external ffi.Pointer<ffi.Char> local;

  /// How much room `local` has. At least SIPRAL_ADDRESS_BYTES when
  /// it is not null.
  @ffi.Size()
  external int localCapacity;

  /// How many bytes of it were written, the NUL not counted. Zero for
  /// a relay that has no relayed address.
  @ffi.Size()
  external int localLen;

  /// Where to write the far address, `host:port` with a trailing NUL:
  /// for a pair, the far end's candidate; for a relay, the TURN
  /// server.
  external ffi.Pointer<ffi.Char> remote;

  /// How much room `remote` has. At least SIPRAL_ADDRESS_BYTES
  /// when it is not null.
  @ffi.Size()
  external int remoteCapacity;

  /// How many bytes of it were written, the NUL not counted.
  @ffi.Size()
  external int remoteLen;
}

/// What one call's media settled on, and what it is doing now.
///
/// Set `size` to `sizeof(sipral_media_info_t)` before the call.
final class SipralMediaInfo extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// A SipralCodec: what the two ends agreed on.
  @ffi.Uint32()
  external int codec;

  /// The payload type on the wire: the offer's number, not necessarily
  /// ours.
  @ffi.Uint32()
  external int payloadType;

  /// The RTP timestamp clock, in hertz.
  @ffi.Uint32()
  external int clockRate;

  /// The rate the samples crossing this ABI are at: the codec's, or the
  /// one sipral_media_set_app_rate chose.
  @ffi.Uint32()
  external int sampleRate;

  /// How long a frame is, in milliseconds.
  @ffi.Uint32()
  external int frameMs;

  /// Samples in one frame: exactly what sipral_media_playback fills and
  /// what sipral_media_capture wants, at `sample_rate`.
  @ffi.Size()
  external int frameSamples;

  /// A SipralDirection.
  @ffi.Uint32()
  external int direction;

  /// Whether this end is meant to be sending. Zero while it holds the far
  /// end, or while the far end has refused to receive.
  @ffi.Uint32()
  external int sending;

  /// Whether this end is meant to be receiving.
  @ffi.Uint32()
  external int receiving;

  /// Whether RFC 4733 named events were agreed.
  @ffi.Uint32()
  external int hasDtmf;

  /// The payload type they travel under, when they were.
  @ffi.Uint32()
  external int dtmfPayloadType;

  /// A SipralRtcp.
  @ffi.Uint32()
  external int rtcp;

  /// Whether the stream is keyed.
  @ffi.Uint32()
  external int secured;

  /// Whether a recording is running on this call.
  @ffi.Uint32()
  external int recording;

  /// How much audio it has taken.
  @ffi.Uint64()
  external int recordedMs;

  /// Whether the watchdog currently considers inbound audio stopped.
  @ffi.Uint32()
  external int stalled;

  /// Whether the call agreed a real-time text stream (RFC 4103), which
  /// `sipral_media_send_text` writes to.
  @ffi.Uint32()
  external int hasText;

  /// Whether the audio stream runs RTP/AVPF (RFC 4585): both ends named
  /// a feedback profile.
  @ffi.Uint32()
  external int feedback;

  /// Whether both ends agreed Generic NACKs (`a=rtcp-fb:* nack`), so
  /// that a gap in what arrives is asked for again.
  @ffi.Uint32()
  external int genericNack;

  /// Whether both ends agreed reduced-size RTCP (RFC 5506,
  /// `a=rtcp-rsize`).
  @ffi.Uint32()
  external int reducedSize;

  /// Zero. Pads to the alignment so later members start past this
  /// header's length. Written zero, never read.
  @ffi.Uint32()
  external int reserved;
}

/// What one call's media has cost, and what it is costing now.
///
/// Cheap enough to read at UI frame rate. The same struct arrives with
/// `SIPRAL_EVENT_KIND_MEDIA_STATISTICS` when the call ends. Delays are in
/// microseconds, since healthy jitter is below a millisecond.
///
/// Set `size` to `sizeof(sipral_stream_stats_t)` before the call.
final class SipralStreamStats extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// A SipralCodec: what the call settled on.
  @ffi.Uint32()
  external int codec;

  /// Whether a round-trip time is known. Zero until a report comes back,
  /// which may be never (RFC 3550 §6.2 delays the first one).
  @ffi.Uint32()
  external int hasRoundTrip;

  /// The round trip, from RTCP.
  @ffi.Uint64()
  external int roundTripUs;

  /// Packets this end has put on the wire.
  @ffi.Uint64()
  external int packetsSent;

  /// Payload octets in them, not counting headers.
  @ffi.Uint64()
  external int octetsSent;

  /// Packets taken in and held for playout.
  @ffi.Uint64()
  external int packetsReceived;

  /// Sequence numbers that came due with nothing in them.
  @ffi.Uint64()
  external int packetsLost;

  /// Packets that arrived behind the playout point.
  @ffi.Uint64()
  external int packetsLate;

  /// Packets thrown out of the window before they could be played.
  @ffi.Uint64()
  external int packetsOverflowed;

  /// Packets whose sequence number was already held.
  @ffi.Uint64()
  external int packetsDuplicated;

  /// Packets accepted after a higher sequence number had already arrived.
  @ffi.Uint64()
  external int packetsReordered;

  /// Frames dropped in a pause to bring the delay down.
  @ffi.Uint64()
  external int framesShrunk;

  /// Frames concealment invented in a pause to push the delay up.
  @ffi.Uint64()
  external int framesStretched;

  /// How far behind the newest packet the playout point is.
  @ffi.Uint64()
  external int delayUs;

  /// What the buffer is aiming at, from the arrival times it has seen.
  @ffi.Uint64()
  external int targetDelayUs;

  /// Interarrival jitter, the smoothed mean deviation of transit time
  /// (RFC 3550 §6.4.1).
  @ffi.Uint64()
  external int jitterUs;

  /// Frames concealed as a fraction of frames played, over about the last
  /// ten seconds.
  @ffi.Float()
  external double lossRate;

  /// 100 for a flawless call, 0 for an unusable one. Not a MOS.
  @ffi.Float()
  external double score;

  /// Whether the numbers say this call is in trouble now.
  @ffi.Uint32()
  external int suffering;

  /// How long since a packet last arrived. A live call sits at one frame.
  @ffi.Uint64()
  external int silentForMs;

  /// Whether an RFC 3611 VoIP Metrics report is available. Every `voip_*`
  /// member is meaningless while this is zero.
  @ffi.Uint32()
  external int hasVoipMetrics;

  /// RFC 3611 SS4.7.1's loss rate, as its own 256ths (multiply by
  /// 100 and divide by 256 for a percentage).
  @ffi.Uint32()
  external int voipLossRate256;

  /// RFC 3611 SS4.7.1's discard rate, as its own 256ths.
  @ffi.Uint32()
  external int voipDiscardRate256;

  /// RFC 3611 SS4.7.2's burst density, as its own 256ths.
  @ffi.Uint32()
  external int voipBurstDensity256;

  /// RFC 3611 SS4.7.2's mean burst duration.
  @ffi.Uint64()
  external int voipBurstDurationUs;

  /// RFC 3611 SS4.7.2's gap density, as its own 256ths.
  @ffi.Uint32()
  external int voipGapDensity256;

  /// RFC 3611 SS4.7.2's mean gap duration.
  @ffi.Uint64()
  external int voipGapDurationUs;

  /// RFC 3611 SS4.7.2's `Gmin`, the burst/gap threshold, fixed per stream.
  @ffi.Uint32()
  external int voipGmin;

  /// RFC 3611 SS4.7.3's end-system delay. Always zero: it needs the
  /// sending side's delay, which this end cannot see.
  @ffi.Uint64()
  external int voipEndSystemDelayUs;

  /// RFC 3611 SS4.7.7's nominal jitter buffer delay.
  @ffi.Uint64()
  external int voipJitterBufferNominalUs;

  /// RFC 3611 SS4.7.7's current maximum jitter buffer delay.
  @ffi.Uint64()
  external int voipJitterBufferMaximumUs;

  /// RFC 3611 SS4.7.7's absolute maximum jitter buffer delay.
  @ffi.Uint64()
  external int voipJitterBufferAbsMaxUs;

  /// Whether `voip_r_factor` is available: zero when ITU-T G.113 has no
  /// `Ie`/`Bpl` for the codec (RFC 3611 SS4.7.5's `127` sentinel).
  @ffi.Uint32()
  external int hasVoipRFactor;

  /// RFC 3611 SS4.7.5's R factor, `0..=100`.
  @ffi.Uint32()
  external int voipRFactor;

  /// Whether `voip_mos_lq_x10` is available, for the same reason as
  /// `has_voip_r_factor`.
  @ffi.Uint32()
  external int hasVoipMosLq;

  /// RFC 3611 SS4.7.5's estimated listening-quality MOS, in tenths
  /// (`14..=50`).
  @ffi.Uint32()
  external int voipMosLqX10;

  /// Whether `voip_mos_cq_x10` is available, for the same reason.
  @ffi.Uint32()
  external int hasVoipMosCq;

  /// RFC 3611 SS4.7.5's estimated conversational-quality MOS, in
  /// tenths.
  @ffi.Uint32()
  external int voipMosCqX10;

  /// Frames the jitter buffer had nothing for because it ran dry while
  /// the far end was still sending: the first of a run are concealed as
  /// a loss is, the rest are silence. Not lost packets
  /// (`packets_lost`), so the `voip_*` rates miss it (RFC 3611 SS4.7.1
  /// counts packets); `loss_rate`, `score` and `suffering` include it.
  @ffi.Uint64()
  external int framesUnderrun;

  /// Whether the stream runs RTP/AVPF (RFC 4585). The counts below stay
  /// zero otherwise.
  @ffi.Uint32()
  external int feedback;

  /// The `trr-int` both ends agreed: the least time between two
  /// regular reports, in milliseconds. Zero for none.
  @ffi.Uint32()
  external int trrIntervalMs;

  /// Generic NACKs this end sent, each asking for one or more packets.
  @ffi.Uint64()
  external int nacksSent;

  /// The packets those NACKs asked for.
  @ffi.Uint64()
  external int packetsNacked;

  /// Generic NACKs the far end sent.
  @ffi.Uint64()
  external int nacksReceived;

  /// The packets those asked this end for.
  @ffi.Uint64()
  external int packetsAskedFor;

  /// Early RTCP packets this end sent.
  @ffi.Uint64()
  external int earlyPackets;

  /// Reduced-size RTCP packets this end sent (RFC 5506).
  @ffi.Uint64()
  external int reducedSizePackets;

  /// Feedback held back for lack of RTCP bandwidth.
  @ffi.Uint64()
  external int feedbackSuppressed;

  /// Whether the far end has reported on what this end sends it (RFC
  /// 3550 SS6.4.1): zero until its first report, and always with a far
  /// end that sends no RTCP. Every `far_*` member is meaningless while
  /// this is zero. ABI 1.18, as they are.
  @ffi.Uint32()
  external int hasFarReport;

  /// The share of this end's packets the far end lost over the interval
  /// of its last report, as the report's own 256ths (multiply by 100
  /// and divide by 256 for a percentage).
  @ffi.Uint32()
  external int farLossRate256;

  /// The packets of this end's the far end has lost since it began to
  /// hear it. Zero where it counted more duplicates than losses.
  @ffi.Uint64()
  external int farPacketsLost;

  /// The interarrival jitter the far end measures.
  @ffi.Uint64()
  external int farJitterUs;

  /// How long ago that report arrived. One comes about every five
  /// seconds, so an older one says the far end's reports have stopped.
  @ffi.Uint64()
  external int farReportAgeMs;
}

/// One datagram on its way out, written into the caller's own buffers.
///
/// The caller fills in `size`, the two pointers and the two capacities; the
/// library fills in the two lengths and the bytes. A `len` of zero means
/// nothing to send (held, or silence suppression). Both buffers are checked
/// before anything is produced.
final class SipralMediaPacket extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Where to write the packet. At least SIPRAL_MEDIA_PACKET_BYTES.
  external ffi.Pointer<ffi.Uint8> data;

  /// How much room `data` has.
  @ffi.Size()
  external int capacity;

  /// How much was written. Zero means there was nothing to send.
  @ffi.Size()
  external int len;

  /// Where to write the destination, as `host:port` with a trailing NUL. Null
  /// with a capacity of zero for a caller that does not want it.
  external ffi.Pointer<ffi.Char> destination;

  /// How much room `destination` has. At least SIPRAL_ADDRESS_BYTES when
  /// it is not null.
  @ffi.Size()
  external int destinationCapacity;

  /// How many bytes of it were written, the NUL not counted.
  @ffi.Size()
  external int destinationLen;

  /// What to send it over, as a `SipralTransport`. `SIPRAL_TRANSPORT_UDP`
  /// is a datagram from the media socket. With a TURN server over TCP or
  /// TLS (`turn_transport`), relayed traffic says so, `destination` is the
  /// server, and the bytes go in order on that connection, never as a
  /// datagram.
  @ffi.Uint32()
  external int protocol;

  /// Zero. Pads to the alignment so later members start past this
  /// header's length. Set zero on input; written zero, never read.
  @ffi.Uint32()
  external int reserved;
}

/// What SipralProcessorCallback is handed for one call: an ordinary
/// frame to process, or a request to forget what has been learned.
///
/// Library-owned, passed as a `const` pointer. Read `size` first; read
/// nothing after the callback returns, since the buffers are borrowed.
final class SipralProcessorFrame extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// 0 for an ordinary frame; 1 to forget learned state (device or codec
  /// change). When 1, all three buffers are null and lengths zero.
  @ffi.Uint32()
  external int reset;

  /// The frame just captured from the microphone. Null on reset.
  external ffi.Pointer<ffi.Int16> nearEnd;

  /// Samples in `near_end`; always equal to `far_end_len` and `out_len`.
  /// 0 on reset.
  @ffi.Size()
  external int nearEndLen;

  /// The far-end audio played over the same span as `near_end`. Null on
  /// reset.
  external ffi.Pointer<ffi.Int16> farEnd;

  /// Samples in `far_end`. 0 on reset.
  @ffi.Size()
  external int farEndLen;

  /// Where the callback writes the replacement for `near_end`; every
  /// sample must be written. Null on reset.
  external ffi.Pointer<ffi.Int16> out;

  /// Samples `out` holds, all of which must be written. 0 on reset.
  @ffi.Size()
  external int outLen;
}

/// One message on its way out, written into the caller's own buffers.
///
/// The caller fills `size`, the three pointers and the three capacities; the library fills
/// the rest. A `len` of zero means nothing to send, which ends the draining loop. Address
/// buffers are checked before a message is taken. A payload buffer too small leaves the
/// message queued and offered again: a committed message is never dropped.
final class SipralTransmit extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Which transport to write to: SIPRAL_TRANSPORT_MAIN, or a number
  /// sipral_stack_transport_bind bound for the owning account or call.
  @ffi.Uint32()
  external int transport;

  /// What that transport speaks, as a `SipralTransport`. Per message, since §18.1.1
  /// can move a request onto a stream. Zero for a protocol with no ABI number.
  @ffi.Uint32()
  external int protocol;

  /// Where to write the message. Nothing is written unless all of it fits.
  external ffi.Pointer<ffi.Uint8> data;

  /// How much room `data` has.
  @ffi.Size()
  external int capacity;

  /// How much was written, or after `SIPRAL_STATUS_BUFFER_TOO_SMALL`, how much is needed.
  @ffi.Size()
  external int len;

  /// Where to write the destination, `host:port` with a trailing NUL. Null with capacity zero
  /// for a connected socket.
  external ffi.Pointer<ffi.Char> destination;

  /// Room in `destination`: at least SIPRAL_ADDRESS_BYTES when not null.
  @ffi.Size()
  external int destinationCapacity;

  /// How many bytes of it were written, the NUL not counted.
  @ffi.Size()
  external int destinationLen;

  /// Where to write the address to send *from*, in the same shape. RFC 3581 §4: a response
  /// leaves from the address its request arrived on, which a wildcard listener cannot tell.
  /// `source_len` zero means the transport's own address.
  external ffi.Pointer<ffi.Char> source;

  /// Room in `source`: at least SIPRAL_ADDRESS_BYTES when not null.
  @ffi.Size()
  external int sourceCapacity;

  /// How many bytes of it were written, the NUL not counted.
  @ffi.Size()
  external int sourceLen;
}

/// A failed transport and why, for sipral_stack_transport_failed_with. All caller-filled;
/// `detail` is the platform's own optional sentence, passed through unparsed.
final class SipralTransportFailure extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Which transport: SIPRAL_TRANSPORT_MAIN or a bound number.
  @ffi.Uint32()
  external int transport;

  /// A SipralTransportError.
  @ffi.Uint32()
  external int error;

  /// A SipralTlsFailure; `SIPRAL_TLS_FAILURE_NONE` unless TLS refused.
  @ffi.Uint32()
  external int tls;

  /// The platform's words, not NUL-terminated. Null with length zero for none.
  external ffi.Pointer<ffi.Char> detail;

  /// How many bytes of it; at most SIPRAL_TRANSPORT_DETAIL_BYTES.
  @ffi.Size()
  external int detailLen;
}

/// A connection being opened, and what it is checked against, for
/// sipral_stack_stream_opening (ABI 1.11). All caller-filled; the texts are read during
/// the call.
///
/// `server_name`, `tls_pin_sha256` and `tls_client_tag` are those a
/// `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` named for it, as it named them; the name a connection
/// is checked against in their place, a binding's own setting, does not go here.
final class SipralStreamOpening extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// The number it will be bound as with sipral_stack_transport_bind.
  @ffi.Uint32()
  external int transport;

  /// What it speaks, as a `SipralTransport`: TCP, TLS, WS or WSS.
  @ffi.Uint32()
  external int protocol;

  /// Its far end, `host:port`, the `remote` it will be bound with. Not NUL-terminated.
  external ffi.Pointer<ffi.Char> destination;

  /// How many bytes of it.
  @ffi.Size()
  external int destinationLen;

  /// The name the server's certificate was or will be checked against. Length zero for the
  /// address, and on a protocol without TLS. Not NUL-terminated.
  external ffi.Pointer<ffi.Char> serverName;

  /// How many bytes of it.
  @ffi.Size()
  external int serverNameLen;

  /// The fingerprint of the one certificate trusted, in any form
  /// `sipral_account_config_t::tls_pin_sha256` takes. Length zero for none, and on a
  /// protocol without TLS. Not NUL-terminated.
  external ffi.Pointer<ffi.Char> tlsPinSha256;

  /// How many bytes of it.
  @ffi.Size()
  external int tlsPinSha256Len;

  /// The tag of the client certificate it presents, as
  /// `sipral_account_config_t::tls_client_tag` gave it; length zero for the default
  /// certificate, or none, and on a protocol without TLS; a caller whose struct ends
  /// before it, as one printed at 1.11 does, presents the default one. Not
  /// NUL-terminated (ABI 1.12).
  external ffi.Pointer<ffi.Char> tlsClientTag;

  /// How many bytes of it.
  @ffi.Size()
  external int tlsClientTagLen;
}

/// What a SipralEventKind.registrationChanged carries.
final class SipralRegistrationEvent extends ffi.Struct {
  /// A SipralRegistrationState.
  @ffi.Uint32()
  external int state;

  /// A SipralRegistrationFailure, zero when nothing failed.
  @ffi.Uint32()
  external int failure;

  /// The status the registrar answered with, or zero when none arrived.
  @ffi.Uint32()
  external int statusCode;

  /// The binding's granted lifetime, zero unless it is live.
  @ffi.Uint64()
  external int expiresMs;

  /// How long until the refresh, zero unless one is scheduled.
  @ffi.Uint64()
  external int refreshInMs;

  /// How long until the next attempt; meaningful only while retrying.
  @ffi.Uint64()
  external int retryInMs;
}

/// What every call event carries. Members that do not apply are zero,
/// and zero always means absent.
final class SipralCallEvent extends ffi.Struct {
  /// A SipralCallState.
  @ffi.Uint32()
  external int state;

  /// A SipralCallEndReason, zero while the call is alive.
  @ffi.Uint32()
  external int endReason;

  /// The status a response carried, or zero.
  @ffi.Uint32()
  external int statusCode;

  /// The other call this event is also about: the sibling of a fork, or the
  /// call that was replaced. SIPRAL_HANDLE_NONE otherwise.
  @ffi.Uint64()
  external int other;

  /// Whether this end has asked the far end to stop sending.
  @ffi.Uint32()
  external int heldHere;

  /// Whether the far end has asked this one to.
  @ffi.Uint32()
  external int heldThere;

  /// What this end is describing, and how long it is.
  external ffi.Pointer<ffi.Uint8> localSdp;

  /// How many bytes of it.
  @ffi.Size()
  external int localSdpLen;

  /// And what the far end is.
  external ffi.Pointer<ffi.Uint8> remoteSdp;

  /// How many bytes of it.
  @ffi.Size()
  external int remoteSdpLen;

  /// When a refused session change goes out again by itself, zero when it is
  /// not going to.
  @ffi.Uint64()
  external int retryInMs;

  /// The creating request's `From` URI, as written, without brackets or
  /// header parameters. Null and zero when unavailable.
  external ffi.Pointer<ffi.Uint8> fromUri;

  /// How many bytes of it.
  @ffi.Size()
  external int fromUriLen;

  /// That `From`'s display name, quotes and backslash escapes resolved
  /// (RFC 3261 §25.1). Null and zero when the header named none.
  external ffi.Pointer<ffi.Uint8> fromDisplay;

  /// How many bytes of it.
  @ffi.Size()
  external int fromDisplayLen;

  /// The `To` URI of the request that created this call, as written in
  /// the header.
  external ffi.Pointer<ffi.Uint8> toUri;

  /// How many bytes of it.
  @ffi.Size()
  external int toUriLen;

  /// The `Call-ID` of the request that created this call.
  external ffi.Pointer<ffi.Uint8> callId;

  /// How many bytes of it.
  @ffi.Size()
  external int callIdLen;

  /// The digit an INFO this end sent named, for
  /// SipralEventKind.dtmfSent. Zero for every other kind.
  @ffi.Uint32()
  external int digit;

  /// For SipralEventKind.callEnded: the SIP cause in the far end's
  /// `Reason` (RFC 3326). 200 on a CANCEL means answered elsewhere.
  @ffi.Uint32()
  external int causeSip;

  /// The Q.850 cause from `Reason` (16 normal, 17 busy), or zero.
  @ffi.Uint32()
  external int causeQ850;

  /// The `text` of the first `Reason` value, unquoted. Null and zero
  /// when there was none.
  external ffi.Pointer<ffi.Uint8> causeText;

  /// How many bytes of it.
  @ffi.Size()
  external int causeTextLen;

  /// Whether an incoming INVITE came from a `trusted_peers` peer. If not,
  /// the asserted identity and `verstat` are empty (RFC 3325 §8).
  @ffi.Uint32()
  external int identityTrusted;

  /// The first `P-Asserted-Identity`, else a `Remote-Party-ID`, as
  /// written. Null and zero when none.
  external ffi.Pointer<ffi.Uint8> assertedUri;

  /// How many bytes of it.
  @ffi.Size()
  external int assertedUriLen;

  /// That identity's display name. Null and zero when it named none.
  external ffi.Pointer<ffi.Uint8> assertedDisplay;

  /// How many bytes of it.
  @ffi.Size()
  external int assertedDisplayLen;

  /// A SipralVerstat: what the
  /// network concluded about the caller's number.
  @ffi.Uint32()
  external int verstat;

  /// The `SIPRAL_PRIVACY_*` bits the caller's `Privacy` asked for.
  @ffi.Uint32()
  external int privacy;

  /// The top-most `Diversion` (RFC 5806), as written. Null and zero
  /// when none.
  external ffi.Pointer<ffi.Uint8> divertedFrom;

  /// How many bytes of it.
  @ffi.Size()
  external int divertedFromLen;

  /// Why: its `reason`. Null and zero when none.
  external ffi.Pointer<ffi.Uint8> diversionReason;

  /// How many bytes of it.
  @ffi.Size()
  external int diversionReasonLen;

  /// How many `Diversion` values the INVITE carried.
  @ffi.Uint32()
  external int diversionCount;

  /// How many `History-Info` entries it carried.
  @ffi.Uint32()
  external int historyCount;

  /// A SipralAnswerMode: the
  /// INVITE's `Answer-Mode` (RFC 5373).
  @ffi.Uint32()
  external int answerMode;

  /// Whether that field said `;require`: the caller would rather the
  /// call be refused, with a 403, than answered any other way.
  @ffi.Uint32()
  external int answerModeRequired;

  /// The same for `Priv-Answer-Mode`, which RFC 5373 §4.2 holds to a
  /// stricter policy.
  @ffi.Uint32()
  external int privAnswerMode;

  /// Whether that field said `;require`.
  @ffi.Uint32()
  external int privAnswerModeRequired;

  /// Whether the call asked to be auto-answered after `answer_after_ms`
  /// (`Answer-Mode: Auto`, `answer-after`, `info=alert-autoanswer`).
  @ffi.Uint32()
  external int hasAnswerAfter;

  /// After how long, when `has_answer_after` is set.
  @ffi.Uint64()
  external int answerAfterMs;

  /// A SipralRingSource: whether
  /// the ring says the caller is internal or external.
  @ffi.Uint32()
  external int ringSource;

  /// The first `Alert-Info` URI, without the angle brackets. Null and
  /// zero when none. `sipral_call_identity_text` reads the rest.
  external ffi.Pointer<ffi.Uint8> alertInfo;

  /// How many bytes of it.
  @ffi.Size()
  external int alertInfoLen;

  /// A SipralVerificationOutcome: this stack's own verdict (RFC 8224
  /// §6.2), unlike the network's `verstat`. Zero when not verified.
  @ffi.Uint32()
  external int verification;

  /// A SipralAttestation: the
  /// level a valid SHAKEN PASSporT claimed.
  @ffi.Uint32()
  external int attestation;

  /// A SipralVerificationFailure: why the verdict did not hold.
  @ffi.Uint32()
  external int verificationFailure;
}

/// What a transfer event carries.
final class SipralTransferEvent extends ffi.Struct {
  /// What the far end's own call is doing, or zero.
  @ffi.Uint32()
  external int statusCode;

  /// Whether the request named a dialog to replace, which is what makes a
  /// transfer attended rather than blind.
  @ffi.Uint32()
  external int attended;

  /// Who to call, as UTF-8. Not NUL-terminated.
  external ffi.Pointer<ffi.Char> target;

  /// How many bytes of it.
  @ffi.Size()
  external int targetLen;
}

/// What a media event carries. Members that do not apply are zero or null.
final class SipralMediaEvent extends ffi.Struct {
  /// A SipralCodec: what the negotiation
  /// settled on, zero where the event is not about a codec.
  @ffi.Uint32()
  external int codec;

  /// A SipralDirection: which way audio
  /// may flow, as seen from here.
  @ffi.Uint32()
  external int direction;

  /// How long the stream has been silent, for a stall and for its recovery.
  @ffi.Uint64()
  external int silentForMs;

  /// How much audio reached the file, for a recording that stopped by
  /// itself.
  @ffi.Uint64()
  external int recordedMs;

  /// A SipralMediaFault, zero when
  /// nothing failed.
  @ffi.Uint32()
  external int fault;

  /// The sentence behind `fault`, as UTF-8. Not NUL-terminated, and null
  /// when nothing failed.
  external ffi.Pointer<ffi.Char> reason;

  /// How many bytes of it.
  @ffi.Size()
  external int reasonLen;

  /// What the stream cost, for the kind that carries it, and null for every
  /// other. It belongs to the library and lives as long as the callback.
  external ffi.Pointer<SipralStreamStats> statistics;

  /// The key the far end pressed, as its character, and zero for an event
  /// no keypad has a key for.
  @ffi.Uint32()
  external int digit;

  /// The RFC 4733 event code behind `digit`. Codes at and above sixteen are
  /// real events that are not keys.
  @ffi.Uint32()
  external int eventCode;

  /// How long the key was held. Zero for no duration or `Duration=0`.
  @ffi.Uint64()
  external int heldMs;

  /// A SipralSrtpSuite, for SipralEventKind.mediaSecured and the
  /// encryption report.
  @ffi.Uint32()
  external int suite;

  /// A SipralDigitSource: which of the two ways this stack accepts a
  /// digit reported this one, for SipralEventKind.digitReceived.
  @ffi.Uint32()
  external int source;

  /// Whether the RFC 6035 PUBLISH left this end, for
  /// SipralEventKind.qualityReportSent.
  @ffi.Uint32()
  external int qualityReportSent;

  /// A SipralKeyExchange, on the start, change and secure kinds.
  @ffi.Uint32()
  external int keyExchange;

  /// Whether the stream is encrypted now; zero until a DTLS-SRTP
  /// handshake ends.
  @ffi.Uint32()
  external int encrypted;

  /// Whether DTLS-SRTP checked the far end's certificate against the
  /// fingerprint. Never for SDES.
  @ffi.Uint32()
  external int authenticated;
}

/// What a SipralEventKind.recovery carries.
final class SipralRecoveryEvent extends ffi.Struct {
  /// A SipralRecoveryOutcome.
  @ffi.Uint32()
  external int state;

  /// A SipralRecoveryRung: the last rung tried. Zero unless `state`
  /// is SipralRecoveryOutcome.gaveUp.
  @ffi.Uint32()
  external int rung;

  /// A SipralRecoveryFailure. Zero unless `state` is
  /// SipralRecoveryOutcome.gaveUp.
  @ffi.Uint32()
  external int reason;

  /// Bindings the ladder never proved. Meaningful only when `state` is
  /// SipralRecoveryOutcome.gaveUp.
  @ffi.Uint32()
  external int unverified;
}

/// What a SipralEventKind.transportWanted carries: a request RFC
/// 3261 §18.1.1 kept off a datagram, with no stream open for it, or an
/// account's own connection, both sizes zero.
///
/// A TLS or WSS connection is checked against one identity, the server's
/// name and pin below and, from ABI 1.12, the client certificate it
/// presents, and carries the accounts of that identity alone
/// once `sipral_stack_stream_opening` says so (ABI 1.11): one event is
/// raised for each identity waiting for a connection there, the same one
/// possibly again, and one connection is opened for each that has none
/// open or opening.
final class SipralTransportWantedEvent extends ffi.Struct {
  /// What to open, as a SipralTransport; zero for an unknown one.
  @ffi.Uint32()
  external int protocol;

  /// Where to, as `host:port`. Not NUL-terminated.
  external ffi.Pointer<ffi.Char> destination;

  /// How many bytes of it.
  @ffi.Size()
  external int destinationLen;

  /// The request's size in bytes, as it would go on the wire.
  @ffi.Size()
  external int requestBytes;

  /// The largest size that fits a datagram: path MTU less the §18.1.1
  /// headroom, or 1300 when the MTU is unknown.
  @ffi.Uint32()
  external int limitBytes;

  /// The name the server's certificate must carry, lowercase: the host
  /// of the account's `server_uri` when that is a name (RFC 5922 §7.3),
  /// the SIP domain and not the host SRV turned it into. Empty checks
  /// the address `destination` names, and is all a protocol without
  /// TLS has. Not NUL-terminated (ABI 1.11).
  external ffi.Pointer<ffi.Char> serverName;

  /// How many bytes of it.
  @ffi.Size()
  external int serverNameLen;

  /// The SHA-256 fingerprint of the one certificate trusted, as
  /// `openssl x509 -fingerprint` writes it, upper case with colons;
  /// empty for none, the platform's checks then apply. Not
  /// NUL-terminated (ABI 1.11).
  external ffi.Pointer<ffi.Char> tlsPinSha256;

  /// How many bytes of it.
  @ffi.Size()
  external int tlsPinSha256Len;

  /// The tag of the client certificate to present, as
  /// `sipral_account_config_t::tls_client_tag` gave it for the
  /// accounts the connection is for; empty for the application's
  /// default certificate, or none, and on a protocol without TLS. Not
  /// NUL-terminated (ABI 1.12).
  external ffi.Pointer<ffi.Char> tlsClientTag;

  /// How many bytes of it.
  @ffi.Size()
  external int tlsClientTagLen;
}

/// What a SipralEventKind.subscriptionChanged and a
/// SipralEventKind.notified carry.
final class SipralSubscriptionEvent extends ffi.Struct {
  /// Which subscription, minted by `sipral_account_subscribe` or by this
  /// ABI for a fork sibling.
  @ffi.Uint64()
  external int subscription;

  /// A SipralSubscriptionState.
  @ffi.Uint32()
  external int state;

  /// A SipralSubscriptionEnd:
  /// why it is not live. Zero while it is.
  @ffi.Uint32()
  external int reason;

  /// The SIP status a response gave for it, when one did. Zero
  /// otherwise.
  @ffi.Uint32()
  external int statusCode;

  /// Whether the notification carried readable dialog state. Zero on
  /// every kind but SipralEventKind.notified.
  @ffi.Uint32()
  external int hasDialogInfo;

  /// What the notifier granted, in milliseconds. Zero until one has.
  @ffi.Uint64()
  external int expiresMs;

  /// How long until this stack refreshes it, in milliseconds.
  @ffi.Uint64()
  external int refreshInMs;

  /// How long until the next attempt, in milliseconds, when the state
  /// is `SIPRAL_SUBSCRIPTION_STATE_RETRYING`. Zero otherwise.
  @ffi.Uint64()
  external int retryInMs;

  /// The subscription this one forked from (RFC 6665 §4.1.4), or
  /// `SIPRAL_HANDLE_NONE`. A sibling is a full subscription (RFC 4235
  /// §3.9: one per device).
  @ffi.Uint64()
  external int forkedFrom;
}

/// What a SipralEventKind.callAnnounced and a
/// SipralEventKind.announcedCallMissing carry.
final class SipralAnnounceEvent extends ffi.Struct {
  /// Which announcement, minted by `sipral_account_announce`. Stale once
  /// either of these two events has been raised about it.
  @ffi.Uint64()
  external int announcement;

  /// How long the call was waited for, in milliseconds. Meaningful only
  /// on SipralEventKind.announcedCallMissing.
  @ffi.Uint64()
  external int waitedMs;
}

/// What a SipralEventKind.resolveNeeded carries: the name a dialog's
/// next hop is written as, and the handle an answer takes.
final class SipralResolveEvent extends ffi.Struct {
  /// The handle
  /// sipral_stack_resolved
  /// takes; stale once the dialog ends.
  @ffi.Uint64()
  external int dialog;

  /// The host as the URI spells it; IPv6 literals keep brackets (RFC
  /// 3261 §19.1.1). Not NUL-terminated.
  external ffi.Pointer<ffi.Char> host;

  /// How many bytes of it.
  @ffi.Size()
  external int hostLen;

  /// The URI's port, or zero for none. Zero is not 5060: an SRV answer
  /// carries its own port (RFC 3263 §4.2).
  @ffi.Uint32()
  external int port;

  /// The transport named, as a SipralTransport, or zero, leaving
  /// §4.1's NAPTR step to the caller.
  @ffi.Uint32()
  external int protocol;
}

/// What the three message kinds carry; inapplicable members are zero.
/// `content_type` and `body` point into `sipral_event_t::message`.
final class SipralMessageEvent extends ffi.Struct {
  /// SipralEventKind.messageSent: which send; stale after this.
  @ffi.Uint64()
  external int message;

  /// SipralEventKind.messagesWaiting: which subscription reported
  /// it, or SIPRAL_HANDLE_NONE for a server that reported it unasked
  /// to an account with `unsolicited_mwi` on, the event's `account`
  /// naming it (ABI 1.10). SIPRAL_HANDLE_NONE on the other kinds.
  @ffi.Uint64()
  external int subscription;

  /// SipralEventKind.messageSent: the final status. Zero on the
  /// other two kinds.
  @ffi.Uint32()
  external int statusCode;

  /// SipralEventKind.messageReceived: the body's `Content-Type`, as
  /// written. Null on the other kinds and for an empty MESSAGE.
  external ffi.Pointer<ffi.Char> contentType;

  /// How many bytes of it.
  @ffi.Size()
  external int contentTypeLen;

  /// SipralEventKind.messageReceived: the body. Null the same as
  /// `content_type`.
  external ffi.Pointer<ffi.Uint8> body;

  /// How many bytes of it.
  @ffi.Size()
  external int bodyLen;

  /// SipralEventKind.messagesWaiting: RFC 3842 §3.5's status
  /// line, 1 for `yes` and 0 for `no`.
  @ffi.Uint32()
  external int waiting;

  /// SipralEventKind.messagesWaiting: new `voice-message` messages
  /// (RFC 3458 §6.2). Zero when the body had no such line.
  @ffi.Uint32()
  external int newMessages;

  /// The same, old.
  @ffi.Uint32()
  external int oldMessages;

  /// New messages flagged urgent.
  @ffi.Uint32()
  external int urgentNewMessages;

  /// Old messages flagged urgent.
  @ffi.Uint32()
  external int urgentOldMessages;

  /// SipralEventKind.messagesWaiting: `Message-Account`, when sent
  /// (RFC 3842 §3.5). Null otherwise.
  external ffi.Pointer<ffi.Char> messageAccount;

  /// How many bytes of it.
  @ffi.Size()
  external int messageAccountLen;
}

/// What a SipralEventKind.natMapping carries.
/// The addresses are `host:port`, not NUL-terminated, valid only during the callback.
final class SipralNatEvent extends ffi.Struct {
  /// A SipralNatMapping.
  @ffi.Uint32()
  external int mapping;

  /// Nonzero for a signalling socket, zero for a media socket.
  @ffi.Uint32()
  external int signalling;

  /// The transport, when `signalling` is nonzero; zero otherwise.
  @ffi.Uint32()
  external int transport;

  /// How many accounts' `Contact` moved to `public`; bound ones have registered it already.
  @ffi.Uint32()
  external int accounts;

  /// The socket, as the application named it.
  external ffi.Pointer<ffi.Char> local;

  /// How many bytes of it.
  @ffi.Size()
  external int localLen;

  /// The public address. Empty for `SIPRAL_NAT_MAPPING_UNANSWERED`.
  external ffi.Pointer<ffi.Char> mapped;

  /// How many bytes of it.
  @ffi.Size()
  external int mappedLen;

  /// The old address, for `SIPRAL_NAT_MAPPING_MOVED`. Empty otherwise.
  external ffi.Pointer<ffi.Char> previous;

  /// How many bytes of it.
  @ffi.Size()
  external int previousLen;
}

/// What a SipralEventKind.natRelay carries.
/// Text is not NUL-terminated, valid only during the callback, and holds no credential.
final class SipralNatRelayEvent extends ffi.Struct {
  /// A SipralNatRelay.
  @ffi.Uint32()
  external int outcome;

  /// For `SIPRAL_NAT_RELAY_FAILED`, the STUN error code (401 bad credential, 486 quota, 508
  /// no capacity), or zero when there was no usable answer. Zero for `ALLOCATED`.
  @ffi.Uint32()
  external int code;

  /// The media socket, as `sipral_stack_nat_map` named it.
  external ffi.Pointer<ffi.Char> local;

  /// How many bytes of it.
  @ffi.Size()
  external int localLen;

  /// The relayed `host:port`. Empty for `SIPRAL_NAT_RELAY_FAILED`.
  external ffi.Pointer<ffi.Char> relayed;

  /// How many bytes of it.
  @ffi.Size()
  external int relayedLen;

  /// Where the server saw the socket from, when it said. Empty otherwise.
  external ffi.Pointer<ffi.Char> mapped;

  /// How many bytes of it.
  @ffi.Size()
  external int mappedLen;

  /// Why there is no relay, in English. Empty for `SIPRAL_NAT_RELAY_ALLOCATED`.
  external ffi.Pointer<ffi.Char> reason;

  /// How many bytes of it.
  @ffi.Size()
  external int reasonLen;
}

/// What a SipralEventKind.referral carries: a REFER outside any
/// dialog, or the word that one lapsed.
final class SipralReferralEvent extends ffi.Struct {
  /// Zero while the referral waits. On the lapse event, the status the
  /// stack answered (408), and every other member is zero or null.
  @ffi.Uint32()
  external int statusCode;

  /// Whether `Refer-To` named a dialog to replace (RFC 3891): an
  /// attended transfer.
  @ffi.Uint32()
  external int attended;

  /// Who to call, as UTF-8. Not NUL-terminated.
  external ffi.Pointer<ffi.Char> target;

  /// How many bytes of it.
  @ffi.Size()
  external int targetLen;

  /// Its `Referred-By` (RFC 3892), UTF-8, unverified. Null when absent or
  /// repeated (§2.1). Not NUL-terminated.
  external ffi.Pointer<ffi.Char> referredBy;

  /// How many bytes of it.
  @ffi.Size()
  external int referredByLen;
}

/// What a SipralEventKind.turnStream carries.
/// Addresses are not NUL-terminated, valid only during the callback.
final class SipralTurnStreamEvent extends ffi.Struct {
  /// A SipralTurnStream.
  @ffi.Uint32()
  external int state;

  /// `SIPRAL_TRANSPORT_TCP` or `SIPRAL_TRANSPORT_TLS`, as `turn_transport` named.
  @ffi.Uint32()
  external int protocol;

  /// The media socket; the connection's name in the calls that take one.
  external ffi.Pointer<ffi.Char> local;

  /// How many bytes of it.
  @ffi.Size()
  external int localLen;

  /// The TURN server, `host:port`, as `turn_server` named it.
  external ffi.Pointer<ffi.Char> server;

  /// How many bytes of it.
  @ffi.Size()
  external int serverLen;
}

/// What `SIPRAL_EVENT_KIND_AUDIO_DEVICES_CHANGED` carries.
final class SipralAudioEvent extends ffi.Struct {
  /// A `SipralAudioChange`.
  @ffi.Uint32()
  external int change;

  /// A `SipralAudioOrigin`.
  @ffi.Uint32()
  external int origin;

  /// A `SipralAudioRole`, for a change about one role; zero otherwise.
  @ffi.Uint32()
  external int role;

  /// A `SipralAudioDirection`, for `SIPRAL_AUDIO_CHANGE_DEFAULT_CHANGED`;
  /// zero otherwise.
  @ffi.Uint32()
  external int direction;

  /// The device the change is about, or zero.
  @ffi.Uint32()
  external int device;
}

/// What a SipralEventKind.stunServer carries.
/// Addresses are not NUL-terminated, valid only during the callback.
final class SipralStunServerEvent extends ffi.Struct {
  /// A SipralStunServerState.
  @ffi.Uint32()
  external int state;

  /// The server in use now (`CHANGED`) or the last that failed (`ALL_FAILED`).
  external ffi.Pointer<ffi.Char> server;

  /// How many bytes of it.
  @ffi.Size()
  external int serverLen;

  /// For `CHANGED`, the previous server. Empty otherwise.
  external ffi.Pointer<ffi.Char> previous;

  /// How many bytes of it.
  @ffi.Size()
  external int previousLen;
}

/// What a SipralEventKind.callerVerification carries: one half of
/// the verification of who is calling (RFC 8224 §6.2).
final class SipralVerificationEvent extends ffi.Struct {
  /// A SipralVerificationStage:
  /// the certificate is wanted, or the verdict is in.
  @ffi.Uint32()
  external int stage;

  /// A SipralVerificationOutcome,
  /// for a verdict.
  @ffi.Uint32()
  external int outcome;

  /// A SipralVerificationFailure:
  /// why it did not hold.
  @ffi.Uint32()
  external int failure;

  /// A SipralAttestation: the
  /// level a valid SHAKEN PASSporT claimed.
  @ffi.Uint32()
  external int attestation;

  /// A SipralVerstat: the `verstat`
  /// this verdict comes to (3GPP TS 24.229).
  @ffi.Uint32()
  external int verstat;

  /// The response RFC 8224 §6.2.2 prescribes for the failure, zero for
  /// a valid one. Sent only when `refused` is set.
  @ffi.Uint32()
  external int responseCode;

  /// Whether the call was refused with it, which only a strict account
  /// does.
  @ffi.Uint32()
  external int refused;

  /// The certificate URL: to fetch, or that was verified. UTF-8, not
  /// NUL-terminated; null and zero when none.
  external ffi.Pointer<ffi.Char> certificateUrl;

  /// How many bytes of it.
  @ffi.Size()
  external int certificateUrlLen;

  /// The calling number a valid PASSporT was signed for, canonical.
  external ffi.Pointer<ffi.Char> orig;

  /// How many bytes of it.
  @ffi.Size()
  external int origLen;

  /// The origination identifier a valid SHAKEN PASSporT claimed (RFC
  /// 8588 §5), a UUID.
  external ffi.Pointer<ffi.Char> origid;

  /// How many bytes of it.
  @ffi.Size()
  external int origidLen;

  /// Why it did not hold, in more words than `failure`, for a log.
  external ffi.Pointer<ffi.Char> detail;

  /// How many bytes of it.
  @ffi.Size()
  external int detailLen;
}

/// What a SipralEventKind.progressDetected carries. `what` says
/// which of the other members mean anything; the rest are zero.
final class SipralProgressEvent extends ffi.Struct {
  /// A SipralProgressKind.
  @ffi.Uint32()
  external int what;

  /// A SipralProgressTone, for a tone.
  @ffi.Uint32()
  external int tone;

  /// A SipralAmdVerdict, for who answered.
  @ffi.Uint32()
  external int verdict;

  /// A SipralAmdReason, for who answered.
  @ffi.Uint32()
  external int reason;

  /// When, in milliseconds: the tone's first burst, or after answer.
  @ffi.Uint64()
  external int atMs;

  /// How long after answer the first word began, or the silence if
  /// nobody spoke.
  @ffi.Uint64()
  external int initialSilenceMs;

  /// From the first word's start to the last word's end.
  @ffi.Uint64()
  external int greetingMs;

  /// How many words were heard.
  @ffi.Uint32()
  external int words;

  /// The beep's frequency, in hertz, as measured.
  @ffi.Uint32()
  external int frequencyHz;

  /// How long the beep sounded.
  @ffi.Uint64()
  external int lengthMs;

  /// The special information tone's first frequency, as measured.
  @ffi.Uint32()
  external int sitHz1;

  /// Its second.
  @ffi.Uint32()
  external int sitHz2;

  /// Its third.
  @ffi.Uint32()
  external int sitHz3;

  /// How long the first sounded.
  @ffi.Uint32()
  external int sitMs1;

  /// The second.
  @ffi.Uint32()
  external int sitMs2;

  /// The third.
  @ffi.Uint32()
  external int sitMs3;
}

/// What a SipralEventKind.conferenceChanged carries.
final class SipralConferenceEvent extends ffi.Struct {
  /// Which subscription.
  @ffi.Uint64()
  external int subscription;

  /// A SipralConferenceUpdate.
  @ffi.Uint32()
  external int update;

  /// The current document version; zero once ended.
  @ffi.Uint32()
  external int version;

  /// How many users the picture holds.
  @ffi.Uint32()
  external int users;
}

/// What a SipralEventKind.textReceived carries; the
/// text is valid during the callback.
final class SipralTextEvent extends ffi.Struct {
  /// What the far end typed, UTF-8, not NUL-terminated.
  external ffi.Pointer<ffi.Char> text;

  /// How many bytes of it.
  @ffi.Size()
  external int textLen;

  /// Unrecoverable lost blocks, each marked in `text` by U+FFFD.
  @ffi.Uint32()
  external int missing;
}

/// What a SipralEventKind.presenceChanged carries. The
/// text is valid only during the callback.
final class SipralPresenceEvent extends ffi.Struct {
  /// A SipralPresenceKind.
  @ffi.Uint32()
  external int kind;

  /// SipralPresenceKind.watched: which subscription;
  /// `SIPRAL_HANDLE_NONE` for a publication.
  @ffi.Uint64()
  external int subscription;

  /// SipralPresenceKind.watched: a SipralBasic, open when any
  /// of the presentity's tuples is open.
  @ffi.Uint32()
  external int basic;

  /// SipralPresenceKind.watched: a SipralActivity, the first
  /// the person listed.
  @ffi.Uint32()
  external int activity;

  /// SipralPresenceKind.watched: the presentity, as the document
  /// named it. Not NUL-terminated.
  external ffi.Pointer<ffi.Char> entity;

  /// How many bytes of it.
  @ffi.Size()
  external int entityLen;

  /// SipralPresenceKind.watched: the first note, the document's
  /// own or else a tuple's. Null when there is none.
  external ffi.Pointer<ffi.Char> note;

  /// How many bytes of it.
  @ffi.Size()
  external int noteLen;

  /// SipralPresenceKind.publication: a SipralPublicationState.
  @ffi.Uint32()
  external int publicationState;

  /// SipralPresenceKind.publication: a SipralPublishFailure
  /// when the state is SipralPublicationState.failed.
  @ffi.Uint32()
  external int failure;

  /// SipralPresenceKind.publication: the status the compositor
  /// answered with, when one did.
  @ffi.Uint32()
  external int statusCode;

  /// SipralPresenceKind.publication: the lifetime granted, in
  /// milliseconds, when it was published.
  @ffi.Uint64()
  external int expiresMs;

  /// SipralPresenceKind.publication: how long until the stack
  /// refreshes it, in milliseconds.
  @ffi.Uint64()
  external int refreshInMs;
}

/// `SIPRAL_EVENT_KIND_TRANSPORT_FAILED`: a signalling transport stopped carrying traffic.
/// The text is the library's, valid during the callback.
final class SipralTransportFailedEvent extends ffi.Struct {
  /// Which transport: SIPRAL_TRANSPORT_MAIN or a bound number.
  @ffi.Uint32()
  external int transport;

  /// What it spoke, as a `SipralTransport`.
  @ffi.Uint32()
  external int protocol;

  /// A SipralTransportError; `SIPRAL_TRANSPORT_ERROR_CLOSED` for a closed connection.
  @ffi.Uint32()
  external int error;

  /// A SipralTlsFailure, when TLS refused.
  @ffi.Uint32()
  external int tls;

  /// The platform's sentence as handed over. Null with length zero for none.
  external ffi.Pointer<ffi.Char> detail;

  /// How many bytes of it.
  @ffi.Size()
  external int detailLen;
}

/// What a `SIPRAL_EVENT_KIND_LOCAL_CONFERENCE_CHANGED` carries.
final class SipralLocalConferenceEvent extends ffi.Struct {
  /// The conference.
  @ffi.Uint64()
  external int conference;

  /// A SipralLocalConferenceChange.
  @ffi.Uint32()
  external int change;

  /// A SipralDeparture, for `SIPRAL_LOCAL_CONFERENCE_CHANGE_LEFT`.
  @ffi.Uint32()
  external int departure;

  /// Who joined or left (a call, or the conference handle for this end);
  /// `SIPRAL_HANDLE_NONE` otherwise.
  @ffi.Uint64()
  external int member;

  /// Members now, this end included.
  @ffi.Uint32()
  external int members;

  /// Members talking now.
  @ffi.Uint32()
  external int talkers;

  /// The loudest of them, or `SIPRAL_HANDLE_NONE`.
  @ffi.Uint64()
  external int loudest;
}

/// What a SipralEventKind.lookupWanted,
/// a SipralEventKind.located
/// and a SipralEventKind.locateFailed
/// carry, the account being `sipral_event_t::account`.
///
/// A member meaningless on a kind is zero or null. Every pointer is the
/// library's, valid for the duration of the callback.
final class SipralLocateEvent extends ffi.Struct {
  /// A SipralDnsRecordType: what to ask `name` for, on a lookup.
  @ffi.Uint32()
  external int record;

  /// A SipralLocateFailure: why a lookup named no address.
  @ffi.Uint32()
  external int failure;

  /// The name to ask, on a lookup: `_sip._udp.example.com`, or a
  /// host. Handed back to sipral_account_looked_up with the answer.
  /// UTF-8, not NUL-terminated.
  external ffi.Pointer<ffi.Char> name;

  /// How many bytes of it.
  @ffi.Size()
  external int nameLen;

  /// Every located address, comma-separated `host:port`, in RFC 3263
  /// section 4.3 order, the one in use first. UTF-8, not NUL-terminated.
  external ffi.Pointer<ffi.Char> targets;

  /// How many bytes of it.
  @ffi.Size()
  external int targetsLen;

  /// Milliseconds until the retry after a failure; an earlier address
  /// stays in use meanwhile.
  @ffi.Uint64()
  external int retryInMs;
}

/// What a SipralEventKind.challengeDeclined carries: who asked for
/// the account's password, and why it was not given.
final class SipralChallengeEvent extends ffi.Struct {
  /// A SipralChallengeRefusal.
  @ffi.Uint32()
  external int refusal;

  /// Where the challenged request went, as `host:port`. Not
  /// NUL-terminated.
  external ffi.Pointer<ffi.Char> server;

  /// How many bytes of it.
  @ffi.Size()
  external int serverLen;

  /// The challenged realms, separated by line feeds (a realm may hold a
  /// comma, never a line break). UTF-8, not NUL-terminated.
  external ffi.Pointer<ffi.Char> realms;

  /// How many bytes of it.
  @ffi.Size()
  external int realmsLen;
}

/// What a SipralEventKind.tokenRequired carries (RFC 8898 §4).
/// Texts are UTF-8, not NUL-terminated, empty when absent.
final class SipralTokenEvent extends ffi.Struct {
  /// A SipralTokenError.
  @ffi.Uint32()
  external int error;

  /// A `SipralToggle`: on for a proxy's 407, off for a 401.
  @ffi.Uint32()
  external int proxy;

  /// Where the challenged request went, as `host:port`.
  external ffi.Pointer<ffi.Char> server;

  /// How many bytes of it.
  @ffi.Size()
  external int serverLen;

  /// The protection domain, empty when the challenge named none.
  external ffi.Pointer<ffi.Char> realm;

  /// How many bytes of it.
  @ffi.Size()
  external int realmLen;

  /// The scope the token has to carry: space-separated strings the
  /// authorization server defines (RFC 6749 §3.3).
  external ffi.Pointer<ffi.Char> scope;

  /// How many bytes of it.
  @ffi.Size()
  external int scopeLen;

  /// The authorization server: an `https` URI, or empty if it was not one.
  external ffi.Pointer<ffi.Char> authzServer;

  /// How many bytes of it.
  @ffi.Size()
  external int authzServerLen;

  /// The `error` code as the server wrote it, for `Other`.
  external ffi.Pointer<ffi.Char> errorCode;

  /// How many bytes of it.
  @ffi.Size()
  external int errorCodeLen;
}

/// What a SipralEventKind.networkTest
/// carries (ABI 1.2). The event's `account` and `call` are the probed
/// account and the echo call. The addresses are `host:port`, not
/// NUL-terminated, owned by the library, valid during the callback.
final class SipralNetworkTestEvent extends ffi.Struct {
  /// The number sipral_stack_network_test gave the test.
  @ffi.Uint32()
  external int test;

  /// A SipralNetworkVerdict: the worst of the parts tested.
  @ffi.Uint32()
  external int verdict;

  /// A SipralNetworkProbe: whether a STUN server answered.
  @ffi.Uint32()
  external int stun;

  /// A SipralNatKind, from that answer.
  @ffi.Uint32()
  external int nat;

  /// A SipralNetworkProbe: whether a TURN relay was allocated.
  @ffi.Uint32()
  external int turn;

  /// A `SipralTransport` the TURN server was reached over, or zero.
  @ffi.Uint32()
  external int turnProtocol;

  /// A SipralServerReach.
  @ffi.Uint32()
  external int server;

  /// The status the server answered with, or zero.
  @ffi.Uint32()
  external int serverStatus;

  /// From sending the `OPTIONS` to its answer, in milliseconds.
  @ffi.Uint32()
  external int serverRoundTripMs;

  /// A SipralNetworkProbe: whether echo audio came back.
  @ffi.Uint32()
  external int echo;

  /// A SipralNetworkVerdict for the echo alone.
  @ffi.Uint32()
  external int echoVerdict;

  /// Packets lost or too late to play, as a percentage of those due.
  @ffi.Float()
  external double lossPercent;

  /// Interarrival jitter (RFC 3550 §6.4.1), in milliseconds.
  @ffi.Float()
  external double jitterMs;

  /// Nonzero when RTCP brought a round trip back in time.
  @ffi.Uint32()
  external int hasRoundTrip;

  /// That round trip, in milliseconds.
  @ffi.Uint32()
  external int roundTripMs;

  /// Half the round trip plus jitter buffer delay, in milliseconds.
  @ffi.Uint32()
  external int oneWayDelayMs;

  /// G.107's transmission rating R, 0 to 100, for concealed G.711.
  @ffi.Uint32()
  external int rFactor;

  /// Conversational MOS estimated from R, 1.0 to 4.5.
  @ffi.Float()
  external double mos;

  /// The socket the STUN answer was about.
  external ffi.Pointer<ffi.Char> local;

  /// How many bytes of it.
  @ffi.Size()
  external int localLen;

  /// Where the STUN server saw it. Empty without an answer.
  external ffi.Pointer<ffi.Char> mapped;

  /// How many bytes of it.
  @ffi.Size()
  external int mappedLen;
}

/// The arm of an event that its kind names. The rest of the union is
/// zeroed, so members appended later read as zero.
final class SipralEventPayload extends ffi.Union {
  /// For SipralEventKind.registrationChanged.
  external SipralRegistrationEvent registration;

  /// For every call kind.
  external SipralCallEvent call;

  /// For the three transfer kinds.
  external SipralTransferEvent transfer;

  /// For every media kind.
  external SipralMediaEvent media;

  /// For SipralEventKind.recovery.
  external SipralRecoveryEvent recovery;

  /// For SipralEventKind.transportWanted.
  external SipralTransportWantedEvent transportWanted;

  /// For SipralEventKind.subscriptionChanged and
  /// SipralEventKind.notified.
  external SipralSubscriptionEvent subscription;

  /// For SipralEventKind.callAnnounced and
  /// SipralEventKind.announcedCallMissing.
  external SipralAnnounceEvent announce;

  /// For SipralEventKind.resolveNeeded.
  external SipralResolveEvent resolve;

  /// For the three message kinds.
  external SipralMessageEvent message;

  /// For SipralEventKind.natMapping.
  external SipralNatEvent nat;

  /// For SipralEventKind.natRelay.
  external SipralNatRelayEvent relay;

  /// For SipralEventKind.referral.
  external SipralReferralEvent referral;

  /// For SipralEventKind.turnStream.
  external SipralTurnStreamEvent turnStream;

  /// For SipralEventKind.audioDevicesChanged.
  external SipralAudioEvent audio;

  /// For SipralEventKind.stunServer.
  external SipralStunServerEvent stunServer;

  /// For SipralEventKind.callerVerification.
  external SipralVerificationEvent verification;

  /// For SipralEventKind.progressDetected.
  external SipralProgressEvent progress;

  /// For SipralEventKind.conferenceChanged.
  external SipralConferenceEvent conference;

  /// For SipralEventKind.textReceived.
  external SipralTextEvent text;

  /// For SipralEventKind.presenceChanged.
  external SipralPresenceEvent presence;

  /// For SipralEventKind.transportFailed.
  external SipralTransportFailedEvent transportFailed;

  /// For SipralEventKind.localConferenceChanged.
  external SipralLocalConferenceEvent localConference;

  /// For SipralEventKind.lookupWanted, SipralEventKind.located
  /// and SipralEventKind.locateFailed.
  external SipralLocateEvent locate;

  /// For SipralEventKind.challengeDeclined.
  external SipralChallengeEvent challenge;

  /// For SipralEventKind.tokenRequired.
  external SipralTokenEvent token;

  /// For SipralEventKind.networkTest.
  external SipralNetworkTestEvent networkTest;
}

/// Something the library has to tell the application.
///
/// Library-owned, valid for the callback only. Read no further than
/// `size`; the union stays last so growth only extends the tail.
final class SipralEvent extends ffi.Struct {
  /// How many bytes of this struct are meaningful.
  @ffi.Size()
  external int size;

  /// The stack it is about.
  @ffi.Uint64()
  external int stack;

  /// What it is.
  @ffi.Uint32()
  external int kind;

  /// The account it is about, or SIPRAL_HANDLE_NONE.
  @ffi.Uint64()
  external int account;

  /// The call it is about, or SIPRAL_HANDLE_NONE.
  @ffi.Uint64()
  external int call;

  /// The SIP message behind it, whole and unparsed, or null.
  external ffi.Pointer<ffi.Uint8> message;

  /// How many bytes of it.
  @ffi.Size()
  external int messageLen;

  /// The arm SipralEvent.kind names.
  external SipralEventPayload payload;
}

/// What was standing when sipral_stack_suspending was called. Set
/// `size` to `sizeof(sipral_suspending_t)` first.
///
/// Counts only: no allocation in the suspend window. All of it is past
/// tense when read, and nothing was sent about any of it.
final class SipralSuspending extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// Bindings that read as live and do not any more.
  @ffi.Size()
  external int unverified;

  /// Subscriptions whose last notification stopped being evidence.
  @ffi.Size()
  external int subscriptions;

  /// Calls that were up, left untouched: hanging up because the machine
  /// blinked is worse than learning later that a call is gone.
  @ffi.Size()
  external int calls;
}

/// What SipralScreenCallback reads about one INVITE, before it has
/// had any effect.
///
/// Read `size` first, like SipralEvent. `message` and
/// `source` borrow from a request still being processed: read nothing after
/// the callback returns.
final class SipralScreenRequest extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The stack the INVITE arrived on.
  @ffi.Uint64()
  external int stack;

  /// The far end of the bytes, as `host:port`. Null and zero for a byte
  /// stream bound without naming its far end.
  external ffi.Pointer<ffi.Char> source;

  /// How many bytes of it.
  @ffi.Size()
  external int sourceLen;

  /// The INVITE, whole and unparsed; `sipral_message_header` and its
  /// companions read headers out of it.
  external ffi.Pointer<ffi.Uint8> message;

  /// How many bytes of it.
  @ffi.Size()
  external int messageLen;
}

/// One message as SipralMessageHookCallback sees it.
///
/// Read `size` first, like SipralEvent. `message` and `remote` borrow from a
/// message still being processed: read nothing after the callback returns.
final class SipralHookedMessage extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The stack the message belongs to.
  @ffi.Uint64()
  external int stack;

  /// `SIPRAL_HOOK_OUTGOING` or `SIPRAL_HOOK_INCOMING`.
  @ffi.Uint32()
  external int direction;

  /// What it travels over, as a `SipralTransport`; zero for one this ABI has no name for.
  @ffi.Uint32()
  external int transport;

  /// The far end, as `host:port`: where it goes, or where it came from. A message that came
  /// in on the stack's own TCP, TLS or WebSocket transport names this end's address
  /// instead, since the library is not told who is at the other end of that connection.
  external ffi.Pointer<ffi.Char> remote;

  /// How many bytes of it.
  @ffi.Size()
  external int remoteLen;

  /// The message, from its start line to the end of its body; `sipral_message_header` and
  /// its companions read headers out of it.
  external ffi.Pointer<ffi.Uint8> message;

  /// How many bytes of it.
  @ffi.Size()
  external int messageLen;
}

/// What to watch, and how. Handed to sipral_account_subscribe. Set
/// `size` to `sizeof(sipral_subscribe_config_t)`; all but `target` and
/// `package` may be zero.
final class SipralSubscribeConfig extends ffi.Struct {
  /// How long this struct is, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// What to watch, as a SIP URI: `sip:2001@pbx.example.com`.
  external ffi.Pointer<ffi.Char> target;

  /// How many bytes of it.
  @ffi.Size()
  external int targetLen;

  /// The event package token: `dialog` for a busy lamp field (RFC 4235
  /// §3.1), `message-summary` (RFC 3842 §3), `presence` (RFC 3856 §6.1).
  /// Sent exactly as written, since §8.2.1 compares it byte for byte.
  external ffi.Pointer<ffi.Char> package;

  /// How many bytes of it.
  @ffi.Size()
  external int packageLen;

  /// The `Accept` value, when the package's default body type is not
  /// wanted. Null sends none, which means the default (§3.1.3); a wrong
  /// one gets 406 (§4.1.2.1), so nothing is guessed.
  external ffi.Pointer<ffi.Char> accept;

  /// How many bytes of it.
  @ffi.Size()
  external int acceptLen;

  /// Seconds to ask for, or zero for one hour. The notifier's grant wins
  /// (§3.1.1), and the refresh follows the grant.
  @ffi.Uint32()
  external int expiresSeconds;

  /// Where to send the SUBSCRIBE, as `host:port`, or null for where the
  /// account registers (the outbound proxy, which keeps NAT working).
  external ffi.Pointer<ffi.Char> destination;

  /// How many bytes of it.
  @ffi.Size()
  external int destinationLen;

  /// The transport, read only with `destination`, as
  /// `sipral_call_config_t::transport` is. Nonzero without `destination`
  /// is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  @ffi.Uint32()
  external int transport;

  /// Zero. Pads the struct to a multiple of its alignment, so a member
  /// appended later never lands in padding. Never read.
  @ffi.Uint32()
  external int reserved;
}

/// One dialog a `dialog` subscription was told about. Its text is read
/// with sipral_subscription_dialog_text, so no pointer can dangle.
final class SipralWatchedDialog extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// A SipralDialogPhase.
  @ffi.Uint32()
  external int phase;

  /// A SipralDialogDirection.
  @ffi.Uint32()
  external int direction;

  /// A SipralDialogEnded, and zero while the dialog has not.
  @ffi.Uint32()
  external int ended;

  /// The SIP status behind how it ended, or zero.
  @ffi.Uint32()
  external int statusCode;

  /// How long it has been up, in milliseconds, or zero.
  @ffi.Uint64()
  external int durationMs;
}

/// What the registrar said about push, in the 2xx to a REGISTER that
/// asked for it (RFC 8599 §8.2).
final class SipralPushEcho extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// Whether the network promised pushes of the requested type. Zero
  /// means not promised (§4.1.1): do not suspend relying on a push.
  @ffi.Uint32()
  external int accepted;

  /// Whether `refresh_lead_ms` was sent at all.
  @ffi.Uint32()
  external int hasRefreshLead;

  /// How long before expiry the network wants a refresh, from
  /// `sip.pnsreg` (§4.1.4), in milliseconds; zero when not sent.
  @ffi.Uint64()
  external int refreshLeadMs;
}

/// One device, as `sipral_audio_device_at` fills it in. Set `size` to
/// `sizeof(sipral_audio_device_t)` before the call.
final class SipralAudioDevice extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The engine's name for the device: stable across refreshes, never
  /// reused, never zero. What `sipral_audio_select` takes.
  @ffi.Uint32()
  external int id;

  /// Channels it captures; zero for a device that is no microphone.
  @ffi.Uint32()
  external int inputChannels;

  /// How many channels it plays; zero likewise.
  @ffi.Uint32()
  external int outputChannels;

  /// One when the system records from it by default.
  @ffi.Uint32()
  external int defaultInput;

  /// One when the system plays to it by default.
  @ffi.Uint32()
  external int defaultOutput;

  /// One when the last refresh found it. An absent device keeps its row
  /// and id, so a saved selection still names something.
  @ffi.Uint32()
  external int present;
}

/// What the engine is doing, as `sipral_audio_info` fills it in. Set
/// `size` to `sizeof(sipral_audio_info_t)` before the call.
final class SipralAudioInfo extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// One while the devices are open and the pump is running.
  @ffi.Uint32()
  external int active;

  /// One when the platform's own processing sits behind the microphone:
  /// the voice-processing unit on macOS and iOS, a communications stream
  /// on Windows (a virtual cable cancels nothing). For echo removal
  /// regardless, attach a processor per call; the engine tells each
  /// managed call `render_delay_ms` itself, after every device change.
  @ffi.Uint32()
  external int systemEchoCancellation;

  /// The loudspeaker-to-microphone delay the devices report, in
  /// milliseconds.
  @ffi.Uint64()
  external int renderDelayMs;

  /// The rate the microphone runs at, or zero when it is not open.
  @ffi.Uint32()
  external int microphoneRateHz;

  /// The rate the loudspeaker runs at, or zero when it is not open.
  @ffi.Uint32()
  external int speakerRateHz;

  /// The device the microphone is running on, or zero.
  @ffi.Uint32()
  external int microphone;

  /// The device the loudspeaker is running on, or zero.
  @ffi.Uint32()
  external int speaker;

  /// The device the ringer is running on, or zero when the ring goes
  /// through the loudspeaker.
  @ffi.Uint32()
  external int ringer;

  /// Zero. Pads the struct to a multiple of its alignment, so a member
  /// appended later never lands in padding. Written zero, never read.
  @ffi.Uint32()
  external int reserved;
}

/// One packet the engine encoded, handed to
/// `sipral_stack_config_t::audio_transmit_callback`: send it from the
/// call's media socket and return.
///
/// Read `size` before anything past it, and nothing once the callback
/// returns. The callback runs on the engine's thread, once per frame per
/// call; it may call the media entry points and must not destroy the stack.
final class SipralAudioTransmit extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The call whose socket this leaves from.
  @ffi.Uint64()
  external int call;

  /// A `SipralTransport`: UDP is a datagram from the media socket; TCP
  /// and TLS are bytes to write in order on the socket's TURN connection.
  @ffi.Uint32()
  external int protocol;

  /// Zero. Keeps later members at the same offsets on 32- and 64-bit
  /// targets. Written zero, never read.
  @ffi.Uint32()
  external int reserved;

  /// Where to send it, `host:port`, UTF-8 and not NUL-terminated.
  external ffi.Pointer<ffi.Char> destination;

  /// How many bytes of it.
  @ffi.Size()
  external int destinationLen;

  /// The octets.
  external ffi.Pointer<ffi.Uint8> payload;

  /// How many of them.
  @ffi.Size()
  external int payloadLen;
}

/// One log line, as SipralLogCallback reads it.
///
/// Read `size` first, and nothing after the callback returns: the strings
/// live for the call only.
final class SipralLogRecord extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The stack the line is about.
  @ffi.Uint64()
  external int stack;

  /// A `SipralLogLevel`, never `SIPRAL_LOG_LEVEL_OFF`.
  @ffi.Uint32()
  external int level;

  /// Which part of the stack wrote it — `registration`, `call`,
  /// `media`, `decision`, `sip`, `api` — as UTF-8, not NUL-terminated.
  external ffi.Pointer<ffi.Char> target;

  /// How many bytes of it.
  @ffi.Size()
  external int targetLen;

  /// The line, already redacted, as UTF-8, not NUL-terminated. A
  /// `SIPRAL_LOG_LEVEL_TRACE` line holding a whole message has line
  /// breaks in it.
  external ffi.Pointer<ffi.Char> message;

  /// How many bytes of it.
  @ffi.Size()
  external int messageLen;

  /// Lines dropped by the rate limit or queue since the previous line.
  @ffi.Uint64()
  external int suppressed;
}

/// How a stack verifies the callers of the calls its accounts receive.
///
/// Set `size` to `sizeof(sipral_stir_config_t)` and zero the rest first.
final class SipralStirConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Trust anchors (in SHAKEN, the STI-PA roots), PEM or DER,
  /// concatenated. Null and zero for none: reporting accounts then verify
  /// nothing.
  external ffi.Pointer<ffi.Uint8> anchors;

  /// How many bytes of them.
  @ffi.Size()
  external int anchorsLen;

  /// Allowed `iat` skew either way, in seconds; zero for 60 (RFC 8224 §6.2).
  @ffi.Uint64()
  external int freshnessSeconds;

  /// How long a call waits for `sipral_call_stir_certificate`, in ms,
  /// before the certificate counts as unavailable; zero for 4000.
  @ffi.Uint64()
  external int certificateWaitMs;

  /// The wall clock at `now_ms`, in Unix seconds, or zero to keep the
  /// previous one. The first call must set it. Not taken from
  /// `sipral_stack_config_t::media_clock_unix_seconds`, which has no
  /// `now_ms`. A stack with no media clock also dates RTCP sender reports
  /// by it.
  @ffi.Uint64()
  external int unixSeconds;

  /// A `SipralToggle`: whether a TNAuthList service provider code
  /// (RFC 8226 §9) covers every calling number. Off by default; a SHAKEN
  /// deployment, whose certificates carry codes, turns it on. ABI 0.32.
  @ffi.Uint32()
  external int acceptServiceProviderCodes;

  /// Zero. Pads the struct to its alignment so an appended member starts
  /// past the declared length. Never read.
  @ffi.Uint32()
  external int reserved;
}

/// How one stream of a call is protected.
///
/// Set `size` to `sizeof(sipral_stream_encryption_t)` before the call.
final class SipralStreamEncryption extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// A SipralMediaKind: what the stream carries.
  @ffi.Uint32()
  external int media;

  /// Whether it is encrypted now. Zero while waiting for its keys.
  @ffi.Uint32()
  external int encrypted;

  /// A SipralKeyExchange: how its keys were exchanged.
  @ffi.Uint32()
  external int keyExchange;

  /// A SipralSrtpSuite: the transform it runs, once it runs one.
  @ffi.Uint32()
  external int suite;

  /// Whether the key exchange authenticated the far end: set for
  /// DTLS-SRTP after a handshake matching the fingerprint; never for
  /// SDES, which is only as authentic as the signalling.
  @ffi.Uint32()
  external int authenticated;

  /// Agreed to be encrypted and still waiting for keys.
  @ffi.Uint32()
  external int awaitingKeys;
}

/// How sipral_call_detect_progress listens. A zero member is its
/// default. Set `size` to `sizeof(sipral_progress_config_t)`.
final class SipralProgressConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// A `SipralToggle`: on (the default) listens with what follows,
  /// off stops listening and reads nothing else.
  @ffi.Uint32()
  external int listen;

  /// A SipralToneRegion. Europe by default.
  @ffi.Uint32()
  external int region;

  /// A `SipralToggle`: whether to decide who answered. On by default.
  @ffi.Uint32()
  external int answeringMachine;

  /// A `SipralToggle`: whether to listen for the beep after a verdict
  /// of a machine. On by default.
  @ffi.Uint32()
  external int beep;

  /// How long after the verdict to listen for the beep. Thirty
  /// seconds by default.
  @ffi.Uint32()
  external int beepWindowMs;

  /// The longest silence after answer before the verdict is not sure.
  /// 3000 by default.
  @ffi.Uint32()
  external int maxInitialSilenceMs;

  /// The longest greeting a person gives. 1600 by default.
  @ffi.Uint32()
  external int maxGreetingMs;

  /// The silence after a greeting that says a person is waiting. 700
  /// by default.
  @ffi.Uint32()
  external int silenceAfterGreetingMs;

  /// The most words a person's greeting has. 4 by default.
  @ffi.Uint32()
  external int maxWords;

  /// The shortest run of speech that is a word. 120 by default.
  @ffi.Uint32()
  external int minWordMs;

  /// The shortest silence that separates two words. 60 by default.
  @ffi.Uint32()
  external int minWordGapMs;

  /// The longest the decision may take, from answer. 6000 by default.
  @ffi.Uint32()
  external int maxDecisionMs;

  /// How far above the noise floor a frame must be to be speech, in
  /// dB. 6 by default.
  @ffi.Uint32()
  external int minSpeechAboveFloorDb;

  /// The shortest beep. 120 by default.
  @ffi.Uint32()
  external int beepMinMs;

  /// The longest beep: anything held longer is a tone, not a beep.
  /// This build's own default unless set.
  @ffi.Uint32()
  external int beepMaxMs;

  /// How many whole cycles of a repeating cadence are heard before the
  /// tone is reported, from one to four. One by default.
  @ffi.Uint32()
  external int toneCycles;
}

/// The beep sipral_call_consent_tone plays. A zero member is its
/// default. Set `size` to `sizeof(sipral_consent_tone_t)`.
final class SipralConsentTone extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// A `SipralToggle`: on (the default) beeps as what follows says,
  /// off plays no tone and reads nothing else.
  @ffi.Uint32()
  external int enabled;

  /// Its frequency, from 300 to 3400 Hz. 1400 by default.
  @ffi.Uint32()
  external int frequencyHz;

  /// How far below 0 dBm0 it sounds, from 3 to 40 dB: 18 is a beep at
  /// −18 dBm0, the default.
  @ffi.Uint32()
  external int attenuationDb;

  /// How long each beep lasts, from 50 to 2000 ms. 200 by default.
  @ffi.Uint32()
  external int lengthMs;

  /// How often it repeats, start to start: longer than a beep and at
  /// most ten minutes. Fifteen seconds by default.
  @ffi.Uint32()
  external int intervalMs;

  /// A `SipralToggle`: whether this end hears it too. On by default.
  @ffi.Uint32()
  external int local;
}

/// How sipral_media_record_start_with writes a recording. Zero in
/// every member but `size` is sipral_media_record_start's file.
///
/// Set `size` to `sizeof(sipral_recording_options_t)` before the call.
final class SipralRecordingOptions extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// A SipralRecordingFormat.
  @ffi.Uint32()
  external int format;

  /// A SipralRecordingLayout.
  @ffi.Uint32()
  external int layout;

  /// The rate the file is written at, in hertz, or zero for the rate the
  /// call's codec hears at when the recording starts (48 kHz for Ogg
  /// Opus on a call at a rate Opus does not take). WAV takes 8000 to
  /// 48000; Ogg Opus takes 8000, 12000, 16000, 24000 and 48000.
  @ffi.Uint32()
  external int sampleRate;

  /// An Ogg Opus recording's bitrate in bits a second, all channels
  /// together, or zero for libopus's own choice. Not read for WAV.
  @ffi.Uint32()
  external int bitrate;

  /// How often, in milliseconds, what has been written is made to
  /// survive a crash, or zero for every five seconds.
  @ffi.Uint32()
  external int checkpointMs;

  /// Zero; never read. Pads the struct to its alignment so a member added
  /// later never lands in padding of an older caller's struct.
  @ffi.Uint32()
  external int reserved;
}

/// A conference as a `conference` subscription holds it, read with
/// sipral_subscription_conference.
final class SipralConference extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The version of the last document merged.
  @ffi.Uint32()
  external int version;

  /// Users held, indexed by sipral_subscription_conference_user_at.
  @ffi.Uint32()
  external int users;

  /// Whether `user-count` was sent; it may differ from `users`.
  @ffi.Uint32()
  external int hasUserCount;

  /// That count, when it said.
  @ffi.Uint32()
  external int userCount;

  /// `active`: 1 true, 2 false, 0 not said.
  @ffi.Uint32()
  external int active;

  /// Its `locked`, the same way.
  @ffi.Uint32()
  external int locked;
}

/// One user of a conference, read with
/// sipral_subscription_conference_user_at; its text is read with
/// sipral_subscription_conference_text.
final class SipralConferenceUser extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// How many endpoints (devices) the user joined from.
  @ffi.Uint32()
  external int endpoints;

  /// A SipralEndpointStatus of the first endpoint.
  @ffi.Uint32()
  external int status;

  /// Media streams of the first endpoint.
  @ffi.Uint32()
  external int media;

  /// Zero. Pads to alignment so later members never land in padding.
  @ffi.Uint32()
  external int reserved;
}

/// This account's presence for sipral_account_publish_presence. Set
/// `size` to `sizeof(sipral_presence_t)` and zero the rest first.
final class SipralPresence extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// A SipralBasic, open or closed. Required.
  @ffi.Uint32()
  external int basic;

  /// A SipralActivity; SipralActivity.none publishes no
  /// person at all. SipralActivity.other is refused: there is no
  /// name to publish it under.
  @ffi.Uint32()
  external int activity;

  /// A note a buddy list shows beside the name, UTF-8 and not
  /// NUL-terminated, or null for none.
  external ffi.Pointer<ffi.Char> note;

  /// How many bytes of it.
  @ffi.Size()
  external int noteLen;
}

/// Where a call is recorded, as sipral_call_record_to takes it.
///
/// Set `size` to `sizeof(sipral_record_config_t)` and zero the rest
/// before filling anything in.
final class SipralRecordConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// The recording server's URI. Required, not NUL-terminated.
  external ffi.Pointer<ffi.Char> server;

  /// How many bytes of it.
  @ffi.Size()
  external int serverLen;

  /// `host:port` to send the INVITE to; null for the account's route.
  external ffi.Pointer<ffi.Char> destination;

  /// How many bytes of it.
  @ffi.Size()
  external int destinationLen;

  /// The transport for `destination`, as in
  /// `sipral_call_config_t::transport`; read only with `destination`.
  @ffi.Uint32()
  external int transport;

  /// Required bound socket, `host:port`, for this end's audio (label `1`).
  external ffi.Pointer<ffi.Char> thisEnd;

  /// How many bytes of it.
  @ffi.Size()
  external int thisEndLen;

  /// Required distinct socket for the far end's audio (label `2`).
  external ffi.Pointer<ffi.Char> farEnd;

  /// How many bytes of it.
  @ffi.Size()
  external int farEndLen;
}

/// How `sipral_local_conference_create` makes a conference. All zero but
/// `size`: sixteen members, this end in, 16 kHz.
///
/// Set `size` to `sizeof(sipral_local_conference_config_t)` first.
final class SipralLocalConferenceConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Most members at once, this end included; zero for 16, at most 1024.
  @ffi.Uint32()
  external int maxMembers;

  /// A `SipralToggle`: whether this end takes part. On unless
  /// `SIPRAL_TOGGLE_OFF`; without it the conference only bridges calls.
  @ffi.Uint32()
  external int local;

  /// This end's frame rate in application mode, in Hz: 8000, 16000,
  /// 32000 or 48000, zero for 16000. A tick is 20 ms of it. In device
  /// mode the engine converts the devices to it.
  @ffi.Uint32()
  external int sampleRate;

  /// Zero. Pads the struct to its alignment so an appended member starts
  /// past the declared length. Never read.
  @ffi.Uint32()
  external int reserved;
}

/// A conference as it stands: `sipral_local_conference_info`.
///
/// Set `size` to `sizeof(sipral_local_conference_info_t)` first.
final class SipralLocalConferenceInfo extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// Members, this end included.
  @ffi.Uint32()
  external int members;

  /// The most it holds.
  @ffi.Uint32()
  external int capacity;

  /// Members talking in the last tick.
  @ffi.Uint32()
  external int talkers;

  /// 1 when this end takes part.
  @ffi.Uint32()
  external int local;

  /// The rate of this end's frames, in hertz.
  @ffi.Uint32()
  external int sampleRate;

  /// Samples in one of this end's frames: twenty milliseconds.
  @ffi.Uint32()
  external int frameSamples;

  /// 1 while the conference is being recorded.
  @ffi.Uint32()
  external int recording;

  /// Recorded so far, while recording.
  @ffi.Uint64()
  external int recordedMs;

  /// Packets dropped because nobody polled for them in time.
  @ffi.Uint64()
  external int packetsDropped;
}

/// One member of a conference: `sipral_local_conference_member_at`.
///
/// Set `size` to `sizeof(sipral_local_conference_member_t)` first.
final class SipralLocalConferenceMember extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The call, or the conference's own handle for this end.
  @ffi.Uint64()
  external int member;

  /// 1 when it was talking in the last tick, muted or not.
  @ffi.Uint32()
  external int talking;

  /// 1 when nobody hears it.
  @ffi.Uint32()
  external int mutedInput;

  /// 1 when it hears nothing.
  @ffi.Uint32()
  external int mutedOutput;

  /// Level of what it says, in `sipral_audio_set_gain` steps (256 = unity).
  @ffi.Uint32()
  external int gainInput;

  /// The level of what it hears, in the same steps.
  @ffi.Uint32()
  external int gainOutput;

  /// Zero. Pads the struct to its alignment so an appended member starts
  /// past the declared length. Written as zero, never read.
  @ffi.Uint32()
  external int reserved;
}

/// What sipral_account_check_certificate found: whether the account's
/// pin decided, and what the certificate's dates say.
///
/// Set `size` to `sizeof(sipral_pinned_certificate_t)` before the call.
final class SipralPinnedCertificate extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The certificate's `notBefore`, in seconds since 1 January 1970,
  /// or zero when its DER could not be read that far.
  @ffi.Uint64()
  external int notBefore;

  /// Its `notAfter`, the same way.
  @ffi.Uint64()
  external int notAfter;

  /// One: pinned and matching, accept. Zero: no pin, platform checks apply.
  @ffi.Uint32()
  external int pinned;

  /// One when past `not_after`. Still accepted (a lapsed self-signed PBX
  /// would go silent); worth a warning.
  @ffi.Uint32()
  external int expired;

  /// One when before `not_before`. Still accepted.
  @ffi.Uint32()
  external int notYetValid;

  /// Zero.
  @ffi.Uint32()
  external int reserved;
}

/// What sipral_stack_network_test tests. Zero in any member but
/// `size` leaves that part out or takes its default.
///
/// Set `size` to `sizeof(sipral_network_test_config_t)` before the call.
final class SipralNetworkTestConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// The account whose server to probe, or `SIPRAL_HANDLE_NONE`.
  @ffi.Uint64()
  external int account;

  /// A UDP socket the application bound for the test, `host:port`, not
  /// NUL-terminated; null for the signalling socket only and no relay.
  external ffi.Pointer<ffi.Char> probeSocket;

  /// How many bytes of it.
  @ffi.Size()
  external int probeSocketLen;

  /// A call to an echo service, hung up by the test, or `SIPRAL_HANDLE_NONE`.
  @ffi.Uint64()
  external int echoCall;

  /// How long the echo is measured. 8000 by default.
  @ffi.Uint32()
  external int echoMs;

  /// Test deadline, 30000 by default; a part silent by then failed.
  @ffi.Uint32()
  external int timeoutMs;
}

/// What one ISUP message says, as far as an endpoint reads it (ITU-T
/// Q.763), filled by sipral_isup_read. ABI 1.4.
///
/// Every value is the Recommendation's own number for it, so its tables
/// name them; a member whose parameter the message did not carry is zero,
/// with a `has_` member beside the ones where zero is a value.
final class SipralIsup extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The message type code (Table 4): 1 IAM, 6 ACM, 44 CPG, 9 ANM, 7
  /// CON, 12 REL, 16 RLC. Any other is recognised and not read further.
  @ffi.Uint32()
  external int messageType;

  /// Whether the message carried cause indicators.
  @ffi.Uint32()
  external int hasCause;

  /// The cause value: 16 normal call clearing, 17 user busy, when
  /// `cause_coding` is 0 and the value is Q.850's.
  @ffi.Uint32()
  external int causeValue;

  /// Where it arose (Q.850 Table 1): 0 the user, 2 the public network
  /// serving the local user, 3 a transit network, 4 the public network
  /// serving the remote user, 7 international, 10 beyond an
  /// interworking point.
  @ffi.Uint32()
  external int causeLocation;

  /// The event a CPG reports (§3.21): 1 alerting, 2 progress, 3 in-band
  /// information available, 4 to 6 forwarded on busy, on no reply,
  /// unconditionally. Zero for any other message.
  @ffi.Uint32()
  external int event;

  /// The called party's status in the backward call indicators (§3.5,
  /// bits DC) of an ACM, a CON, or an ANM or CPG that carries them: 1
  /// subscriber free, 2 connect when free; zero for no indication.
  @ffi.Uint32()
  external int calledStatus;

  /// Whether the message carried a calling party number.
  @ffi.Uint32()
  external int hasCalling;

  /// Its nature of address (§3.10 b): 1 subscriber, 2 unknown, 3
  /// national, 4 international.
  @ffi.Uint32()
  external int callingNature;

  /// Its presentation (§3.10 e): 0 allowed, 1 restricted, 2 not
  /// available, 3 restricted by the network.
  @ffi.Uint32()
  external int callingPresentation;

  /// Its screening (§3.10 f): 0 user provided and not verified, 1 user
  /// provided, verified and passed, 2 verified and failed, 3 network
  /// provided.
  @ffi.Uint32()
  external int callingScreening;

  /// Whether the message carried redirection information.
  @ffi.Uint32()
  external int hasRedirection;

  /// Its redirecting indicator (§3.45, bits CBA): 3 call diverted, 4
  /// diverted with all redirection information restricted.
  @ffi.Uint32()
  external int redirectingIndicator;

  /// How many times the call has been redirected, 1 to 5; zero when the
  /// parameter's second octet was not there.
  @ffi.Uint32()
  external int redirectionCounter;

  /// Why it was last redirected (bits PONM): 0 unknown, 1 user busy, 2
  /// no reply, 3 unconditional, 4 deflection during alerting, 5
  /// deflection immediate response, 6 mobile subscriber not reachable.
  @ffi.Uint32()
  external int redirectingReason;

  /// Why it was first redirected (bits HGFE), the same numbers.
  @ffi.Uint32()
  external int originalRedirectingReason;

  /// The calling party's category of an IAM (§3.11): 10 an ordinary
  /// subscriber, 15 a payphone, 13 a test call; zero for any other
  /// message, which is also the category "unknown".
  @ffi.Uint32()
  external int callingCategory;

  /// Whose list `cause_value` is from, the cause's coding standard
  /// (Q.850 §2.2.2): 0 ITU-T, the values Q.850 lists; 1 ISO/IEC; 2
  /// national; 3 specific to the location. Only at 0 is `cause_value`
  /// the Q.850 cause of that number. Zero without cause indicators.
  /// ABI 1.11.
  @ffi.Uint32()
  external int causeCoding;

  /// Zero.
  @ffi.Uint32()
  external int reserved111;
}

/// How the networking component connects and resolves (ABI 1.6). Set `size` to
/// `sizeof(sipral_network_config_t)` and zero the rest first: zero everywhere is the
/// platform's trust store and resolver, and no client certificate.
final class SipralNetworkConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// A SipralNetworkTrust.
  @ffi.Uint32()
  external int trust;

  /// Zero.
  @ffi.Uint32()
  external int reserved;

  /// PEM certificates of the authorities trusted with
  /// `SIPRAL_NETWORK_TRUST_PLATFORM_AND_AUTHORITY` or `_ONLY_AUTHORITY`. Not
  /// NUL-terminated.
  external ffi.Pointer<ffi.Char> authorityPem;

  /// How many bytes of it.
  @ffi.Size()
  external int authorityPemLen;

  /// The fingerprint for `SIPRAL_NETWORK_TRUST_PINNED`, written as
  /// `sipral_account_config_t::tls_pin_sha256` is.
  external ffi.Pointer<ffi.Char> pinSha256;

  /// How many bytes of it.
  @ffi.Size()
  external int pinSha256Len;

  /// The client certificate presented when a server asks for one, leaf first, then any
  /// intermediates, as PEM; null for none.
  external ffi.Pointer<ffi.Char> clientCertificatePem;

  /// How many bytes of it.
  @ffi.Size()
  external int clientCertificatePemLen;

  /// Its private key as PEM (PKCS #8, SEC 1 or PKCS #1); required with the certificate.
  external ffi.Pointer<ffi.Char> clientKeyPem;

  /// How many bytes of it.
  @ffi.Size()
  external int clientKeyPemLen;

  /// The name servers to ask, comma-separated `host:port`; null for the system's
  /// resolver configuration.
  external ffi.Pointer<ffi.Char> nameServers;

  /// How many bytes of it.
  @ffi.Size()
  external int nameServersLen;

  /// The name every TLS server's certificate is checked against; null for the host of
  /// the account's `server_uri` (RFC 5922 section 7.3), else the address connected to.
  external ffi.Pointer<ffi.Char> tlsServerName;

  /// How many bytes of it.
  @ffi.Size()
  external int tlsServerNameLen;

  /// How long connecting, and then a TLS handshake, may each take; zero for 8000.
  @ffi.Uint32()
  external int connectTimeoutMs;

  /// Zero.
  @ffi.Uint32()
  external int reservedEnd;

  /// A SipralDomainRules (ABI 1.8): how a server's certificate is read for its name
  /// once its chain is trusted. Zero is the platform's rules with a `sip:` URI that names
  /// the domain accepted besides.
  @ffi.Uint32()
  external int domainRules;

  /// Zero.
  @ffi.Uint32()
  external int reservedRules;

  /// A SipralNetworkTrust for the TURN server a media socket reaches over TLS
  /// (`sipral_stack_config_t::turn_transport`, ABI 1.9); zero for the platform's. Its
  /// certificate is checked against `turn_server_name` as HTTPS checks a host's, not as
  /// a SIP domain's.
  @ffi.Uint32()
  external int turnTrust;

  /// Zero.
  @ffi.Uint32()
  external int reservedTurn;

  /// `authority_pem` for the TURN server.
  external ffi.Pointer<ffi.Char> turnAuthorityPem;

  /// How many bytes of it.
  @ffi.Size()
  external int turnAuthorityPemLen;

  /// `pin_sha256` for the TURN server.
  external ffi.Pointer<ffi.Char> turnPinSha256;

  /// How many bytes of it.
  @ffi.Size()
  external int turnPinSha256Len;

  /// The name the TURN server's certificate is checked against; null for the address
  /// `turn_server` names.
  external ffi.Pointer<ffi.Char> turnServerName;

  /// How many bytes of it.
  @ffi.Size()
  external int turnServerNameLen;

  /// The client certificate presented when the TURN server asks for one, as
  /// `client_certificate_pem` is written; null for none.
  external ffi.Pointer<ffi.Char> turnClientCertificatePem;

  /// How many bytes of it.
  @ffi.Size()
  external int turnClientCertificatePemLen;

  /// Its private key, as `client_key_pem` is written; required with the certificate.
  external ffi.Pointer<ffi.Char> turnClientKeyPem;

  /// How many bytes of it.
  @ffi.Size()
  external int turnClientKeyPemLen;
}

/// Where a call's video goes and what it may be.
///
/// Set `size` and zero the rest before filling it in.
final class SipralVideoConfig extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// The socket video arrives at, as `host:port`: one of its own, never
  /// the audio's. RTCP uses the port after it unless the ends agree to
  /// share one.
  ///
  /// With `SIPRAL_NAT_STUN`, name it to `sipral_stack_nat_map` first, as
  /// the audio's: the video is then described by its public address, and
  /// in a call with ICE by its TURN relay too. Until both are answered the
  /// call is `SIPRAL_STATUS_WRONG_STATE`, with full trickle as well: the
  /// video's candidates all go in its description.
  external ffi.Pointer<ffi.Char> address;

  /// How many bytes of it.
  @ffi.Size()
  external int addressLen;

  /// The codecs, most preferred first, comma separated: `H264`, `VP8`.
  /// Null for both in that order.
  external ffi.Pointer<ffi.Char> codecs;

  /// How many bytes of it.
  @ffi.Size()
  external int codecsLen;

  /// The H.264 `profile-level-id` as a number, `0x42e01f` for constrained
  /// baseline at level 3.1, which zero stands for.
  @ffi.Uint32()
  external int h264ProfileLevelId;

  /// How the H.264 encoder writes a frame.
  @ffi.Uint32()
  external int h264Input;

  /// Which way pictures may flow. Zero for both;
  /// `SIPRAL_DIRECTION_RECV_ONLY` shows the far end's picture with this
  /// end's camera off.
  @ffi.Uint32()
  external int direction;

  /// Zero.
  @ffi.Uint32()
  external int reserved;
}

/// What a call's video runs with now. Set `size` first.
final class SipralVideoInfo extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The codec to send. The far end may send any other the two agreed:
  /// each frame of its says which.
  @ffi.Uint32()
  external int codec;

  /// Which way pictures may flow, as seen from here.
  @ffi.Uint32()
  external int direction;

  /// Whether frames are taken for sending. Zero while the call is held or
  /// the direction does not send, and until the video has its keys (DTLS)
  /// and its path (ICE): `SIPRAL_VIDEO_NEWS_KEYFRAME_REQUESTED` says when.
  @ffi.Uint32()
  external int sending;

  /// Whether the stream is encrypted.
  @ffi.Uint32()
  external int encrypted;

  /// The far end's H.264 `profile-level-id`; zero for VP8.
  @ffi.Uint32()
  external int h264ProfileLevelId;

  /// The highest H.264 level to encode at, as a `level_idc`: 31 for level
  /// 3.1, 9 for level 1b. Zero for VP8.
  @ffi.Uint32()
  external int h264SendLevel;

  /// The most VP8 frames a second the far end decodes; zero for no limit
  /// said, and for H.264.
  @ffi.Uint32()
  external int vp8MaxFrameRate;

  /// The most 16x16 macroblocks in a VP8 frame it decodes; zero for no
  /// limit said, and for H.264.
  @ffi.Uint32()
  external int vp8MaxMacroblocks;

  /// Whether `round_trip_us` is known.
  @ffi.Uint32()
  external int hasRoundTrip;

  /// Zero.
  @ffi.Uint32()
  external int reserved;

  /// The round trip to the far end, from its last report.
  @ffi.Uint64()
  external int roundTripUs;
}

/// What a call's video has counted since it started. Set `size` first.
final class SipralVideoStats extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// RTP packets sent.
  @ffi.Uint64()
  external int packetsSent;

  /// Their bytes, headers included and encryption's own left out.
  @ffi.Uint64()
  external int bytesSent;

  /// Frames taken for sending.
  @ffi.Uint64()
  external int framesSent;

  /// Those of them that were keyframes.
  @ffi.Uint64()
  external int keyframesSent;

  /// Times the encoder was asked for a keyframe.
  @ffi.Uint64()
  external int keyframesRequested;

  /// RTP packets of the far end's taken.
  @ffi.Uint64()
  external int packetsReceived;

  /// Packets that never came. One that arrives late, or is sent again, is
  /// taken back out of the count.
  @ffi.Uint64()
  external int packetsLost;

  /// Frames of the far end's put together whole.
  @ffi.Uint64()
  external int framesReceived;

  /// Frames given up on: a packet missing, or a keyframe waited for.
  @ffi.Uint64()
  external int framesDropped;

  /// Times this end needed a keyframe of the far end's.
  @ffi.Uint64()
  external int keyframesNeeded;

  /// The interarrival jitter of what the far end sends (RFC 3550 §6.4.1).
  @ffi.Uint64()
  external int jitterUs;

  /// Packets of this end's the far end counted lost, as of its last
  /// report.
  @ffi.Uint32()
  external int farLost;

  /// Whether it has reported.
  @ffi.Uint32()
  external int hasFarLost;
}

/// One datagram of a call's video on its way out.
///
/// The caller fills in `size`, the two pointers and the two capacities.
final class SipralVideoPacket extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Where to write the packet. At least `SIPRAL_MEDIA_PACKET_BYTES`.
  external ffi.Pointer<ffi.Uint8> data;

  /// How much room `data` has.
  @ffi.Size()
  external int capacity;

  /// How much was written. Zero: nothing is due.
  @ffi.Size()
  external int len;

  /// Where to write the destination, as `host:port` with a trailing NUL,
  /// or null.
  external ffi.Pointer<ffi.Char> destination;

  /// How much room it has. At least `SIPRAL_ADDRESS_BYTES` when not null.
  @ffi.Size()
  external int destinationCapacity;

  /// How many bytes of it were written, the NUL not counted.
  @ffi.Size()
  external int destinationLen;

  /// Milliseconds until something may be due, when `len` is zero and
  /// `has_deadline` is one. Never zero then.
  @ffi.Uint64()
  external int nextPollInMs;

  /// Whether there is such a time. Zero: wait for a frame or a datagram.
  @ffi.Uint32()
  external int hasDeadline;

  /// One for a packet that leaves from the port after the video socket's:
  /// RTCP, where the ends did not agree to share the port.
  @ffi.Uint32()
  external int control;

  /// One when sipral_video_next has something to say. Not all of it
  /// comes with a datagram.
  @ffi.Uint32()
  external int hasNews;

  /// One when the stack is to be polled at once, whatever its own time
  /// says: the far end takes keyframe requests by SIP alone, and there is
  /// one to send. Said once.
  @ffi.Uint32()
  external int pollStack;

  /// How the packet leaves: UDP for a datagram, or TCP or TLS for bytes
  /// to write, in order, on the video socket's connection to the TURN
  /// server (`SIPRAL_EVENT_KIND_TURN_STREAM`).
  @ffi.Uint32()
  external int protocol;

  /// The port of the socket it leaves from, `control` counted in: which of
  /// a call's sockets, once its video moved or came back on another.
  @ffi.Uint32()
  external int fromPort;
}

/// What sipral_video_next hands over: a frame, or word of the far end.
///
/// The caller fills in `size`, `data` and `capacity`.
final class SipralVideoFrame extends ffi.Struct {
  /// `sizeof` this struct, as the caller's header declares it.
  @ffi.Size()
  external int size;

  /// Where to write the frame.
  external ffi.Pointer<ffi.Uint8> data;

  /// How much room `data` has.
  @ffi.Size()
  external int capacity;

  /// The frame's length, written also when there was no room for it.
  @ffi.Size()
  external int len;

  /// When its last packet arrived, on the caller's clock.
  @ffi.Uint64()
  external int arrivedMs;

  /// When to show it for the picture to match the sound, on the same
  /// clock: as long after it arrived as audio takes to be heard, set
  /// right by the far end's reports. Never before `arrived_ms`; the audio
  /// does not wait for a picture shown later. It may be hundreds of
  /// milliseconds away: keep frames as they came until shortly before,
  /// since a decoder has room for few decoded ones.
  @ffi.Uint64()
  external int showAtMs;

  /// What this is. `bit_rate` is SipralVideoNews.bitRate's, and the
  /// other members a frame's.
  @ffi.Uint32()
  external int kind;

  /// The codec it is in, which may change from one to the next where the
  /// ends agreed several.
  @ffi.Uint32()
  external int codec;

  /// Whether it decodes on its own.
  @ffi.Uint32()
  external int keyframe;

  /// Its RTP timestamp, on the 90 kHz clock.
  @ffi.Uint32()
  external int timestamp;

  /// Whether something was lost since the last frame handed over, so that
  /// what this one depends on may never have arrived.
  @ffi.Uint32()
  external int afterLoss;

  /// What the encoder is to aim for, in bits a second.
  @ffi.Uint32()
  external int bitRate;
}

/// What became of one call's video. Set `size` first.
final class SipralVideoEvent extends ffi.Struct {
  /// How many bytes of this struct the library filled in.
  @ffi.Size()
  external int size;

  /// The call.
  @ffi.Uint64()
  external int call;

  /// What happened. `SIPRAL_VIDEO_CHANGE_NONE`: nothing left to tell.
  @ffi.Uint32()
  external int change;

  /// Why, for `SIPRAL_VIDEO_CHANGE_FAILED`.
  @ffi.Uint32()
  external int fault;
}

/// Why the library could not be opened, or cannot serve this binding.
final class SipralLoadError extends Error {
  SipralLoadError(this.message);

  /// What went wrong, in a sentence.
  final String message;

  @override
  String toString() => 'sipral: $message';
}

/// The library, opened and checked, with every entry point it has.
///
/// [open] is the only way to get one: it opens the library and asks
/// `sipral_abi_check` whether it can serve the ABI this file was printed
/// from, and throws [SipralLoadError] naming both versions when it
/// cannot, rather than letting whichever call first reads a member
/// that is not there fail instead. Each entry point is looked up the
/// first time it is read.
final class Sipral {
  Sipral._(this.library);

  /// Open the library and check it. [path] names the library file,
  /// or the directory holding it; without one, `SIPRAL_LIBRARY` does,
  /// and without that it is looked for by name where the platform
  /// looks for libraries, or found in the process itself on iOS, where
  /// it is linked in; then beside the program, and last the one this
  /// package carries for the machine ([packagedLibrary]).
  static Sipral open({String? path}) {
    final sipral = Sipral._(_openLibrary(path));
    final status = sipral.abiCheck(abiVersionMajor, abiVersionMinor);
    if (status != SipralStatus.ok) {
      throw SipralLoadError(
        'this build of the library does not implement ABI $abiVersionMajor.$abiVersionMinor, '
        'which this binding was generated against; regenerate the binding or '
        'rebuild the library',
      );
    }
    return sipral;
  }

  /// What the library is called on this platform.
  static String libraryName() {
    if (Platform.isMacOS || Platform.isIOS) return 'libsipral_ffi.dylib';
    if (Platform.isWindows) return 'sipral_ffi.dll';
    return 'libsipral_ffi.so';
  }

  /// The library this package carries for the machine, as a file: null
  /// where it carries none, and in a compiled program, which has no
  /// packages. `dart run sipral:library DIR` puts a copy beside one.
  static String? packagedLibrary() {
    final inPackage = 'native/${ffi.Abi.current()}/${libraryName()}';
    try {
      final uri = Isolate.resolvePackageUriSync(Uri.parse('package:sipral/$inPackage'));
      if (uri == null || !uri.isScheme('file')) return null;
      final file = uri.toFilePath();
      return FileSystemEntity.isFileSync(file) ? file : null;
    } on UnsupportedError {
      return null;
    }
  }

  static ffi.DynamicLibrary _openLibrary(String? path) {
    final named = path ?? Platform.environment['SIPRAL_LIBRARY'];
    if (Platform.isIOS && (named == null || named.isEmpty)) {
      return ffi.DynamicLibrary.process();
    }
    final List<String> candidates;
    if (named != null && named.isNotEmpty) {
      candidates = [
        FileSystemEntity.isDirectorySync(named)
            ? '$named${Platform.pathSeparator}${libraryName()}'
            : named,
      ];
    } else {
      final program = File(Platform.resolvedExecutable).parent.path;
      final beside = '$program${Platform.pathSeparator}${libraryName()}';
      final packaged = packagedLibrary();
      candidates = [
        libraryName(),
        if (FileSystemEntity.isFileSync(beside)) beside,
        if (packaged != null) packaged,
      ];
    }
    Object? refusal;
    for (final candidate in candidates) {
      try {
        return ffi.DynamicLibrary.open(candidate);
      } on ArgumentError catch (refused) {
        refusal = refused.message;
      }
    }
    throw SipralLoadError(
      'could not open ${candidates.last} ($refusal); for a compiled program, '
      '`dart run sipral:library DIR` puts the library in DIR; or build it with '
      '`cargo build --release -p sipral-ffi`, and set SIPRAL_LIBRARY to its path '
      'or its directory',
    );
  }

  /// The library every entry point below is looked up in.
  final ffi.DynamicLibrary library;


  /// The value no live handle ever takes.
  static const int handleNone = 0;

  /// The ABI's major version. Nothing published against one major works
  /// against another; within one, a binding built against a minor works
  /// against a library at that minor or any later one.
  static const int abiVersionMajor = 1;

  /// The ABI's minor version, raised by anything the header gains. Rules:
  /// Versioning section of `docs/08-ffi.md`.
  static const int abiVersionMinor = 18;

  /// The ABI's patch version, raised by a fix that changes no declaration.
  static const int abiVersionPatch = 0;

  /// Bits of SipralCapabilities.transports. A transport this ABI has no
  /// bit for yet reads as absent.
  ///
  /// Derived from SipralTransport's numbers (`1 << (value - 1)`), so the
  /// two numberings never have to be kept in step by hand.
  static const int transportBitUdp = 1;

  /// See SIPRAL_TRANSPORT_BIT_UDP.
  static const int transportBitTcp = 2;

  /// See SIPRAL_TRANSPORT_BIT_UDP.
  static const int transportBitTls = 4;

  /// See SIPRAL_TRANSPORT_BIT_UDP.
  static const int transportBitWs = 8;

  /// See SIPRAL_TRANSPORT_BIT_UDP.
  static const int transportBitWss = 16;

  /// Bits of SipralCapabilities.features.
  static const int featureDtmf = 1;

  /// See SIPRAL_FEATURE_DTMF.
  static const int featureRtcpMux = 2;

  /// See SIPRAL_FEATURE_DTMF.
  static const int featureRecording = 4;

  /// See SIPRAL_FEATURE_DTMF.
  static const int featureMediaStallWatchdog = 8;

  /// See SIPRAL_FEATURE_DTMF.
  static const int featureSrtp = 16;

  /// See SIPRAL_FEATURE_DTMF. RFC 6665 subscriptions and the
  /// dialog-state package a busy lamp field is built on, reached with
  /// sipral_account_subscribe.
  static const int featureSubscriptions = 32;

  /// See SIPRAL_FEATURE_DTMF. Opus is behind a compile-time feature
  /// (libopus is licensed, not written here). Set from the codec catalogue,
  /// not from a crate feature flag. `SIPRAL_CODEC_OPUS` keeps its number either way.
  static const int featureOpus = 64;

  /// DTLS-SRTP (RFC 5764): media keys come from a handshake on the media path.
  ///
  /// Behind a compile-time feature. `SIPRAL_SRTP_DTLS` and
  /// `SIPRAL_SRTP_DTLS_REQUIRED` keep their numbers in a build without it and
  /// answer `SIPRAL_STATUS_NOT_SUPPORTED` there, never an unencrypted call.
  ///
  /// An application that sets one of those policies must also drain
  /// `sipral_media_poll_transmit`; see there.
  static const int featureDtlsSrtp = 128;

  /// See SIPRAL_FEATURE_DTMF. ICE in the full role (RFC 8445), with
  /// consent freshness (RFC 7675) and the SDP attributes of RFC 8839.
  ///
  /// Behind a compile-time feature and off by policy (`docs/06-nat.md`).
  /// `SIPRAL_ICE_OFFERED` and `SIPRAL_ICE_REQUIRED` keep their numbers in a
  /// build without it and answer `SIPRAL_STATUS_NOT_SUPPORTED` there.
  ///
  /// An application that sets one of those policies must also drain
  /// `sipral_media_poll_transmit`; see there.
  static const int featureIce = 256;

  /// See SIPRAL_FEATURE_DTMF. STUN (RFC 8489): a stack created with
  /// `SIPRAL_NAT_STUN` learns its public address and writes it in `Contact`,
  /// `c=` and `m=`. Without the feature, `SIPRAL_NAT_STUN` answers
  /// `SIPRAL_STATUS_NOT_SUPPORTED`.
  static const int featureStun = 512;

  /// See SIPRAL_FEATURE_DTMF. A TURN server over TCP or TLS
  /// (RFC 8656 §3.1): `sipral_stack_config_t::turn_transport` and
  /// `SIPRAL_EVENT_KIND_TURN_STREAM`. Comes with `SIPRAL_FEATURE_ICE`;
  /// without it a non-UDP `turn_transport` answers `SIPRAL_STATUS_NOT_SUPPORTED`.
  static const int featureTurnStream = 1024;

  /// See SIPRAL_FEATURE_DTMF. The built-in audio engine
  /// (`sipral_stack_config_t::audio` = `SIPRAL_AUDIO_DEVICE`, and the
  /// `sipral_audio_*` entry points). Clear where there is no backend (Linux,
  /// Android below API 28); `SIPRAL_AUDIO_DEVICE` then answers
  /// `SIPRAL_STATUS_NOT_SUPPORTED`. On Android it is the phone's answer, read
  /// at call time. This crate's own answer: the engine is not under the facade.
  static const int featureAudioDevice = 2048;

  /// See SIPRAL_FEATURE_DTMF. Caller identity on every call event:
  /// asserted identity behind `trusted_peers` (RFC 3325), `verstat`,
  /// `Privacy`, `Diversion`, `History-Info`, `Answer-Mode`, `Alert-Info`;
  /// end causes (RFC 3326) and `sipral_call_hangup_for`;
  /// `sipral_call_redirect`; an account's `privacy` and `session_timer`.
  static const int featureCallerIdentity = 4096;

  /// See SIPRAL_FEATURE_DTMF. A call follows a network change:
  /// `SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED` and `sipral_call_media_readdress`.
  static const int featureCallReaddress = 8192;

  /// See SIPRAL_FEATURE_DTMF. The redacted, rate-limited log callback
  /// (`sipral_stack_log`) and the state snapshot (`sipral_stack_state_text`).
  /// Set in every build.
  static const int featureLogging = 16384;

  /// See SIPRAL_FEATURE_DTMF. Stack ceilings (`max_dialogs`,
  /// `max_server_transactions`, `diagnostic_decisions`, `diagnostic_records`),
  /// `SIPRAL_STATUS_LIMIT_REACHED`, and the counters in `sipral_counters_t`.
  static const int featureLimits = 32768;

  /// See SIPRAL_FEATURE_DTMF. STIR/SHAKEN (RFC 8224, RFC 8588): signing
  /// (`stir_key`, `stir_certificate_url`) and verification
  /// (`sipral_stack_stir`, `SIPRAL_EVENT_KIND_CALLER_VERIFICATION`,
  /// `sipral_call_stir_certificate`). Behind a compile-time feature, on by default.
  static const int featureStir = 65536;

  /// See SIPRAL_FEATURE_DTMF. SRTP policy and suites per account,
  /// `SIPRAL_SRTP_DTLS_OR_SDES`, `SIPRAL_STATUS_SECURITY_POLICY`, and
  /// `sipral_media_encryption_at`.
  static const int featureSrtpPolicy = 131072;

  /// See SIPRAL_FEATURE_DTMF. In-band signals: DTMF detection
  /// (`sipral_stack_config_t::dtmf_detection`, `sipral_call_dtmf_detection`,
  /// `SIPRAL_EVENT_KIND_IN_BAND_DIGIT`) and generation (`SIPRAL_DTMF_IN_BAND`),
  /// progress and answering-machine detection (`sipral_call_detect_progress`,
  /// `SIPRAL_EVENT_KIND_PROGRESS_DETECTED`), and `sipral_call_consent_tone`.
  static const int featureInBandSignals = 262144;

  /// See SIPRAL_FEATURE_DTMF. Recording formats
  /// (`sipral_media_record_start_with`): mixed or stereo, WAV/RF64,
  /// checkpointed, Ogg Opus with SIPRAL_FEATURE_OPUS; and L16 at 8 and 16 kHz.
  static const int featureRecordingFormats = 524288;

  /// See SIPRAL_FEATURE_DTMF. SIPREC (RFC 7866): `sipral_call_record_to`
  /// and `sipral_media_poll_recording`.
  static const int featureSiprec = 1048576;

  /// See SIPRAL_FEATURE_DTMF. Conference package (RFC 4575,
  /// `sipral_subscription_conference`), focus `isfocus` (RFC 4579,
  /// `sipral_call_conference_uri`), presence publish (RFC 3903) and watch (RFC 3856).
  static const int featureConference = 2097152;

  /// See SIPRAL_FEATURE_DTMF. Real-time text (RFC 4103): `text_address`,
  /// `sipral_media_send_text`, `SIPRAL_EVENT_KIND_TEXT_RECEIVED`.
  static const int featureRealtimeText = 4194304;

  /// See SIPRAL_FEATURE_DTMF. RTP/AVPF with Generic NACK and reduced-size
  /// RTCP (RFC 4585, RFC 5506): `feedback`, reported in `sipral_media_info_t`.
  static const int featureRtcpFeedback = 8388608;

  /// See SIPRAL_FEATURE_DTMF. A local conference of calls on any codec
  /// and rate: `sipral_local_conference_create`,
  /// `SIPRAL_EVENT_KIND_LOCAL_CONFERENCE_CHANGED`.
  static const int featureLocalConference = 16777216;

  /// See SIPRAL_FEATURE_DTMF. The networking component (ABI 1.6):
  /// `sipral_network_start` and the entry points beside it run the
  /// sockets, TLS and RFC 3263 lookups for a stack. Set when this library
  /// was built with sipral-ffi's `network` feature, which the bindings'
  /// packages leave out.
  static const int featureNetwork = 33554432;

  /// The buffer a caller has to bring for one outgoing packet.
  ///
  /// The bound the session builds against, not a path MTU. Checked before
  /// anything is encoded, so a frame is never encoded and then lost.
  static const int mediaPacketBytes = 1500;

  /// The bound for an incoming datagram that RFC 5761 §4 classifies as control.
  ///
  /// Compound RTCP from a peer may exceed the media bound (RFC 3550 sets no
  /// limit). Everything else still gets SIPRAL_MEDIA_PACKET_BYTES; outgoing
  /// RTCP always fits the media bound.
  static const int mediaRtcpBytes = 8192;

  /// Room enough for any address this ABI writes, the NUL included:
  /// `[2001:db8:0000:0000:0000:0000:0000:0001]:65535` and a byte to spare.
  static const int addressBytes = 64;

  /// The transport a stack is created with.
  ///
  /// Never removed from the table; failure stops it, sipral_stack_transport_bind restores
  /// it. Zero in `sipral_account_config_t::transport` and `sipral_call_config_t::transport`
  /// means this one.
  static const int transportMain = 0;

  /// The largest message that crosses in either direction.
  ///
  /// Bounds the parser's work against a hostile peer. Size stream read buffers to this; about
  /// 1500 bytes suffices on a datagram socket.
  static const int messageBytes = 65535;

  /// The longest `sipral_transport_failure_t::detail` accepted. Longer is refused, not cut.
  static const int transportDetailBytes = 1024;

  /// The answer that lets an INVITE through.
  ///
  /// Any other answer refuses. Acceptance is 200, not zero, because zero is
  /// what a binding returns when the listener threw, or what an unfilled
  /// answer leaves; neither may admit a call.
  static const int screenAccept = 200;

  /// The default burst: ten INVITEs from one address at once.
  ///
  /// With SIPRAL_INVITE_LIMIT_EVERY_MS, the floor every stack starts with.
  /// An INVITE past it is answered 480 and counted in
  /// `sipral_counters_t::screened_refused_by_rate`; no event is raised.
  static const int inviteLimitBurst = 10;

  /// The default interval: one more INVITE every two seconds.
  static const int inviteLimitEveryMs = 2000;

  /// The voice-agent preset's burst: 128 at once.
  ///
  /// For a headless service taking every call from one trunk or proxy. Use
  /// with SIPRAL_INVITE_LIMIT_VOICE_AGENT_EVERY_MS. Equal to the default
  /// `max_dialogs`, so a rush hits that ceiling (503) before the rate.
  static const int inviteLimitVoiceAgentBurst = 128;

  /// The voice-agent preset's interval: one more INVITE every 50 ms.
  static const int inviteLimitVoiceAgentEveryMs = 50;

  /// SipralHookedMessage.direction: about to be handed to the transport.
  static const int hookOutgoing = 1;

  /// SipralHookedMessage.direction: just read, not yet parsed.
  static const int hookIncoming = 2;

  /// The answer that lets the message on as it is. Zero, so a callback that failed before
  /// answering changes nothing.
  static const int hookKeep = 0;

  /// The answer that puts the bytes given to `sipral_hooked_message_replace` in the message's
  /// place. With none given, the message goes on as it is.
  static const int hookReplace = 1;

  /// The answer that stops the message: not sent, or not read. A transaction whose message is
  /// dropped retransmits and times out as if it were lost.
  static const int hookDrop = 2;

  /// Bits of `sipral_call_event_t::privacy` and of
  /// `sipral_account_config_t::privacy` (RFC 3323 §4.2): `header`, obscure
  /// the fields that could identify the caller.
  static const int privacyHeader = 1;

  /// `session`: hide the session description from the far end.
  static const int privacySession = 2;

  /// `user`: user-level privacy.
  static const int privacyUser = 4;

  /// `id` (RFC 3325 §9.3): keep the asserted identity inside the trust
  /// domain. What "withhold my number" asks for.
  static const int privacyId = 8;

  /// `critical`: fail the call rather than go without the privacy asked
  /// for.
  static const int privacyCritical = 16;

  /// `none`: no privacy, stated. Read only; an account asks for none by
  /// leaving every bit clear.
  static const int privacyNone = 32;

  /// The longest text sipral_stack_state_text writes, NUL included; a
  /// buffer this size always fits.
  static const int stateTextMax = 16384;

  /// Every struct and union the header declares, with how long tools/abi-gen
  /// worked it out to be on each of the three layouts the ABI ships for:
  /// 64-bit pointers (p64), then 32-bit pointers with 64-bit integers aligned
  /// to four (p32a4, i386) and to eight (p32a8, ARM and Windows x86). A size
  /// test holds this binding's own layout of each record, and the library's
  /// answer from sipral_abi_struct_size, to the number for the layout it runs
  /// on; bindings/c/abi-layout.c holds a C compiler to all three.
  /// Each list is this binding's own length first, then p64, p32a4
  /// and p32a8.
  static Map<String, List<int>> recordLayouts() => {
        'sipral_abi_version_t': [ffi.sizeOf<SipralAbiVersion>(), 24, 20, 20],
        'sipral_capabilities_t': [ffi.sizeOf<SipralCapabilities>(), 24, 16, 16],
        'sipral_counters_t': [ffi.sizeOf<SipralCounters>(), 232, 228, 232],
        'sipral_stack_config_t': [ffi.sizeOf<SipralStackConfig>(), 440, 304, 312],
        'sipral_poll_result_t': [ffi.sizeOf<SipralPollResult>(), 48, 28, 32],
        'sipral_stack_settings_t': [ffi.sizeOf<SipralStackSettings>(), 136, 128, 136],
        'sipral_header_t': [ffi.sizeOf<SipralHeader>(), 32, 16, 16],
        'sipral_account_config_t': [ffi.sizeOf<SipralAccountConfig>(), 544, 312, 320],
        'sipral_call_config_t': [ffi.sizeOf<SipralCallConfig>(), 192, 116, 116],
        'sipral_codec_info_t': [ffi.sizeOf<SipralCodecInfo>(), 32, 28, 28],
        'sipral_codec_candidate_t': [ffi.sizeOf<SipralCodecCandidate>(), 24, 20, 20],
        'sipral_path_candidate_t': [ffi.sizeOf<SipralPathCandidate>(), 88, 60, 64],
        'sipral_media_info_t': [ffi.sizeOf<SipralMediaInfo>(), 104, 92, 96],
        'sipral_stream_stats_t': [ffi.sizeOf<SipralStreamStats>(), 360, 344, 360],
        'sipral_media_packet_t': [ffi.sizeOf<SipralMediaPacket>(), 64, 36, 36],
        'sipral_processor_frame_t': [ffi.sizeOf<SipralProcessorFrame>(), 64, 32, 32],
        'sipral_transmit_t': [ffi.sizeOf<SipralTransmit>(), 88, 48, 48],
        'sipral_transport_failure_t': [ffi.sizeOf<SipralTransportFailure>(), 40, 24, 24],
        'sipral_stream_opening_t': [ffi.sizeOf<SipralStreamOpening>(), 80, 44, 44],
        'sipral_registration_event_t': [ffi.sizeOf<SipralRegistrationEvent>(), 40, 36, 40],
        'sipral_call_event_t': [ffi.sizeOf<SipralCallEvent>(), 328, 208, 216],
        'sipral_transfer_event_t': [ffi.sizeOf<SipralTransferEvent>(), 24, 16, 16],
        'sipral_media_event_t': [ffi.sizeOf<SipralMediaEvent>(), 96, 80, 80],
        'sipral_recovery_event_t': [ffi.sizeOf<SipralRecoveryEvent>(), 16, 16, 16],
        'sipral_transport_wanted_event_t': [ffi.sizeOf<SipralTransportWantedEvent>(), 88, 44, 44],
        'sipral_subscription_event_t': [ffi.sizeOf<SipralSubscriptionEvent>(), 56, 56, 56],
        'sipral_announce_event_t': [ffi.sizeOf<SipralAnnounceEvent>(), 16, 16, 16],
        'sipral_resolve_event_t': [ffi.sizeOf<SipralResolveEvent>(), 32, 24, 24],
        'sipral_message_event_t': [ffi.sizeOf<SipralMessageEvent>(), 96, 64, 64],
        'sipral_nat_event_t': [ffi.sizeOf<SipralNatEvent>(), 64, 40, 40],
        'sipral_nat_relay_event_t': [ffi.sizeOf<SipralNatRelayEvent>(), 72, 40, 40],
        'sipral_referral_event_t': [ffi.sizeOf<SipralReferralEvent>(), 40, 24, 24],
        'sipral_turn_stream_event_t': [ffi.sizeOf<SipralTurnStreamEvent>(), 40, 24, 24],
        'sipral_audio_event_t': [ffi.sizeOf<SipralAudioEvent>(), 20, 20, 20],
        'sipral_stun_server_event_t': [ffi.sizeOf<SipralStunServerEvent>(), 40, 20, 20],
        'sipral_verification_event_t': [ffi.sizeOf<SipralVerificationEvent>(), 96, 60, 60],
        'sipral_progress_event_t': [ffi.sizeOf<SipralProgressEvent>(), 80, 80, 80],
        'sipral_conference_event_t': [ffi.sizeOf<SipralConferenceEvent>(), 24, 20, 24],
        'sipral_text_event_t': [ffi.sizeOf<SipralTextEvent>(), 24, 12, 12],
        'sipral_presence_event_t': [ffi.sizeOf<SipralPresenceEvent>(), 88, 64, 72],
        'sipral_transport_failed_event_t': [ffi.sizeOf<SipralTransportFailedEvent>(), 32, 24, 24],
        'sipral_local_conference_event_t': [ffi.sizeOf<SipralLocalConferenceEvent>(), 40, 40, 40],
        'sipral_locate_event_t': [ffi.sizeOf<SipralLocateEvent>(), 48, 32, 32],
        'sipral_challenge_event_t': [ffi.sizeOf<SipralChallengeEvent>(), 40, 20, 20],
        'sipral_token_event_t': [ffi.sizeOf<SipralTokenEvent>(), 88, 48, 48],
        'sipral_network_test_event_t': [ffi.sizeOf<SipralNetworkTestEvent>(), 104, 88, 88],
        'sipral_event_payload_t': [ffi.sizeOf<SipralEventPayload>(), 328, 208, 216],
        'sipral_event_t': [ffi.sizeOf<SipralEvent>(), 384, 248, 264],
        'sipral_suspending_t': [ffi.sizeOf<SipralSuspending>(), 32, 16, 16],
        'sipral_screen_request_t': [ffi.sizeOf<SipralScreenRequest>(), 48, 28, 32],
        'sipral_hooked_message_t': [ffi.sizeOf<SipralHookedMessage>(), 56, 36, 40],
        'sipral_subscribe_config_t': [ffi.sizeOf<SipralSubscribeConfig>(), 88, 48, 48],
        'sipral_watched_dialog_t': [ffi.sizeOf<SipralWatchedDialog>(), 32, 28, 32],
        'sipral_push_echo_t': [ffi.sizeOf<SipralPushEcho>(), 24, 20, 24],
        'sipral_audio_device_t': [ffi.sizeOf<SipralAudioDevice>(), 32, 28, 28],
        'sipral_audio_info_t': [ffi.sizeOf<SipralAudioInfo>(), 48, 44, 48],
        'sipral_audio_transmit_t': [ffi.sizeOf<SipralAudioTransmit>(), 56, 36, 40],
        'sipral_log_record_t': [ffi.sizeOf<SipralLogRecord>(), 64, 40, 48],
        'sipral_stir_config_t': [ffi.sizeOf<SipralStirConfig>(), 56, 44, 48],
        'sipral_stream_encryption_t': [ffi.sizeOf<SipralStreamEncryption>(), 32, 28, 28],
        'sipral_progress_config_t': [ffi.sizeOf<SipralProgressConfig>(), 72, 68, 68],
        'sipral_consent_tone_t': [ffi.sizeOf<SipralConsentTone>(), 32, 28, 28],
        'sipral_recording_options_t': [ffi.sizeOf<SipralRecordingOptions>(), 32, 28, 28],
        'sipral_conference_t': [ffi.sizeOf<SipralConference>(), 32, 28, 28],
        'sipral_conference_user_t': [ffi.sizeOf<SipralConferenceUser>(), 24, 20, 20],
        'sipral_presence_t': [ffi.sizeOf<SipralPresence>(), 32, 20, 20],
        'sipral_record_config_t': [ffi.sizeOf<SipralRecordConfig>(), 80, 40, 40],
        'sipral_local_conference_config_t': [ffi.sizeOf<SipralLocalConferenceConfig>(), 24, 20, 20],
        'sipral_local_conference_info_t': [ffi.sizeOf<SipralLocalConferenceInfo>(), 56, 48, 48],
        'sipral_local_conference_member_t': [ffi.sizeOf<SipralLocalConferenceMember>(), 40, 36, 40],
        'sipral_pinned_certificate_t': [ffi.sizeOf<SipralPinnedCertificate>(), 40, 36, 40],
        'sipral_network_test_config_t': [ffi.sizeOf<SipralNetworkTestConfig>(), 48, 36, 40],
        'sipral_isup_t': [ffi.sizeOf<SipralIsup>(), 80, 76, 76],
        'sipral_network_config_t': [ffi.sizeOf<SipralNetworkConfig>(), 216, 124, 124],
        'sipral_video_config_t': [ffi.sizeOf<SipralVideoConfig>(), 56, 36, 36],
        'sipral_video_info_t': [ffi.sizeOf<SipralVideoInfo>(), 56, 52, 56],
        'sipral_video_stats_t': [ffi.sizeOf<SipralVideoStats>(), 104, 100, 104],
        'sipral_video_packet_t': [ffi.sizeOf<SipralVideoPacket>(), 88, 60, 64],
        'sipral_video_frame_t': [ffi.sizeOf<SipralVideoFrame>(), 72, 56, 56],
        'sipral_video_event_t': [ffi.sizeOf<SipralVideoEvent>(), 24, 20, 24],
      };

  /// Copy the calling thread's last error message into `buffer`.
  ///
  /// UTF-8 with a trailing NUL. `out_needed`, when not null, always receives
  /// the size including the NUL; a null buffer with capacity zero returns
  /// it with `SIPRAL_STATUS_BUFFER_TOO_SMALL`. A buffer too small gets
  /// nothing, never a truncated message.
  ///
  /// It describes this thread's last call: the next call replaces it, a
  /// success empties it, and this call leaves it alone.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or null with a capacity
  /// of zero, and `out_needed` must point to one `size_t` or be null.
  late final int Function(ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) lastErrorMessage = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_last_error_message');

  /// The short name of a status code, as a static NUL-terminated string, or
  /// null for a number that is not a status code.
  ///
  /// The string belongs to the library and lives as long as it is loaded.
  /// It is meant for a log line; the last error is the sentence for a human.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns, and is safe to call from any thread.
  late final ffi.Pointer<ffi.Char> Function(int status) statusName = library.lookupFunction<
      ffi.Pointer<ffi.Char> Function(ffi.Int32 status),
      ffi.Pointer<ffi.Char> Function(int status)>('sipral_status_name');

  /// Report the ABI version this library provides.
  ///
  /// Safety
  ///
  /// `out_version` must point at a `sipral_abi_version_t` whose `size`
  /// member says how long it is.
  late final int Function(ffi.Pointer<SipralAbiVersion> outVersion) abiVersion = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<SipralAbiVersion> outVersion),
      int Function(ffi.Pointer<SipralAbiVersion> outVersion)>('sipral_abi_version');

  /// Whether this library can serve a binding generated against
  /// `major`.`minor`: same major and a minor no later than this library's.
  /// Called once at load, before anything else.
  ///
  /// `SIPRAL_STATUS_UNSUPPORTED_VERSION` otherwise, with a last error naming
  /// both versions. The patch never changes a declaration, so it is not asked.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns, and is safe to call from any thread.
  late final int Function(int major, int minor) abiCheck = library.lookupFunction<
      ffi.Int32 Function(ffi.Uint32 major, ffi.Uint32 minor),
      int Function(int major, int minor)>('sipral_abi_check');

  /// How many bytes this build compiled one of the ABI's structs to.
  ///
  /// `name` is the header's type name, e.g. `sipral_stack_config_t`. An
  /// unknown name is `SIPRAL_STATUS_INVALID_ARGUMENT`. Lets a binding detect
  /// a header mismatch at load.
  ///
  /// Safety
  ///
  /// `name` must be readable for `name_len` bytes, and `out_size` must
  /// point at one `size_t`.
  late final int Function(ffi.Pointer<ffi.Char> name, int nameLen, ffi.Pointer<ffi.Size> outSize) abiStructSize = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Char> name, ffi.Size nameLen, ffi.Pointer<ffi.Size> outSize),
      int Function(ffi.Pointer<ffi.Char> name, int nameLen, ffi.Pointer<ffi.Size> outSize)>('sipral_abi_struct_size');

  /// How many of the ABI's structs carry a `size` member.
  /// Compare it with the caller's own list of structs, so a struct added to
  /// the ABI is not missed by `sipral_abi_struct_size` checks.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(ffi.Pointer<ffi.Size> outCount) abiVersionedCount = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Size> outCount),
      int Function(ffi.Pointer<ffi.Size> outCount)>('sipral_abi_versioned_count');

  /// What this build of the library can do, in one call.
  ///
  /// Answers the same before and after any stack exists. Safe from any
  /// thread, including the event callback.
  ///
  /// Safety
  ///
  /// `out_capabilities` must point at a `sipral_capabilities_t` whose
  /// `size` member says how long it is.
  late final int Function(ffi.Pointer<SipralCapabilities> outCapabilities) capabilities = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<SipralCapabilities> outCapabilities),
      int Function(ffi.Pointer<SipralCapabilities> outCapabilities)>('sipral_capabilities');

  /// Create a stack, and write its handle to `out_stack`.
  ///
  /// The handle is written only on `SIPRAL_STATUS_OK` and must be freed with
  /// sipral_stack_destroy. A process holds 256 stacks; the next is
  /// `SIPRAL_STATUS_EXHAUSTED` until one is destroyed and no poll still runs on it.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_stack_config_t` whose `size` member
  /// says how long it is, with every pointer in it readable for the length
  /// beside it, and `out_stack` at one `sipral_handle_t`.
  late final int Function(ffi.Pointer<SipralStackConfig> config, ffi.Pointer<SipralHandle> outStack) stackCreate = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<SipralStackConfig> config, ffi.Pointer<SipralHandle> outStack),
      int Function(ffi.Pointer<SipralStackConfig> config, ffi.Pointer<SipralHandle> outStack)>('sipral_stack_create');

  /// Read back what a stack is running with, defaults filled in.
  ///
  /// Safety
  ///
  /// `out_settings` must point at a `sipral_stack_settings_t` whose `size`
  /// member says how long it is.
  late final int Function(int stack, ffi.Pointer<SipralStackSettings> outSettings) stackSettings = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralStackSettings> outSettings),
      int Function(int stack, ffi.Pointer<SipralStackSettings> outSettings)>('sipral_stack_settings');

  /// Destroy a stack. The handle is dead on return; a second destroy is
  /// `SIPRAL_STATUS_STALE_HANDLE`. Safe inside the callback. Inside a frame of one
  /// of its calls it is `SIPRAL_STATUS_BUSY`. Nothing is sent: hang up, unmap and
  /// send what `sipral_stack_poll_farewell` and `sipral_stack_poll_stun` give
  /// first, or TURN relays linger up to ten minutes.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value. Reads no memory the caller owns.
  late final int Function(int stack) stackDestroy = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack),
      int Function(int stack)>('sipral_stack_destroy');

  /// Let the stack do its work, and deliver what it has to say.
  ///
  /// `now_ms` is the caller's monotonic clock in milliseconds; more than fifty
  /// behind is `SIPRAL_STATUS_CLOCK_BEHIND`. The callback runs inside this call,
  /// on this thread, with nothing held. `result` may be null. Drain
  /// `sipral_stack_poll_transmit` after every poll (`docs/08-ffi.md`).
  ///
  /// Safety
  ///
  /// `result` must be null or point at a `sipral_poll_result_t` whose `size`
  /// member says how long it is.
  late final int Function(int stack, int nowMs, ffi.Pointer<SipralPollResult> result) stackPoll = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 nowMs, ffi.Pointer<SipralPollResult> result),
      int Function(int stack, int nowMs, ffi.Pointer<SipralPollResult> result)>('sipral_stack_poll');

  /// D3's health counters for one stack, since it was created.
  /// One struct copy, cheap enough to sample on a timer.
  ///
  /// Safety
  ///
  /// `out_counters` must point at a `sipral_counters_t` whose `size` member
  /// says how long it is.
  late final int Function(int stack, ffi.Pointer<SipralCounters> outCounters) stackCounters = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralCounters> outCounters),
      int Function(int stack, ffi.Pointer<SipralCounters> outCounters)>('sipral_stack_counters');

  /// Install, replace, or remove the screening policy for one stack.
  ///
  /// Every INVITE that passes sipral_stack_invite_limit reaches this
  /// callback before ringing, before `SIPRAL_EVENT_KIND_INCOMING_CALL` and
  /// before a call handle exists. A refused INVITE gets the named status
  /// (500 if it does not refuse) and is forgotten: no event, no handle. One
  /// answered `SIPRAL_SCREEN_ACCEPT` arrives as with no policy.
  ///
  /// `NULL` removes the policy. A second call replaces the first, on this
  /// stack only.
  ///
  /// The no re-entry and no unwind rules are on SipralScreenCallback.
  ///
  /// Safety
  ///
  /// `callback`, when not null, is called on whichever thread is feeding
  /// this stack bytes, while the policy is installed. `user_data` is handed
  /// back untouched and never read here.
  ///
  /// **`user_data` must outlive the last call, which may come after
  /// `sipral_stack_destroy` returns:** a receive already running on another
  /// thread holds its own share of the stack and still asks the policy. Free
  /// it once no thread is inside this stack. Replacing or removing the
  /// policy takes the lock, so once it returns the old callback is not asked
  /// again.
  late final int Function(int stack, ffi.Pointer<ffi.NativeFunction<SipralScreenCallback>> callback, ffi.Pointer<ffi.Void> userData) stackScreen = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.NativeFunction<SipralScreenCallback>> callback, ffi.Pointer<ffi.Void> userData),
      int Function(int stack, ffi.Pointer<ffi.NativeFunction<SipralScreenCallback>> callback, ffi.Pointer<ffi.Void> userData)>('sipral_stack_screen');

  /// How fast one source address may offer this stack an INVITE (A8).
  ///
  /// `burst` calls from one address pass at once; one more is earned every
  /// `every_ms` (see Rate). The default is ten, then one every 2000 ms;
  /// loose because most legitimate calls come from the registrar's address.
  ///
  /// A zero `burst` or zero `every_ms` is `SIPRAL_STATUS_INVALID_ARGUMENT`
  /// and changes nothing: one admits no call, the other never limits.
  ///
  /// The floor is checked before sipral_stack_screen's policy: a source
  /// past it never reaches the callback and is counted in
  /// `screened_refused_by_rate` or `screened_refused_by_crowding`.
  ///
  /// **It counts by source address.** An INVITE on a byte stream bound
  /// without a far end has no address and always passes to the policy (where
  /// SipralScreenRequest.source is null). Naming `remote` in
  /// `sipral_stack_transport_bind` puts a stream under this floor.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int everyMs, int burst) stackInviteLimit = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 everyMs, ffi.Uint32 burst),
      int Function(int stack, int everyMs, int burst)>('sipral_stack_invite_limit');

  /// Install, replace, or remove the message hook for one stack.
  ///
  /// Every SIP message this stack sends passes the callback just before it is handed to the
  /// transport, retransmissions included, and every message it receives passes it just after
  /// it arrives, before it is read: a datagram whole, a byte stream one framed message at a
  /// time. Keep-alives are not messages and never reach it. `docs/03-core-signalling.md`,
  /// "A message hook".
  ///
  /// `NULL` removes the hook. A second call replaces the first, on this stack only.
  ///
  /// The no re-entry and no unwind rules are on SipralMessageHookCallback.
  ///
  /// Safety
  ///
  /// `callback`, when not null, is called on whichever thread is inside this stack, while the
  /// hook is installed. `user_data` is handed back untouched and never read here.
  ///
  /// **`user_data` must outlive the last call, which may come after `sipral_stack_destroy`
  /// returns:** an entry point already running on another thread holds its own share of the
  /// stack. Replacing or removing the hook takes the lock, so once it returns the old callback
  /// is not called again.
  late final int Function(int stack, ffi.Pointer<ffi.NativeFunction<SipralMessageHookCallback>> callback, ffi.Pointer<ffi.Void> userData) stackMessageHook = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.NativeFunction<SipralMessageHookCallback>> callback, ffi.Pointer<ffi.Void> userData),
      int Function(int stack, ffi.Pointer<ffi.NativeFunction<SipralMessageHookCallback>> callback, ffi.Pointer<ffi.Void> userData)>('sipral_stack_message_hook');

  /// Hand the message hook the bytes to use instead of the message it was called with; the
  /// callback then answers `SIPRAL_HOOK_REPLACE`. The bytes are copied, so they need to live
  /// only for this call. `Content-Length` must match the body: an outgoing message is sent as
  /// it is given, an incoming one is read as if it had arrived so. A second call replaces the
  /// first.
  ///
  /// The replacement belongs to the hook running on the calling thread, so it names no message:
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` when no hook is running on this thread, or `bytes` is null
  /// or empty. An empty message replaces nothing: a hook that wants one gone answers
  /// `SIPRAL_HOOK_DROP`.
  ///
  /// Safety
  ///
  /// Call it only from inside a SipralMessageHookCallback. `bytes` must point at `bytes_len`
  /// readable bytes.
  late final int Function(ffi.Pointer<ffi.Uint8> bytes, int bytesLen) hookedMessageReplace = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> bytes, ffi.Size bytesLen),
      int Function(ffi.Pointer<ffi.Uint8> bytes, int bytesLen)>('sipral_hooked_message_replace');

  /// Watch something at the far end.
  ///
  /// One SUBSCRIBE is queued on `account`'s transport and address, and the
  /// handle names the subscription until it ends.
  /// `SIPRAL_EVENT_KIND_SUBSCRIPTION_CHANGED` reports each step. It
  /// refreshes and retries recoverable failures under the same handle;
  /// sipral_subscription_end or an end with no retry finishes it.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_subscribe_config_t` whose `size`
  /// member says how long it is, with every pointer in it readable for the
  /// length beside it. `out_subscription` must point at one
  /// `sipral_handle_t`.
  late final int Function(int stack, int account, ffi.Pointer<SipralSubscribeConfig> config, ffi.Pointer<SipralHandle> outSubscription, int nowMs) accountSubscribe = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<SipralSubscribeConfig> config, ffi.Pointer<SipralHandle> outSubscription, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<SipralSubscribeConfig> config, ffi.Pointer<SipralHandle> outSubscription, int nowMs)>('sipral_account_subscribe');

  /// Give a subscription up with `Expires: 0` (§4.1.2.3).
  ///
  /// It stays live until the closing NOTIFY completes (§4.4.1);
  /// `SIPRAL_EVENT_KIND_SUBSCRIPTION_CHANGED` with
  /// `SIPRAL_SUBSCRIPTION_END_UNSUBSCRIBED` says when. Without a dialog yet
  /// it ends at once. The handle is usable until that event.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int subscription, int nowMs) subscriptionEnd = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Uint64 nowMs),
      int Function(int stack, int subscription, int nowMs)>('sipral_subscription_end');

  /// Where a subscription is, without waiting for its next event.
  /// SipralSubscriptionState.unknown, with `SIPRAL_STATUS_OK`, for a
  /// handle that names nothing, as an ended one does.
  ///
  /// Safety
  ///
  /// `out_state` must point at one `uint32_t`.
  late final int Function(int stack, int subscription, ffi.Pointer<ffi.Uint32> outState) subscriptionState = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Pointer<ffi.Uint32> outState),
      int Function(int stack, int subscription, ffi.Pointer<ffi.Uint32> outState)>('sipral_subscription_state');

  /// What a lamp for this subscription should show: RFC 4235 §3.7.2's
  /// virtual state machine over every known dialog, ringing beating
  /// settled, SipralDialogPhase.idle once all ended. The dialog
  /// functions below give the detail.
  ///
  /// `SIPRAL_STATUS_NOT_SUPPORTED` for a subscription with no dialog state:
  /// another package, or not live (its last notification is stale).
  ///
  /// Safety
  ///
  /// `out_phase` must point at one `uint32_t`.
  late final int Function(int stack, int subscription, ffi.Pointer<ffi.Uint32> outPhase) subscriptionLamp = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Pointer<ffi.Uint32> outPhase),
      int Function(int stack, int subscription, ffi.Pointer<ffi.Uint32> outPhase)>('sipral_subscription_lamp');

  /// How many dialogs this subscription has been told about, in order first
  /// heard. Indexes hold only until the next notification, which drops
  /// ended dialogs; read again on each
  /// SIPRAL_EVENT_KIND_NOTIFIED.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(int stack, int subscription, ffi.Pointer<ffi.Size> outCount) subscriptionDialogCount = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Pointer<ffi.Size> outCount),
      int Function(int stack, int subscription, ffi.Pointer<ffi.Size> outCount)>('sipral_subscription_dialog_count');

  /// One of them, by index.
  ///
  /// Safety
  ///
  /// `out_dialog` must point at a `sipral_watched_dialog_t` whose `size`
  /// member says how long it is.
  late final int Function(int stack, int subscription, int index, ffi.Pointer<SipralWatchedDialog> outDialog) subscriptionDialogAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Size index, ffi.Pointer<SipralWatchedDialog> outDialog),
      int Function(int stack, int subscription, int index, ffi.Pointer<SipralWatchedDialog> outDialog)>('sipral_subscription_dialog_at');

  /// A piece of text about one of them, copied into the caller's buffer.
  ///
  /// `out_needed` always receives the size with the trailing NUL; ask with
  /// `capacity` zero, then with room. Too small a buffer is
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL`, nothing written. A piece the notifier
  /// did not send is just the NUL.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// capacity of zero, and `out_needed` must point at one `size_t` or be
  /// null.
  late final int Function(int stack, int subscription, int index, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) subscriptionDialogText = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Size index, ffi.Uint32 which, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, int subscription, int index, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_subscription_dialog_text');

  /// Send an instant message outside any dialog (RFC 3428 §3).
  ///
  /// The handle written back names the send until
  /// `SIPRAL_EVENT_KIND_MESSAGE_SENT` reports its outcome, even a transport
  /// failure. `body` is taken as raw bytes.
  ///
  /// Safety
  ///
  /// `target` and `content_type` must be readable for their lengths, and
  /// UTF-8. `body` must be readable for `body_len` bytes, or null with a
  /// length of zero. `out_message` must point at one `sipral_handle_t`.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Char> target, int targetLen, ffi.Pointer<ffi.Char> contentType, int contentTypeLen, ffi.Pointer<ffi.Uint8> body, int bodyLen, ffi.Pointer<SipralHandle> outMessage, int nowMs) accountMessage = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Char> target, ffi.Size targetLen, ffi.Pointer<ffi.Char> contentType, ffi.Size contentTypeLen, ffi.Pointer<ffi.Uint8> body, ffi.Size bodyLen, ffi.Pointer<SipralHandle> outMessage, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Char> target, int targetLen, ffi.Pointer<ffi.Char> contentType, int contentTypeLen, ffi.Pointer<ffi.Uint8> body, int bodyLen, ffi.Pointer<SipralHandle> outMessage, int nowMs)>('sipral_account_message');

  /// A call is expected on this account, announced by a push (C2).
  ///
  /// `caller` is the SIP URI the push named. The binding is refreshed at
  /// once (§4.1.3); with no transport bound yet, the REGISTER goes when one
  /// is. Without a registrar, only the matching happens.
  ///
  /// Exactly one of the two outputs names something:
  ///
  /// - `out_announcement` when nothing arrived yet. The matching INVITE
  ///   raises `SIPRAL_EVENT_KIND_CALL_ANNOUNCED` right before its
  ///   `SIPRAL_EVENT_KIND_INCOMING_CALL`, or
  ///   `SIPRAL_EVENT_KIND_ANNOUNCED_CALL_MISSING` if none comes.
  /// - `out_call` when the INVITE beat the push. If the incoming-call event
  ///   was already delivered, this is the only report of the match.
  ///
  /// Safety
  ///
  /// `caller` must be readable for `caller_len` bytes, and each of
  /// `out_announcement` and `out_call` must point at one `sipral_handle_t`.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Char> caller, int callerLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs) accountAnnounce = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Char> caller, ffi.Size callerLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Char> caller, int callerLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs)>('sipral_account_announce');

  /// `sipral_account_announce`, with the `Call-ID` the push carried (ABI
  /// 1.3).
  ///
  /// A proxy that holds the INVITE while it pushes (RFC 8599 §5.6.2) can
  /// put the INVITE's `Call-ID` in the push. Given here, the INVITE with
  /// that `Call-ID` on this account is the announced call, whoever its
  /// `From` names; when none carries it, the caller decides, as in
  /// `sipral_account_announce`. Compared as written, case and all. A
  /// `call_id_len` of zero is `sipral_account_announce` exactly, whatever
  /// the pointer.
  ///
  /// Safety
  ///
  /// `caller` must be readable for `caller_len` bytes, `call_id` for
  /// `call_id_len` bytes or be null with a length of zero, and each of
  /// `out_announcement` and `out_call` must point at one `sipral_handle_t`.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Char> caller, int callerLen, ffi.Pointer<ffi.Char> callId, int callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs) accountAnnounceCall = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Char> caller, ffi.Size callerLen, ffi.Pointer<ffi.Char> callId, ffi.Size callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Char> caller, int callerLen, ffi.Pointer<ffi.Char> callId, int callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs)>('sipral_account_announce_call');

  /// A call is expected on this account from a caller the push did not
  /// name (ABI 1.7): a push with no payload (RFC 8599 §13), or one whose
  /// sealed payload would not open, which the platform still makes the
  /// application show as a call.
  ///
  /// The INVITE with `call_id` on this account is the announced call when
  /// one carries it; else the oldest INVITE on the account that no
  /// announcement naming its caller takes, since one that names the caller
  /// always goes first. Two calls ringing together on the account may be
  /// matched the other way round: nothing in such a push tells them apart.
  /// A `call_id_len` of zero means the push carried none, whatever the
  /// pointer. The binding refresh and the two outputs are those of
  /// `sipral_account_announce`.
  ///
  /// Safety
  ///
  /// `call_id` must be readable for `call_id_len` bytes or be null with a
  /// length of zero, and each of `out_announcement` and `out_call` must
  /// point at one `sipral_handle_t`.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Char> callId, int callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs) accountAnnounceAny = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Char> callId, ffi.Size callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Char> callId, int callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs)>('sipral_account_announce_any');

  /// A call is expected on any of this stack's accounts, announced by a
  /// push (ABI 1.14): one push token shared by several accounts, which
  /// cannot say which of them the call is for, or says so only by the
  /// address of record the proxy saw in the INVITE's `To`.
  ///
  /// `target` is that address of record when the push carried one. It
  /// narrows the wait to the accounts with that address of record, user
  /// and host compared as a caller's are; when none has it, or
  /// `target_len` is zero, the call is expected on every account. Each
  /// account it is expected on has its binding refreshed.
  ///
  /// `caller` and `call_id` are those of `sipral_account_announce_call`;
  /// a `caller_len` of zero means the push named nobody, as
  /// `sipral_account_announce_any`. The INVITE on any of the accounts
  /// fulfils the one announcement: `SIPRAL_EVENT_KIND_CALL_ANNOUNCED` comes
  /// once, right before its `SIPRAL_EVENT_KIND_INCOMING_CALL`, which names
  /// the account it came to, and `SIPRAL_EVENT_KIND_ANNOUNCED_CALL_MISSING`
  /// at most once. The two outputs are those of `sipral_account_announce`.
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` on a stack with no account.
  ///
  /// Safety
  ///
  /// `target`, `caller` and `call_id` must each be readable for the length
  /// beside it or be null with a length of zero, and each of
  /// `out_announcement` and `out_call` must point at one `sipral_handle_t`.
  late final int Function(int stack, ffi.Pointer<ffi.Char> target, int targetLen, ffi.Pointer<ffi.Char> caller, int callerLen, ffi.Pointer<ffi.Char> callId, int callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs) stackAnnounce = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> target, ffi.Size targetLen, ffi.Pointer<ffi.Char> caller, ffi.Size callerLen, ffi.Pointer<ffi.Char> callId, ffi.Size callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Char> target, int targetLen, ffi.Pointer<ffi.Char> caller, int callerLen, ffi.Pointer<ffi.Char> callId, int callIdLen, ffi.Pointer<SipralHandle> outAnnouncement, ffi.Pointer<SipralHandle> outCall, int nowMs)>('sipral_stack_announce');

  /// Refresh the binding now, without announcing anything (C3).
  ///
  /// For a proxy's periodic wake-up (RFC 8599 §5.5). A push proves the path
  /// works, so any back-off from an earlier outage is dropped.
  ///
  /// `SIPRAL_STATUS_OK` without sending when a REGISTER is in flight or the
  /// failure is permanent (retrying a refused password locks accounts out).
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for an account that never registers.
  /// With no transport bound yet the failure is reported, and the refresh
  /// goes out once one is.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int account, int nowMs) accountRefreshBinding = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Uint64 nowMs),
      int Function(int stack, int account, int nowMs)>('sipral_account_refresh_binding');

  /// Stop expecting an announced call. `SIPRAL_STATUS_WRONG_STATE` when it
  /// was already fulfilled or expired; the event and this call can cross.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int announcement) announcementForget = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle announcement),
      int Function(int stack, int announcement)>('sipral_announcement_forget');

  /// What the registrar said about push in its 2xx to REGISTER.
  /// `SIPRAL_STATUS_NOT_SUPPORTED` when the account did not ask for push or
  /// has no standing binding.
  ///
  /// Safety
  ///
  /// `out_echo` must point at a `sipral_push_echo_t` whose `size` member
  /// says how long it is.
  late final int Function(int stack, int account, ffi.Pointer<SipralPushEcho> outEcho) accountPushEcho = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<SipralPushEcho> outEcho),
      int Function(int stack, int account, ffi.Pointer<SipralPushEcho> outEcho)>('sipral_account_push_echo');

  /// Configure an account and write its handle to `out_account`. Nothing is
  /// sent. It lives until sipral_account_remove or the stack's end.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_account_config_t` whose `size` member
  /// says how long it is, with every pointer in it readable for the length
  /// beside it, and `out_account` at one `sipral_handle_t`.
  late final int Function(int stack, ffi.Pointer<SipralAccountConfig> config, ffi.Pointer<SipralHandle> outAccount) accountAdd = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralAccountConfig> config, ffi.Pointer<SipralHandle> outAccount),
      int Function(int stack, ffi.Pointer<SipralAccountConfig> config, ffi.Pointer<SipralHandle> outAccount)>('sipral_account_add');

  /// Forget an account and everything scheduled for it. Nothing is sent: its
  /// registrar may be unreachable. Call sipral_account_unregister first
  /// to give the binding up. The account's subscriptions go with it, with no
  /// event; end one at the notifier first with `sipral_subscription_end`.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int account) accountRemove = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account),
      int Function(int stack, int account)>('sipral_account_remove');

  /// Register, and keep the binding alive until told otherwise.
  ///
  /// Refreshes, credential retries and back-off happen on their own until
  /// sipral_account_unregister or a refusal retrying cannot fix. Each
  /// step arrives as `SIPRAL_EVENT_KIND_REGISTRATION_CHANGED`. An account
  /// with no registrar gets `SIPRAL_STATUS_INVALID_ARGUMENT`, nothing sent.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int account, int nowMs) accountRegister = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Uint64 nowMs),
      int Function(int stack, int account, int nowMs)>('sipral_account_register');

  /// Give the binding up: a REGISTER with `Expires: 0` (§10.2.2).
  ///
  /// Only this device's binding: `Contact: *` would remove every binding of
  /// the address of record. An account with no registrar is refused as
  /// `sipral_account_register` refuses it.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int account, int nowMs) accountUnregister = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Uint64 nowMs),
      int Function(int stack, int account, int nowMs)>('sipral_account_unregister');

  /// Where an account's registration is, as a `SipralRegistrationState`;
  /// always `SIPRAL_REGISTRATION_STATE_NOT_REGISTERING` with no registrar.
  ///
  /// Safety
  ///
  /// `out_state` must point at one `uint32_t`.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Uint32> outState) accountRegistrationState = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Uint32> outState),
      int Function(int stack, int account, ffi.Pointer<ffi.Uint32> outState)>('sipral_account_registration_state');

  /// Give an account the OAuth 2.0 access token its server asked for
  /// (RFC 8898), replacing any it had. A `token_len` of zero removes it; a
  /// password stays.
  ///
  /// Answers `SIPRAL_EVENT_KIND_TOKEN_REQUIRED`, or renews ahead of expiry.
  /// From the next request, a `Bearer` challenge from the account's own
  /// server (and every request its cached challenge covers) gets
  /// `Authorization: Bearer <token>` (RFC 6750 §2.1); with `Digest` and
  /// `Bearer` offered for one realm, the token answers. A refused token is
  /// never resent. Nothing is sent now; a registration that failed for want
  /// of a token restarts with `sipral_account_register`.
  ///
  /// The application fetches tokens. The token is copied, kept out of logs
  /// and diagnostics, and wiped when replaced. A token that is not RFC 6750
  /// §2.1's `b64token` is `SIPRAL_STATUS_INVALID_ARGUMENT`, nothing changed,
  /// the error not describing it.
  ///
  /// Safety
  ///
  /// `token` must be readable for `token_len` bytes, or be null with a
  /// length of zero.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Char> token, int tokenLen) accountSetAccessToken = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Char> token, ffi.Size tokenLen),
      int Function(int stack, int account, ffi.Pointer<ffi.Char> token, int tokenLen)>('sipral_account_set_access_token');

  /// Test the network before a call: STUN, TURN, the account's server and,
  /// with an echo call, the audio path (ABI 1.2). The result arrives from a
  /// later `sipral_stack_poll` as `SIPRAL_EVENT_KIND_NETWORK_TEST` carrying
  /// `*out_test`. Tests may run side by side.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` for a `probe_socket` without a STUN server
  /// or an account not located yet; `SIPRAL_STATUS_INVALID_ARGUMENT` for a
  /// `probe_socket` that is not an address or is a signalling socket.
  /// Nothing starts when anything is refused.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_network_test_config_t` whose `size`
  /// member says how long it is, with `probe_socket` readable for
  /// `probe_socket_len` bytes; `out_test` must point at one `uint32_t`.
  late final int Function(int stack, ffi.Pointer<SipralNetworkTestConfig> config, int nowMs, ffi.Pointer<ffi.Uint32> outTest) stackNetworkTest = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralNetworkTestConfig> config, ffi.Uint64 nowMs, ffi.Pointer<ffi.Uint32> outTest),
      int Function(int stack, ffi.Pointer<SipralNetworkTestConfig> config, int nowMs, ffi.Pointer<ffi.Uint32> outTest)>('sipral_stack_network_test');

  /// Place a call, and write its handle to `out_call`.
  ///
  /// The handle exists before any dialog, so the INVITE can be hung up while in flight.
  /// Branches a proxy forks get their own handles (`SIPRAL_EVENT_KIND_CALL_FORKED`).
  ///
  /// With `media_address` set the stack writes the offer and runs the audio:
  /// `SIPRAL_EVENT_KIND_MEDIA_STARTED` says when, and `sipral_media_*` carry the packets.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_call_config_t` whose `size` member says how long it is,
  /// with every pointer in it readable for the length beside it, and `out_call` at one
  /// `sipral_handle_t`.
  late final int Function(int stack, int account, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outCall, int nowMs) callPlace = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outCall, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outCall, int nowMs)>('sipral_call_place');

  /// Say a call that came in is ringing.
  ///
  /// A description makes it a 183 rather than a 180, since a 180 with a body is ambiguous.
  ///
  /// Safety
  ///
  /// `sdp` must be null or readable for `sdp_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Uint8> sdp, int sdpLen, int nowMs) callRing = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Uint8> sdp, ffi.Size sdpLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Uint8> sdp, int sdpLen, int nowMs)>('sipral_call_ring');

  /// Say a call that came in is ringing, with this stack running the audio before anybody
  /// answers.
  ///
  /// The answer to the INVITE's offer is written from this stack's codec order against
  /// `config.media_address`, and the session opens at once: the far end hears what the
  /// application plays. `SIPRAL_EVENT_KIND_MEDIA_STARTED` follows. `config.srtp` and
  /// `config.codecs` override the stack's for this call, and `sipral_call_answer_media` keeps
  /// what was settled here; it is the only way an incoming call chooses its own SRTP policy.
  ///
  /// `sipral_call_answer_media` then reuses this session and description. What its 200 OK
  /// carries follows RFC 3262 §5 and RFC 6337 §3.1.1, by whether the 183 went out reliably
  /// (`docs/05-media.md`, "Ringing with media").
  ///
  /// Setting `target`, `sdp`, `destination`, `transport`, `keep_all_forks` or `headers` is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` naming it. `SIPRAL_STATUS_WRONG_STATE`, with nothing
  /// sent: an INVITE with no offer (RFC 3261 §13.2.1, RFC 6337 §3.1.2); a second call of this;
  /// a call after a `sipral_call_ring` that sent the application's own description
  /// (RFC 3261 §13.2.1, RFC 6337 §3.1.1).
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_call_config_t` whose `size` member says how long it is,
  /// with `media_address` readable for `media_address_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, int nowMs) callRingMedia = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralCallConfig> config, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, int nowMs)>('sipral_call_ring_media');

  /// Answer a call that came in with `sdp`, the answer to the INVITE's offer (required).
  ///
  /// Safety
  ///
  /// `sdp` must be readable for `sdp_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Uint8> sdp, int sdpLen, int nowMs) callAnswer = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Uint8> sdp, ffi.Size sdpLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Uint8> sdp, int sdpLen, int nowMs)>('sipral_call_answer');

  /// Answer a call that came in, and let this stack run its audio.
  ///
  /// The answer is written from this stack's codec order against `media_address`.
  /// `SIPRAL_EVENT_KIND_MEDIA_STARTED` follows once the stream is open.
  ///
  /// On a call `sipral_call_ring_media` already rang, the 183's description and session
  /// stand and `media_address` must still parse but is unused. The 200 OK repeats that
  /// description if the 183 went unreliably and carries none if reliably (RFC 6337 §3.1.1).
  ///
  /// Safety
  ///
  /// `media_address` must be readable for `media_address_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> mediaAddress, int mediaAddressLen, int nowMs) callAnswerMedia = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> mediaAddress, ffi.Size mediaAddressLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> mediaAddress, int mediaAddressLen, int nowMs)>('sipral_call_answer_media');

  /// Answer a call that came in with media this stack describes, from `config`:
  /// `sipral_call_answer_media` with the members `sipral_call_ring_media` reads. Any other
  /// member set is `SIPRAL_STATUS_INVALID_ARGUMENT` naming it. On a call already rung with
  /// media, only `focus` changes anything.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_call_config_t` whose `size` member says how long it is,
  /// with every pointer in it readable for the length beside it.
  late final int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, int nowMs) callAnswerWith = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralCallConfig> config, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, int nowMs)>('sipral_call_answer_with');

  /// Refuse a call that came in with a response code of your choosing: 486 for a line in use,
  /// 603 for a person who declines. A proxy acts differently on each.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int code, int nowMs) callReject = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 code, ffi.Uint64 nowMs),
      int Function(int stack, int call, int code, int nowMs)>('sipral_call_reject');

  /// Hang up, whatever the call is doing: CANCEL before an answer, BYE after, a refusal for
  /// an unanswered incoming call. A call already ending is left alone.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int nowMs) callHangup = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint64 nowMs),
      int Function(int stack, int call, int nowMs)>('sipral_call_hangup');

  /// Set the header fields that go on what this call sends at the application's request,
  /// until set again.
  ///
  /// They go on the responses of `sipral_call_ring`, `sipral_call_answer`,
  /// `sipral_call_answer_media` and `sipral_call_reject`, the refusal or BYE of
  /// `sipral_call_hangup`, and the re-INVITE or UPDATE of `sipral_call_hold` and
  /// `sipral_call_resume`. Kept across them. Never on a CANCEL (a proxy replaces it) or on
  /// what the stack sends by itself.
  ///
  /// Replaces the previous set whole; `headers_len` zero clears it. Each field is checked as
  /// on `sipral_call_config_t::headers`; a refusal names the element and keeps the old set.
  ///
  /// Safety
  ///
  /// `headers` must be null with `headers_len` zero, or readable for `headers_len` elements,
  /// each with a name and a value readable for the lengths beside them.
  late final int Function(int stack, int call, ffi.Pointer<SipralHeader> headers, int headersLen) callSetHeaders = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralHeader> headers, ffi.Size headersLen),
      int Function(int stack, int call, ffi.Pointer<SipralHeader> headers, int headersLen)>('sipral_call_set_headers');

  /// Put a call on hold (RFC 3264 §8.4).
  ///
  /// The stack writes the description: the negotiated one with every direction changed. A
  /// hold already in place or on its way sends nothing and succeeds.
  ///
  /// While another session change runs, it succeeds and waits until that is over
  /// (RFC 3261 §14.1); the outcome arrives as `SIPRAL_EVENT_KIND_SESSION_CHANGED` or
  /// `SIPRAL_EVENT_KIND_SESSION_CHANGE_FAILED`. Only the last state asked for waits, so a
  /// resume asked for while a hold is still on its way goes after it. One still waiting
  /// when the call ends is never sent.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int nowMs) callHold = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint64 nowMs),
      int Function(int stack, int call, int nowMs)>('sipral_call_hold');

  /// Take it off hold. Each stream returns to its previous direction (a receive-only one stays
  /// receive-only), and waits for a running change as `sipral_call_hold` does.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int nowMs) callResume = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint64 nowMs),
      int Function(int stack, int call, int nowMs)>('sipral_call_resume');

  /// Offer a call again on another list of codecs (RFC 3264 §8.3.2).
  ///
  /// `codecs` is as `sipral_call_config_t::codecs`. Only the codecs change: address, keys,
  /// fingerprint and ICE credentials are offered as they are, and a held call stays held. A
  /// dynamic payload type keeps its codec; a new codec gets an unused number.
  ///
  /// The list becomes the call's once accepted; `SIPRAL_EVENT_KIND_MEDIA_CHANGED` names the
  /// codec settled on. A refusal arrives as `SIPRAL_EVENT_KIND_SESSION_CHANGE_FAILED`.
  ///
  /// For a call placed or answered with `media_address`. `SIPRAL_STATUS_NOT_SUPPORTED`: a name
  /// with no codec in this build. `SIPRAL_STATUS_INVALID_ARGUMENT`: an empty list, a repeated
  /// name or a stray comma. `SIPRAL_STATUS_WRONG_STATE`: no stack-written description, none
  /// agreed yet, a refused stream, an early call whose far end never listed UPDATE, or
  /// another change on its way. `SIPRAL_STATUS_EXHAUSTED`: no dynamic payload type left.
  ///
  /// Safety
  ///
  /// `codecs` must be readable for `codecs_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> codecs, int codecsLen, int nowMs) callChangeCodecs = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> codecs, ffi.Size codecsLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> codecs, int codecsLen, int nowMs)>('sipral_call_change_codecs');

  /// Restart ICE on a call (RFC 8445 §9): offer it again with new credentials and check every
  /// pair again once the far end answers.
  ///
  /// The last description is offered again with new `ice-ufrag` and `ice-pwd`
  /// (RFC 8839 §4.4.1.1.1), the candidates still held, and the same role. Nothing reaches the
  /// agent until the far end accepts (§4.4). The old pair carries audio meanwhile, and the new
  /// selection arrives as `SIPRAL_EVENT_KIND_MEDIA_PATH_CHOSEN`. A refusal arrives as
  /// `SIPRAL_EVENT_KIND_SESSION_CHANGE_FAILED` and leaves ICE as it was.
  ///
  /// The remedy for lost consent (`SIPRAL_MEDIA_FAULT_ICE`) while the call's socket still
  /// works; a call whose network is gone moves with sipral_call_media_readdress. For a
  /// call placed or answered with `media_address`. `SIPRAL_STATUS_WRONG_STATE`: no
  /// stack-written description, no ICE agent, no description yet, or another change on its
  /// way. `SIPRAL_STATUS_NOT_SUPPORTED` from a build without ICE.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int nowMs) callRestartIce = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint64 nowMs),
      int Function(int stack, int call, int nowMs)>('sipral_call_restart_ice');

  /// Describe a call's media at a socket the application bound on a new network and offer it
  /// to the far end (RFC 3264 §8.3.1), as `SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED` asks.
  ///
  /// `media_address` is the new socket, `host:port`; `public_address` is where it appears
  /// from outside, or null with length zero for what `sipral_stack_nat_map` learned of it. The
  /// re-INVITE carries the account's current `Contact`, so `sipral_account_rebind` goes first.
  /// The new socket is the call's whatever the answer: `SIPRAL_EVENT_KIND_SESSION_CHANGED` and
  /// `SIPRAL_EVENT_KIND_MEDIA_CHANGED`, or `SIPRAL_EVENT_KIND_SESSION_CHANGE_FAILED`.
  ///
  /// Without ICE only `c=` and the `m=` port move, and audio leaves from the new socket at
  /// once. A call that runs ICE offers a restart (RFC 8445 §9) with the new socket's
  /// candidates, its TURN relay among them, and is silent until the far end has answered and
  /// `SIPRAL_EVENT_KIND_MEDIA_PATH_CHOSEN` names the new pair; after a refusal it has no path,
  /// and is moved again or restarted.
  ///
  /// The new socket's `sipral_stack_nat_map`, if any, is spent, as at `sipral_call_place`. A
  /// relay a call without ICE has no use for goes back in `sipral_stack_poll_stun`, to drain
  /// before the call's media reads the socket. So does the one an ICE call leaves behind, from
  /// the old socket: keep that open while `sipral_stack_nat_held` says so.
  ///
  /// For a call placed or answered with `media_address`. `SIPRAL_STATUS_WRONG_STATE`: no
  /// stack-written description, no description yet, another change on its way, or a new socket
  /// whose mapping, or relay under ICE, is still awaited.
  ///
  /// Safety
  ///
  /// `media_address` must be readable for `media_address_len` bytes, and `public_address` for
  /// `public_address_len` bytes or null with a length of zero.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> mediaAddress, int mediaAddressLen, ffi.Pointer<ffi.Char> publicAddress, int publicAddressLen, int nowMs) callMediaReaddress = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> mediaAddress, ffi.Size mediaAddressLen, ffi.Pointer<ffi.Char> publicAddress, ffi.Size publicAddressLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> mediaAddress, int mediaAddressLen, ffi.Pointer<ffi.Char> publicAddress, int publicAddressLen, int nowMs)>('sipral_call_media_readdress');

  /// End a call and say why (RFC 3326): what `sipral_call_hangup` does, with
  /// a `Reason` on the BYE or the CANCEL it turns into.
  ///
  /// `sip_cause` (SIP status) and `q850_cause` (Q.850) are each zero for none;
  /// neither is a plain hangup. `text` goes on the first value written. On
  /// refusing an unanswered incoming call only the Q.850 value goes
  /// (RFC 6432).
  ///
  /// Safety
  ///
  /// `text` must be readable for `text_len` bytes or null with a length of
  /// zero.
  late final int Function(int stack, int call, int sipCause, int q850Cause, ffi.Pointer<ffi.Char> text, int textLen, int nowMs) callHangupFor = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 sipCause, ffi.Uint32 q850Cause, ffi.Pointer<ffi.Char> text, ffi.Size textLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, int sipCause, int q850Cause, ffi.Pointer<ffi.Char> text, int textLen, int nowMs)>('sipral_call_hangup_for');

  /// Answer a call that came in with a 3xx: somewhere else to try
  /// (RFC 3261 §21.3), and why (RFC 5806).
  ///
  /// `status_code` is 300 to 399. `targets` is comma-separated URIs in
  /// preference order, required except for 380. `reason`, when given, adds a
  /// `Diversion` with that reason token naming the called address.
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for a bad status or target;
  /// `SIPRAL_STATUS_WRONG_STATE` for a call not waiting to be answered.
  ///
  /// Safety
  ///
  /// `targets` must be readable for `targets_len` bytes and `reason` for
  /// `reason_len` bytes, each or null with a length of zero.
  late final int Function(int stack, int call, int statusCode, ffi.Pointer<ffi.Char> targets, int targetsLen, ffi.Pointer<ffi.Char> reason, int reasonLen, int nowMs) callRedirect = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 statusCode, ffi.Pointer<ffi.Char> targets, ffi.Size targetsLen, ffi.Pointer<ffi.Char> reason, ffi.Size reasonLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, int statusCode, ffi.Pointer<ffi.Char> targets, int targetsLen, ffi.Pointer<ffi.Char> reason, int reasonLen, int nowMs)>('sipral_call_redirect');

  /// How many entries one of a call's identity lists has. Every piece of an
  /// entry gives the same count. Read once from the INVITE; zero for a call
  /// this end placed.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(int stack, int call, int which, ffi.Pointer<ffi.Size> outCount) callIdentityCount = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 which, ffi.Pointer<ffi.Size> outCount),
      int Function(int stack, int call, int which, ffi.Pointer<ffi.Size> outCount)>('sipral_call_identity_count');

  /// One piece of one entry of a call's identity lists, copied into the
  /// caller's buffer with a trailing NUL.
  ///
  /// `out_needed` always receives the bytes needed including the NUL; ask
  /// with `capacity` zero, then again with room. Too small is
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` with nothing written. A missing piece
  /// is just the NUL. An index past the end is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or null with a capacity
  /// of zero, and `out_needed` must point at one `size_t` or be null.
  late final int Function(int stack, int call, int index, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) callIdentityText = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Size index, ffi.Uint32 which, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, int call, int index, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_call_identity_text');

  /// Join two active calls into a local three-way conference: each far end hears the other
  /// and this end's microphone, mixed. sipral_media_mix
  /// drives it one frame at a time; this only records the pairing.
  ///
  /// No SIP conference: neither far end is told. Both calls need running media and the same
  /// sample rate and frame length, since nothing resamples.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for `call_a == call_b`; `SIPRAL_STATUS_WRONG_STATE` for a
  /// call with no running session, one already joined, or mismatched rate or frame length.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int callA, int callB) callJoin = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle callA, SipralHandle callB),
      int Function(int stack, int callA, int callB)>('sipral_call_join');

  /// Take `call` back out of its pair. Neither session is touched; each call carries its own
  /// audio again. `SIPRAL_STATUS_WRONG_STATE` for a call not joined.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call) callLeave = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call),
      int Function(int stack, int call)>('sipral_call_leave');

  /// Accept a change the far end offered (`SIPRAL_EVENT_KIND_SESSION_OFFERED`).
  ///
  /// `sdp`, the answer, is required (RFC 3264 §5): null or empty is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` and the request still waits. An unanswered re-INVITE
  /// ends the call, so this or sipral_call_reject_session must follow the event. An offer
  /// in a PRACK (RFC 3262 §5) is answered the same way, in the PRACK's 2xx.
  ///
  /// Only for a call the application describes; a stack-described call answers its own
  /// re-offers, so this is `SIPRAL_STATUS_WRONG_STATE` there.
  ///
  /// Safety
  ///
  /// `sdp` must be null or readable for `sdp_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Uint8> sdp, int sdpLen, int nowMs) callAcceptSession = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Uint8> sdp, ffi.Size sdpLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Uint8> sdp, int sdpLen, int nowMs)>('sipral_call_accept_session');

  /// Refuse one instead; the session stands as it was (§14.1). 488 Not Acceptable Here says
  /// the description was the problem. Only for a call the application describes.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int code, int nowMs) callRejectSession = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 code, ffi.Uint64 nowMs),
      int Function(int stack, int call, int code, int nowMs)>('sipral_call_reject_session');

  /// Send DTMF on a call that is up, in the form the far end takes.
  ///
  /// `digits` are `0`-`9`, `*`, `#` and `A`-`D`, the sixteen events of
  /// RFC 4733 §3.2, in the order they were pressed. The whole string is checked first: one
  /// bad character sends nothing. `duration_ms` is each tone's length, or zero for 100 ms.
  ///
  /// `via` is a SipralDtmf. `SIPRAL_DTMF_RTP` puts the digits in the media, replacing the
  /// audio while they last, queued. The INFO forms send one request per digit, each after the
  /// previous one's final answer, since UDP may reorder overlapping transactions. A refusal,
  /// timeout or transport failure ends the sequence: `SIPRAL_EVENT_KIND_DTMF_SENT` names that
  /// digit, and the rest are discarded unreported. Digits handed over meanwhile queue behind.
  /// A call holds at most sixty-four INFO digits, the one in flight included; a string past
  /// that is refused whole with `SIPRAL_STATUS_INVALID_ARGUMENT`.
  ///
  /// `SIPRAL_DTMF_RTP` without a negotiated telephone event writes the tones into the audio,
  /// as `SIPRAL_DTMF_IN_BAND` always does. The media forms are `SIPRAL_STATUS_WRONG_STATE`
  /// before there is media, the INFO forms before there is a dialog.
  ///
  /// Safety
  ///
  /// `digits` must be readable for `digits_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> digits, int digitsLen, int via, int durationMs, int nowMs) callSendDtmf = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> digits, ffi.Size digitsLen, ffi.Uint32 via, ffi.Uint32 durationMs, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> digits, int digitsLen, int via, int durationMs, int nowMs)>('sipral_call_send_dtmf');

  /// Ask the far end to call somebody else, and hang up when it has (RFC 3515).
  ///
  /// A blind transfer. This end stays in the call until the transfer succeeds, so a failed
  /// transfer does not lose the call. Progress arrives as `SIPRAL_EVENT_KIND_TRANSFER_PROGRESS`,
  /// then `SIPRAL_EVENT_KIND_TRANSFER_DONE`.
  ///
  /// Safety
  ///
  /// `target` must be readable for `target_len` bytes.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> target, int targetLen, int nowMs) callTransfer = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> target, ffi.Size targetLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> target, int targetLen, int nowMs)>('sipral_call_transfer');

  /// Call the transfer target, and write the new call's handle to `out_consultation`.
  ///
  /// The consultation leg of an attended transfer; sipral_call_transfer_to follows.
  /// Holding `call` first is the application's choice. It goes out from `call`'s account, and
  /// is placed as sipral_call_place places one: with `media_address` the stack runs its
  /// media, otherwise `sdp` is the offer and the audio is the application's.
  ///
  /// Safety
  ///
  /// As sipral_call_place.
  late final int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outConsultation, int nowMs) callConsult = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outConsultation, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outConsultation, int nowMs)>('sipral_call_consult');

  /// Hand `call` to the far end of `other` (RFC 3891): the attended half of a transfer, where
  /// `other` is normally the consultation call. Any call that is up may be named.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int other, int nowMs) callTransferTo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, SipralHandle other, ffi.Uint64 nowMs),
      int Function(int stack, int call, int other, int nowMs)>('sipral_call_transfer_to');

  /// Take a transfer that was asked for, place the call it names as sipral_call_place
  /// does, and write its handle to `out_placed`.
  ///
  /// `config.target` set is `SIPRAL_STATUS_INVALID_ARGUMENT`: the REFER names the target. So
  /// is `focus`. Every other member means what it means on `sipral_call_place`, `caller`,
  /// `privacy` and `follow_redirects` included. `Replaces` or
  /// `Referred-By` among `headers` is `SIPRAL_STATUS_INVALID_ARGUMENT` with the transfer still
  /// waiting: the INVITE takes both from the REFER. Neither `sdp` nor `media_address` is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`, as on `sipral_call_place`.
  ///
  /// `call` may be a referral's handle (`SIPRAL_EVENT_KIND_REFERRAL`, a REFER outside any
  /// dialog), placed from the account the event names. Its handle is stale once the REFER is
  /// answered; one refused before anything was sent is still there to take.
  ///
  /// A call that cannot be sent after the 202 ends the subscription with RFC 3515 §2.4.5's
  /// 503, and this answers `SIPRAL_STATUS_NOT_SENT`.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_call_config_t` whose `size` member says how long it is,
  /// with every pointer in it readable for the length beside it, and `out_placed` at one
  /// `sipral_handle_t`.
  late final int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outPlaced, int nowMs) callAcceptTransfer = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outPlaced, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralHandle> outPlaced, int nowMs)>('sipral_call_accept_transfer');

  /// Refuse one instead.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int code, int nowMs) callRejectTransfer = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 code, ffi.Uint64 nowMs),
      int Function(int stack, int call, int code, int nowMs)>('sipral_call_reject_transfer');

  /// Take a transfer asked for inside `call` with a call the application placed itself,
  /// `placed`, and report that call's progress to the far end as if the REFER had placed it
  /// (ABI 1.2).
  ///
  /// For an application that reaches the target its own way, such as a bridge. The REFER is
  /// answered 202 (RFC 3515 §2.4.2); `placed` then reports each provisional status in a
  /// NOTIFY (§2.4.5), and its final status ends the subscription (§2.4.7). A `placed` already
  /// up is reported with a 200 at once. Ending `call` stays the application's.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` when nothing waits on `call` (a referral's handle included),
  /// or `placed` is `call`, is over, or already reports to another REFER. A refusal leaves the
  /// REFER waiting.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int placed, int nowMs) callAcceptTransferPlaced = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, SipralHandle placed, ffi.Uint64 nowMs),
      int Function(int stack, int call, int placed, int nowMs)>('sipral_call_accept_transfer_placed');

  /// Where a call is, as a `SipralCallState`.
  ///
  /// A call that is over answers `SIPRAL_CALL_STATE_TERMINATED` until the poll delivering
  /// `SIPRAL_EVENT_KIND_CALL_ENDED` retires its handle, then `SIPRAL_STATUS_STALE_HANDLE`. A
  /// referral's handle is `SIPRAL_STATUS_WRONG_STATE`: there is no call yet.
  ///
  /// Safety
  ///
  /// `out_state` must point at one `uint32_t`.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Uint32> outState) callState = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Uint32> outState),
      int Function(int stack, int call, ffi.Pointer<ffi.Uint32> outState)>('sipral_call_state');

  /// Which way a call is held: `out_here` when this end asked the far end to stop sending,
  /// `out_there` when the far end asked. Either may be null.
  ///
  /// Safety
  ///
  /// `out_here` and `out_there` must each be null or point at one `uint32_t`.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Uint32> outHere, ffi.Pointer<ffi.Uint32> outThere) callHoldState = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Uint32> outHere, ffi.Pointer<ffi.Uint32> outThere),
      int Function(int stack, int call, ffi.Pointer<ffi.Uint32> outHere, ffi.Pointer<ffi.Uint32> outThere)>('sipral_call_hold_state');

  /// The name of a codec, as a static NUL-terminated string, or null for a
  /// number this build has no codec for.
  ///
  /// Spelled as IANA registered it; L16 carries its rate (`L16/8000`,
  /// `L16/16000`), as in a codec order. Owned by the library, valid while
  /// it is loaded.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns, and is safe to call from any thread.
  late final ffi.Pointer<ffi.Char> Function(int codec) codecName = library.lookupFunction<
      ffi.Pointer<ffi.Char> Function(ffi.Uint32 codec),
      ffi.Pointer<ffi.Char> Function(int codec)>('sipral_codec_name');

  /// How many codecs this build contains, fixed at compile time.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(ffi.Pointer<ffi.Size> outCount) codecCount = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Size> outCount),
      int Function(ffi.Pointer<ffi.Size> outCount)>('sipral_codec_count');

  /// One of them, by index, from zero to what `sipral_codec_count` said.
  ///
  /// In this build's preference order, the default offer; G.729 comes last
  /// and is offered only when a codec order names it.
  ///
  /// Safety
  ///
  /// `out_info` must point at a `sipral_codec_info_t` whose `size` member
  /// says how long it is.
  late final int Function(int index, ffi.Pointer<SipralCodecInfo> outInfo) codecAt = library.lookupFunction<
      ffi.Int32 Function(ffi.Size index, ffi.Pointer<SipralCodecInfo> outInfo),
      int Function(int index, ffi.Pointer<SipralCodecInfo> outInfo)>('sipral_codec_at');

  /// The codecs this stack offers, in the order it offers them.
  ///
  /// What `sipral_stack_config_t::codecs` came to. `out_count` always gets
  /// the total; a short buffer (or null with zero capacity) gets
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL`.
  ///
  /// Safety
  ///
  /// `out_codecs` must be writable for `capacity` `uint32_t` or null with a
  /// capacity of zero, and `out_count` must point at one `size_t` or be null.
  late final int Function(int stack, ffi.Pointer<ffi.Uint32> outCodecs, int capacity, ffi.Pointer<ffi.Size> outCount) stackCodecOrder = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Uint32> outCodecs, ffi.Size capacity, ffi.Pointer<ffi.Size> outCount),
      int Function(int stack, ffi.Pointer<ffi.Uint32> outCodecs, int capacity, ffi.Pointer<ffi.Size> outCount)>('sipral_stack_codec_order');

  /// A handle on one call's media, written to `out_media`.
  ///
  /// Mint it once negotiation settles (`SIPRAL_EVENT_KIND_MEDIA_STARTED`,
  /// callback included) and pass it to every `sipral_media_` entry point.
  /// None of those takes the stack's lock.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` for a call with no media. Written only on
  /// `SIPRAL_STATUS_OK`.
  ///
  /// A call that ended in the same poll as its media started (hung up as
  /// soon as it was answered, or the stack shut just after) has both events
  /// queued and its handle retired before either is read: asked from that
  /// `SIPRAL_EVENT_KIND_MEDIA_STARTED`, this answers
  /// `SIPRAL_STATUS_STALE_HANDLE`, and there is no media to start.
  ///
  /// The handle outlives the call: after the call ends or the stack is
  /// destroyed, media entry points answer `SIPRAL_STATUS_WRONG_STATE`. Hold,
  /// resume and codec changes keep it valid. Each handle is released once with
  /// `sipral_media_release`; asking twice gives two.
  ///
  /// Safety
  ///
  /// `out_media` must point at one `sipral_handle_t`.
  late final int Function(int stack, int call, ffi.Pointer<SipralHandle> outMedia) callMedia = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralHandle> outMedia),
      int Function(int stack, int call, ffi.Pointer<SipralHandle> outMedia)>('sipral_call_media');

  /// Let a media handle go.
  ///
  /// Valid whether or not the call or stack still exists. The session is not
  /// touched; releasing mid-call stops nothing. A second release is
  /// `SIPRAL_STATUS_STALE_HANDLE`.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value. Reads no memory the caller owns.
  late final int Function(int media) mediaRelease = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media),
      int Function(int media)>('sipral_media_release');

  /// What one call's media settled on.
  ///
  /// Safety
  ///
  /// `out_info` must point at a `sipral_media_info_t` whose `size` member
  /// says how long it is.
  late final int Function(int media, ffi.Pointer<SipralMediaInfo> outInfo) mediaInfo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<SipralMediaInfo> outInfo),
      int Function(int media, ffi.Pointer<SipralMediaInfo> outInfo)>('sipral_media_info');

  /// How many codecs were in the running on this call.
  ///
  /// This call's catalogue: the stack's order unless
  /// `sipral_call_config_t::codecs` named another. Zero is a valid answer.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(int media, ffi.Pointer<ffi.Size> outCount) mediaCodecCandidateCount = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Size> outCount),
      int Function(int media, ffi.Pointer<ffi.Size> outCount)>('sipral_media_codec_candidate_count');

  /// One of them, by index, from zero to what
  /// `sipral_media_codec_candidate_count` said, in this call's own order.
  ///
  /// An index past the end is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  ///
  /// Safety
  ///
  /// `out_candidate` must point at a `sipral_codec_candidate_t` whose `size`
  /// member says how long it is.
  late final int Function(int media, int index, ffi.Pointer<SipralCodecCandidate> outCandidate) mediaCodecCandidateAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Size index, ffi.Pointer<SipralCodecCandidate> outCandidate),
      int Function(int media, int index, ffi.Pointer<SipralCodecCandidate> outCandidate)>('sipral_media_codec_candidate_at');

  /// How many paths this call's ICE agent tried: every candidate pair its
  /// checklist held, then every relay it held.
  ///
  /// Zero for a call not using ICE. A restart (RFC 8445 §9) starts the list
  /// again.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(int media, ffi.Pointer<ffi.Size> outCount) mediaPathCandidateCount = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Size> outCount),
      int Function(int media, ffi.Pointer<ffi.Size> outCount)>('sipral_media_path_candidate_count');

  /// One of them, by index, from zero to what
  /// `sipral_media_path_candidate_count` said: the pairs in the order the
  /// checklist took them in, then the relays.
  ///
  /// An index past the end is `SIPRAL_STATUS_INVALID_ARGUMENT`; an address
  /// buffer smaller than `SIPRAL_ADDRESS_BYTES` is
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL`, before anything is written.
  ///
  /// Safety
  ///
  /// `out_candidate` must point at a `sipral_path_candidate_t` whose `size`
  /// member says how long it is, and its two address buffers, when not
  /// null, must be writable for the capacities beside them.
  late final int Function(int media, int index, ffi.Pointer<SipralPathCandidate> outCandidate) mediaPathCandidateAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Size index, ffi.Pointer<SipralPathCandidate> outCandidate),
      int Function(int media, int index, ffi.Pointer<SipralPathCandidate> outCandidate)>('sipral_media_path_candidate_at');

  /// What one call's media has cost, and what it is costing now.
  ///
  /// `now_ms` is the caller's monotonic clock; it does not move the stack's
  /// clock. The end-of-call record arrives as
  /// `SIPRAL_EVENT_KIND_MEDIA_STATISTICS`; by then this answers
  /// `SIPRAL_STATUS_WRONG_STATE`.
  ///
  /// Safety
  ///
  /// `out_stats` must point at a `sipral_stream_stats_t` whose `size` member
  /// says how long it is.
  late final int Function(int media, int nowMs, ffi.Pointer<SipralStreamStats> outStats) mediaStatistics = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Uint64 nowMs, ffi.Pointer<SipralStreamStats> outStats),
      int Function(int media, int nowMs, ffi.Pointer<SipralStreamStats> outStats)>('sipral_media_statistics');

  /// Take a datagram off the media socket.
  ///
  /// RTP and RTCP are told apart by RFC 5761 §4, so either socket's traffic
  /// goes here.
  ///
  /// `data` is decrypted in place; keep a copy if the ciphertext is needed.
  /// `out_arrival` may be null. `now_ms` is the arrival time on the stack's
  /// clock and moves nothing.
  ///
  /// Safety
  ///
  /// `data` must be readable and writable for `len` bytes, `from` readable
  /// for `from_len`, and `out_arrival` must point at one `uint32_t` or be
  /// null.
  late final int Function(int media, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, int nowMs, ffi.Pointer<ffi.Uint32> outArrival) mediaReceive = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Pointer<ffi.Char> from, ffi.Size fromLen, ffi.Uint64 nowMs, ffi.Pointer<ffi.Uint32> outArrival),
      int Function(int media, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, int nowMs, ffi.Pointer<ffi.Uint32> outArrival)>('sipral_media_receive');

  /// Take the frame that is due for the earpiece, and say where it came from.
  ///
  /// Exactly `sipral_media_info_t::frame_samples` samples are written, and a
  /// smaller buffer is `SIPRAL_STATUS_BUFFER_TOO_SMALL` with the number
  /// needed in `out_written`. Every source fills the whole frame, silence
  /// included.
  ///
  /// Safety
  ///
  /// `samples` must be writable for `capacity` `int16_t`, `out_written` must
  /// point at one `size_t` or be null, and `out_source` at one `uint32_t` or
  /// be null.
  late final int Function(int media, ffi.Pointer<ffi.Int16> samples, int capacity, ffi.Pointer<ffi.Size> outWritten, ffi.Pointer<ffi.Uint32> outSource) mediaPlayback = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Int16> samples, ffi.Size capacity, ffi.Pointer<ffi.Size> outWritten, ffi.Pointer<ffi.Uint32> outSource),
      int Function(int media, ffi.Pointer<ffi.Int16> samples, int capacity, ffi.Pointer<ffi.Size> outWritten, ffi.Pointer<ffi.Uint32> outSource)>('sipral_media_playback');

  /// Put one frame from the microphone on the wire.
  ///
  /// `sample_count` must equal `sipral_media_info_t::frame_samples`.
  ///
  /// A packet `len` of zero means the frame was deliberately not sent: held
  /// by the far end, suppressed as silence, or ICE has no path yet. The RTP
  /// timestamp still advances in the first two cases (RFC 3550 §5.1); in the
  /// third nothing is encoded. While this end holds the far end, silence
  /// goes out instead of the microphone.
  ///
  /// `now_ms` moves nothing; it tells ICE traffic went out on the chosen pair
  /// (RFC 8445 §11 keepalives).
  ///
  /// Safety
  ///
  /// `samples` must be readable for `sample_count` `int16_t`, and `packet`
  /// must point at a `sipral_media_packet_t` whose `size` member says how
  /// long it is and whose buffers are writable for the capacities beside
  /// them.
  late final int Function(int media, int nowMs, ffi.Pointer<ffi.Int16> samples, int sampleCount, ffi.Pointer<SipralMediaPacket> packet) mediaCapture = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Uint64 nowMs, ffi.Pointer<ffi.Int16> samples, ffi.Size sampleCount, ffi.Pointer<SipralMediaPacket> packet),
      int Function(int media, int nowMs, ffi.Pointer<ffi.Int16> samples, int sampleCount, ffi.Pointer<SipralMediaPacket> packet)>('sipral_media_capture');

  /// Choose the rate this call's frames cross the boundary at in
  /// application mode: what `sipral_media_playback` fills and what
  /// `sipral_media_capture` takes, whatever rate the codec runs at.
  ///
  /// `hz` is 8000, 16000, 24000 or 48000; 0 (the start) is the codec's rate.
  /// The frame keeps its duration (20 ms at 24 kHz is 480 samples), and
  /// `sipral_media_info_t::sample_rate`/`frame_samples` follow at once. The
  /// library resamples both ways and follows codec renegotiation; processors,
  /// recordings and detectors stay at the codec's rate.
  ///
  /// Any other rate is `SIPRAL_STATUS_INVALID_ARGUMENT`, setting unchanged.
  /// `SIPRAL_STATUS_WRONG_STATE` in device mode. `sipral_media_mix` refuses
  /// a pair while either call has its own rate.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int media, int hz) mediaSetAppRate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Uint32 hz),
      int Function(int media, int hz)>('sipral_media_set_app_rate');

  /// Run `callback` over every captured frame, against the far-end audio
  /// played a render delay earlier: the seam for echo cancellation, gain
  /// control and noise suppression (`docs/05-media.md`).
  ///
  /// Replaces any previous processor and its learned state. Attaching
  /// mid-call costs a fresh adaptation.
  ///
  /// **`callback` runs with this call's media locked**, unlike the event
  /// callback: inside sipral_media_playback, inside
  /// sipral_media_capture, and with SipralProcessorFrame's `reset`
  /// set on a device or codec change, on the thread that called in. **From
  /// inside it, call nothing on any media handle or this call's stack**:
  /// such calls answer `SIPRAL_STATUS_BUSY`. This rules out two processors
  /// deadlocking across calls. It must not unwind.
  ///
  /// `user_data` is handed back untouched and must outlive the last call,
  /// which ends when `sipral_media_detach_processor` or
  /// `sipral_media_release` returns.
  ///
  /// Safety
  ///
  /// `callback` is called on whichever thread calls
  /// sipral_media_playback or sipral_media_capture on this call,
  /// for as long as the processor stays attached, and `user_data` has to
  /// outlive the last such call.
  late final int Function(int media, ffi.Pointer<ffi.NativeFunction<SipralProcessorCallback>> callback, ffi.Pointer<ffi.Void> userData) mediaAttachProcessor = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.NativeFunction<SipralProcessorCallback>> callback, ffi.Pointer<ffi.Void> userData),
      int Function(int media, ffi.Pointer<ffi.NativeFunction<SipralProcessorCallback>> callback, ffi.Pointer<ffi.Void> userData)>('sipral_media_attach_processor');

  /// Stop running the processor sipral_media_attach_processor attached,
  /// if there was one.
  ///
  /// `out_was_attached`, when not null, gets 1 if one was detached, else 0.
  /// Once this returns, `callback` is not called again and `user_data` may
  /// be freed.
  ///
  /// Safety
  ///
  /// `out_was_attached` must point at one `uint32_t` or be null.
  late final int Function(int media, ffi.Pointer<ffi.Uint32> outWasAttached) mediaDetachProcessor = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Uint32> outWasAttached),
      int Function(int media, ffi.Pointer<ffi.Uint32> outWasAttached)>('sipral_media_detach_processor');

  /// Forget the echo path, the noise floor and the gain the attached
  /// processor has learned, keeping the processor itself attached.
  ///
  /// For a device change. Calls the sipral_media_attach_processor
  /// callback with SipralProcessorFrame's `reset` set.
  ///
  /// `out_was_attached`, when not null, gets 1 if a processor exists, else 0.
  ///
  /// Safety
  ///
  /// `out_was_attached` must point at one `uint32_t` or be null.
  late final int Function(int media, ffi.Pointer<ffi.Uint32> outWasAttached) mediaResetProcessor = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Uint32> outWasAttached),
      int Function(int media, ffi.Pointer<ffi.Uint32> outWasAttached)>('sipral_media_reset_processor');

  /// One frame of a two-call local conference: decode both far ends, mix
  /// what each of the three parties is owed, and send the two far-end frames.
  ///
  /// `sipral_call_join` must already have paired the calls. Not checked here,
  /// since that would take the stack's lock every frame.
  ///
  /// `mic` (`mic_count`) is this end's frame; `local` (`local_count`) gets
  /// what this end's speaker is owed. Both are
  /// `sipral_media_info_t::frame_samples`. `packet_a`/`packet_b` are filled
  /// as by `sipral_media_capture`, each with `mic` mixed with the other far
  /// end; recordings keep the same.
  ///
  /// Drive a joined pair from one thread. Concurrent mixes of the same pair
  /// serialize without deadlock, but calling `sipral_media_playback` or
  /// `sipral_media_capture` on either call meanwhile is a second driver.
  ///
  /// Safety
  ///
  /// `mic` must be readable for `mic_count` `int16_t` and `local` writable
  /// for `local_count` `int16_t`, the two must not overlap, and
  /// `packet_a` and `packet_b` must each point at a
  /// `sipral_media_packet_t` as `sipral_media_capture` describes.
  late final int Function(int mediaA, int mediaB, int nowMs, ffi.Pointer<ffi.Int16> mic, int micCount, ffi.Pointer<ffi.Int16> local, int localCount, ffi.Pointer<SipralMediaPacket> packetA, ffi.Pointer<SipralMediaPacket> packetB) mediaMix = library.lookupFunction<
      ffi.Int32 Function(SipralHandle mediaA, SipralHandle mediaB, ffi.Uint64 nowMs, ffi.Pointer<ffi.Int16> mic, ffi.Size micCount, ffi.Pointer<ffi.Int16> local, ffi.Size localCount, ffi.Pointer<SipralMediaPacket> packetA, ffi.Pointer<SipralMediaPacket> packetB),
      int Function(int mediaA, int mediaB, int nowMs, ffi.Pointer<ffi.Int16> mic, int micCount, ffi.Pointer<ffi.Int16> local, int localCount, ffi.Pointer<SipralMediaPacket> packetA, ffi.Pointer<SipralMediaPacket> packetB)>('sipral_media_mix');

  /// The control traffic this call has due.
  ///
  /// A `len` of zero means nothing is due. RFC 3550 §6.3 decides when; at
  /// most one report is due at a time.
  ///
  /// Call it after every outgoing frame, and at each `sipral_stack_poll`
  /// deadline while not capturing. Always zero without negotiated RTCP.
  /// `now_ms` moves nothing.
  ///
  /// Safety
  ///
  /// `packet` must point at a `sipral_media_packet_t` as
  /// sipral_media_capture describes.
  late final int Function(int media, int nowMs, ffi.Pointer<SipralMediaPacket> packet) mediaPollRtcp = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Uint64 nowMs, ffi.Pointer<SipralMediaPacket> packet),
      int Function(int media, int nowMs, ffi.Pointer<SipralMediaPacket> packet)>('sipral_media_poll_rtcp');

  /// A datagram this call owes the far end that is neither audio nor a
  /// report: DTLS-SRTP handshake records and ICE checks.
  ///
  /// A `len` of zero means nothing is due; always so on a call without a
  /// handshake or ICE, at the cost of one comparison.
  ///
  /// **Drain it to empty** after every `sipral_media_receive` that answered
  /// `SIPRAL_ARRIVAL_HANDSHAKE` and at every `sipral_stack_poll` deadline.
  /// Otherwise the call connects, carries no audio, and reports nothing for
  /// the two minutes until it gives up. `now_ms` moves nothing.
  ///
  /// Safety
  ///
  /// `packet` must point at a `sipral_media_packet_t` as
  /// sipral_media_capture describes.
  late final int Function(int media, int nowMs, ffi.Pointer<SipralMediaPacket> packet) mediaPollTransmit = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Uint64 nowMs, ffi.Pointer<SipralMediaPacket> packet),
      int Function(int media, int nowMs, ffi.Pointer<SipralMediaPacket> packet)>('sipral_media_poll_transmit');

  /// The RTCP goodbye of a call whose media has ended.
  ///
  /// The RFC 3550 §6.3.7 BYE is built when the session stops, after the
  /// media handle stops working, so it is polled from the stack.
  ///
  /// `out_call` gets the call it belonged to, or `SIPRAL_HANDLE_NONE` when
  /// nothing was waiting. The call is over; the handle only says which media
  /// socket to send from.
  ///
  /// One at a time: after each `sipral_stack_poll` that delivered
  /// `SIPRAL_EVENT_KIND_CALL_ENDED`, call until `packet` has `len` zero.
  ///
  /// A TURN relay (`turn_server`) is given back here too: the zero-lifetime
  /// Refresh of RFC 8656 §8, to the TURN server, from the same socket. It is
  /// queued at call end, or earlier when the call does not use the relay, so
  /// polling after every `sipral_stack_poll` releases it sooner.
  ///
  /// Safety
  ///
  /// `out_call` must point at one `sipral_handle_t`, and `packet` at a
  /// `sipral_media_packet_t` as sipral_media_capture describes.
  late final int Function(int stack, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralMediaPacket> packet) stackPollFarewell = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralMediaPacket> packet),
      int Function(int stack, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralMediaPacket> packet)>('sipral_stack_poll_farewell');

  /// Whether a digit is going out or waiting to, and how many have not
  /// started yet.
  ///
  /// Either out parameter may be null.
  ///
  /// Safety
  ///
  /// `out_dialling` must point at one `uint32_t` or be null, and
  /// `out_waiting` at one `size_t` or be null.
  late final int Function(int media, ffi.Pointer<ffi.Uint32> outDialling, ffi.Pointer<ffi.Size> outWaiting) mediaDialling = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Uint32> outDialling, ffi.Pointer<ffi.Size> outWaiting),
      int Function(int media, ffi.Pointer<ffi.Uint32> outDialling, ffi.Pointer<ffi.Size> outWaiting)>('sipral_media_dialling');

  /// Drop everything queued and stop the digit going out.
  ///
  /// The digit in flight gets no closing packet.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int media) mediaStopDialling = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media),
      int Function(int media)>('sipral_media_stop_dialling');

  /// Start recording this call to `path`: both directions mixed, as WAVE.
  /// Each start makes a new file.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` when the media has ended or a recording is
  /// already running. `SIPRAL_STATUS_INVALID_ARGUMENT` when the file system
  /// refuses the path, with its reason in the last error. The file is created
  /// with this call's media held, so only this call's audio waits on it.
  ///
  /// Safety
  ///
  /// `path` must be readable for `path_len` bytes.
  late final int Function(int media, ffi.Pointer<ffi.Char> path, int pathLen) mediaRecordStart = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Char> path, ffi.Size pathLen),
      int Function(int media, ffi.Pointer<ffi.Char> path, int pathLen)>('sipral_media_record_start');

  /// Stop the recording and close the file.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` when nothing is being recorded. On failure
  /// the file holds all the audio but zero header lengths.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int media) mediaRecordStop = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media),
      int Function(int media)>('sipral_media_record_stop');

  /// Whether a recording is running on this call, and how much audio it has
  /// taken (audio only, not the header). Either out parameter may be null.
  ///
  /// Safety
  ///
  /// `out_recording` must point at one `uint32_t` or be null, and
  /// `out_recorded_ms` at one `uint64_t` or be null.
  late final int Function(int media, ffi.Pointer<ffi.Uint32> outRecording, ffi.Pointer<ffi.Uint64> outRecordedMs) mediaRecordState = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Uint32> outRecording, ffi.Pointer<ffi.Uint64> outRecordedMs),
      int Function(int media, ffi.Pointer<ffi.Uint32> outRecording, ffi.Pointer<ffi.Uint64> outRecordedMs)>('sipral_media_record_state');

  /// Take the next message the stack wants written.
  ///
  /// Loop until `len` is zero, after every `sipral_stack_poll` and every call that hands bytes
  /// in. A message longer than `capacity` is `SIPRAL_STATUS_BUFFER_TOO_SMALL` with the needed
  /// length in `len` and is kept for the next call, ahead of the queue; a null `data` with
  /// capacity zero thus asks for the length.
  ///
  /// Safety
  ///
  /// `transmit` must point at a `sipral_transmit_t` whose `size` member says how long it is and
  /// whose buffers are writable for the capacities beside them.
  late final int Function(int stack, ffi.Pointer<SipralTransmit> transmit) stackPollTransmit = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralTransmit> transmit),
      int Function(int stack, ffi.Pointer<SipralTransmit> transmit)>('sipral_stack_poll_transmit');

  /// Hand over one datagram, whole, with its source.
  ///
  /// `from` is the far end as `host:port`. `to` is the receiving address, which the response
  /// leaves from (RFC 3581 §4); length zero means the stack's creation address. Frames from a
  /// WebSocket the application runs come here too (RFC 7118 §4.2).
  ///
  /// Non-SIP bytes are `SIPRAL_STATUS_INVALID_ARGUMENT` with the parse error as last error;
  /// only that packet is lost.
  ///
  /// Safety
  ///
  /// `data` must be readable for `len` bytes, `from` for `from_len`, and `to` for `to_len`.
  late final int Function(int stack, int transport, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, ffi.Pointer<ffi.Char> to, int toLen, int nowMs) stackReceiveDatagram = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 transport, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Pointer<ffi.Char> from, ffi.Size fromLen, ffi.Pointer<ffi.Char> to, ffi.Size toLen, ffi.Uint64 nowMs),
      int Function(int stack, int transport, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, ffi.Pointer<ffi.Char> to, int toLen, int nowMs)>('sipral_stack_receive_datagram');

  /// Hand over bytes read off a connection, in whatever sizes the reads came in.
  ///
  /// A fragment of the `Content-Length` framing (§18.3): may hold several messages or none. A
  /// stack-run WebSocket's handshake and frames come here too. Unreadable framing cannot be
  /// resynchronised: the transport is retired before `SIPRAL_STATUS_INVALID_ARGUMENT` returns;
  /// close the socket. A zero-byte read is sipral_stack_stream_closed, not this.
  ///
  /// Safety
  ///
  /// `data` must be readable for `len` bytes.
  late final int Function(int stack, int transport, ffi.Pointer<ffi.Uint8> data, int len, int nowMs) stackReceiveStream = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 transport, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Uint64 nowMs),
      int Function(int stack, int transport, ffi.Pointer<ffi.Uint8> data, int len, int nowMs)>('sipral_stack_receive_stream');

  /// Say that a transport is open: the main one again, or a new one.
  ///
  /// The way back after sipral_stack_transport_failed and the way new transports enter the
  /// table. `transport` is SIPRAL_TRANSPORT_MAIN or any caller-chosen number; a known one
  /// is rebound, an unknown one opened. `out_transport_id`, if not null, receives the same
  /// number.
  ///
  /// `protocol` is a SipralTransport. On rebind, zero keeps the current
  /// protocol and anything different is `SIPRAL_STATUS_INVALID_ARGUMENT`: switching it under
  /// running RFC 3261 §17 timers is not allowed. Opening a new transport requires a protocol.
  ///
  /// `local` is the address the far end reaches, `host:port`. `remote` names a connection's far
  /// end, is refused on a datagram transport, and length zero omits it. On WS/WSS, `remote`
  /// makes the stack run the WebSocket: the handshake comes out of
  /// sipral_stack_poll_transmit and reads go to sipral_stack_receive_stream.
  ///
  /// After a
  /// SipralEventKind.transportWanted,
  /// binding what it named and asking again sends the request on the new stream.
  ///
  /// Safety
  ///
  /// `local` must be readable for `local_len` bytes, `remote` for `remote_len`, and
  /// `out_transport_id`, when it is not null, must point at one `uint32_t`.
  late final int Function(int stack, int transport, int protocol, ffi.Pointer<ffi.Char> local, int localLen, ffi.Pointer<ffi.Char> remote, int remoteLen, int nowMs, ffi.Pointer<ffi.Uint32> outTransportId) stackTransportBind = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 transport, ffi.Uint32 protocol, ffi.Pointer<ffi.Char> local, ffi.Size localLen, ffi.Pointer<ffi.Char> remote, ffi.Size remoteLen, ffi.Uint64 nowMs, ffi.Pointer<ffi.Uint32> outTransportId),
      int Function(int stack, int transport, int protocol, ffi.Pointer<ffi.Char> local, int localLen, ffi.Pointer<ffi.Char> remote, int remoteLen, int nowMs, ffi.Pointer<ffi.Uint32> outTransportId)>('sipral_stack_transport_bind');

  /// Say that a transport failed and what was written to it did not arrive.
  ///
  /// The transport is retired: its transactions fail now, effects are reported on the next
  /// `sipral_stack_poll`, and nothing is sent until sipral_stack_transport_bind. Not for one
  /// refused `sendto`: retiring the socket over an ICMP unreachable drops healthy calls.
  ///
  /// Also answers a `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` the application could not honour:
  /// on the number it would have bound, waiting requests stop waiting (RFC 3261 §18.1.1:
  /// trimmed into a datagram if it fits, else ended with 513), and an account waiting for a
  /// connection of its own to a server found by RFC 3263 sends its REGISTER to the next
  /// address at once (§4.3), asking for a connection there. A call refused at once for want
  /// of the stream waits nowhere: place it again, and it goes over the datagram where
  /// `datagram_without_stream_bytes` allows. A never-bound number is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` when no stream was asked for.
  ///
  /// The next poll raises `SIPRAL_EVENT_KIND_TRANSPORT_FAILED` before the effects.
  /// sipral_stack_transport_failed_with adds the TLS reason.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value. Reads no memory the caller owns.
  late final int Function(int stack, int transport, int error, int nowMs) stackTransportFailed = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 transport, ffi.Uint32 error, ffi.Uint64 nowMs),
      int Function(int stack, int transport, int error, int nowMs)>('sipral_stack_transport_failed');

  /// Say that a transport failed, with the TLS library's reason.
  ///
  /// Does what sipral_stack_transport_failed does, and carries `failure->tls` and
  /// `failure->detail` to `SIPRAL_EVENT_KIND_TRANSPORT_FAILED`. A connection that failed before
  /// any handshake belongs here too. A transport already down is not retired again but the
  /// event is still raised, so each failed reconnect is reported.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`, retiring nothing, for a TLS reason on a non-TLS/WSS
  /// transport, or a detail over SIPRAL_TRANSPORT_DETAIL_BYTES or not UTF-8.
  ///
  /// Safety
  ///
  /// `failure` must point at a `sipral_transport_failure_t` whose `size` member says how long
  /// it is, and its `detail` must be readable for `detail_len` bytes.
  late final int Function(int stack, ffi.Pointer<SipralTransportFailure> failure, int nowMs) stackTransportFailedWith = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralTransportFailure> failure, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<SipralTransportFailure> failure, int nowMs)>('sipral_stack_transport_failed_with');

  /// Say that a connection closed: the far end left, or a read returned zero.
  ///
  /// Retires like sipral_stack_transport_failed, but kept separate so an orderly close is
  /// distinguishable in logs. The event says `SIPRAL_TRANSPORT_ERROR_CLOSED`.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value. Reads no memory the caller owns.
  late final int Function(int stack, int transport, int nowMs) stackStreamClosed = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 transport, ffi.Uint64 nowMs),
      int Function(int stack, int transport, int nowMs)>('sipral_stack_stream_closed');

  /// Say that a connection is being opened, to be bound as `opening->transport`, and what it
  /// is checked against (ABI 1.11) and, from ABI 1.12, what client certificate it presents.
  ///
  /// Said before connecting, or at the latest before sipral_stack_transport_bind: once
  /// bound it carries the accounts on a connection of their own whose identity is this one
  /// alone, and an account of another asks for its own with
  /// `SIPRAL_EVENT_KIND_TRANSPORT_WANTED`, even with this one open. A multi-tenant PBX
  /// serves a SIP domain per tenant from one address, and a certificate valid for one
  /// tenant's domain says nothing of another's; a server that admits clients by certificate
  /// takes every request on a connection as from the user it presented. If it cannot be opened,
  /// sipral_stack_transport_failed_with on the same number moves on the accounts of this
  /// identity alone. A connection bound with nothing said of it is any account's, as the
  /// application checked it. Forgotten when it fails or closes, or when another is said to be
  /// opened for the same identity there before this one was bound.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for a protocol that is not a stream, a missing
  /// destination, a name, a pin or a client certificate's tag on TCP or WS, a pin that is not
  /// a SHA-256 fingerprint, or a name or a tag that is not one line of UTF-8.
  ///
  /// Safety
  ///
  /// `opening` must point at a `sipral_stream_opening_t` whose `size` member says how long it
  /// is, and its texts must be readable for the lengths beside them.
  late final int Function(int stack, ffi.Pointer<SipralStreamOpening> opening) stackStreamOpening = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralStreamOpening> opening),
      int Function(int stack, ffi.Pointer<SipralStreamOpening> opening)>('sipral_stack_stream_opening');

  /// Replace the STUN server list without recreating the stack.
  ///
  /// `servers` is comma-separated `host:port` in order of preference. Every mapped socket is
  /// asked again at once and keeps its answer until the new server replies; servers kept from
  /// the old list keep their back-off. On a `SIPRAL_NAT_OFF` stack the main transport starts
  /// being mapped; further datagram transports join at their next `sipral_stack_transport_bind`.
  ///
  /// An empty list stops asking: `Contact`s move back to socket addresses and re-register, and
  /// named media sockets are forgotten. `SIPRAL_STATUS_INVALID_ARGUMENT` for that with a TURN
  /// server configured, or for a bad entry. `SIPRAL_STATUS_NOT_SUPPORTED` for a list without
  /// `SIPRAL_FEATURE_STUN`.
  ///
  /// Safety
  ///
  /// `servers` must be readable for `servers_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> servers, int serversLen, int nowMs) stackStunServers = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> servers, ffi.Size serversLen, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Char> servers, int serversLen, int nowMs)>('sipral_stack_stun_servers');

  /// Ask where a media socket appears from, before a call is described on it.
  ///
  /// `local` is the bound `host:port`, the same text as the call's `media_address`. The request
  /// waits in sipral_stack_poll_stun; hand the answer to sipral_stack_receive_stun.
  /// `SIPRAL_EVENT_KIND_NAT_MAPPING` reports within 5.5 seconds. A call on that
  /// `media_address` is then described by the public address and asks for `a=rtcp-mux`.
  /// Placing one before the answer is `SIPRAL_STATUS_WRONG_STATE`.
  ///
  /// Until the call, the socket is asked again every twenty-five seconds to keep the NAT
  /// binding alive; keep draining the queue. At most one request per socket waits there. The
  /// call spends the mapping: name the socket again for a second call.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` without `SIPRAL_NAT_STUN`; `SIPRAL_STATUS_INVALID_ARGUMENT`
  /// for one of the stack's own signalling sockets.
  ///
  /// Safety
  ///
  /// `local` must be readable for `local_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs) stackNatMap = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> local, ffi.Size localLen, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs)>('sipral_stack_nat_map');

  /// Say that a media socket sipral_stack_nat_map named will carry no call, and release it.
  ///
  /// Its refreshes stop and a waiting request is dropped. A TURN relay is released with a
  /// Refresh of lifetime zero (RFC 8656 §8), waiting in sipral_stack_poll_stun. If its
  /// Allocate is still unanswered, a late answer is accepted through
  /// sipral_stack_receive_stun for up to forty seconds and released the same way. Without
  /// this call the server holds the allocation until its lifetime expires, up to ten minutes
  /// after `sipral_stack_destroy`. Keep the socket open while sipral_stack_nat_held says
  /// so, for the server's answer.
  ///
  /// Use it before closing a named socket that carried no call: a call not placed, and every
  /// named socket before destroy. A socket already used by a call, or never named, is a no-op.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` without `SIPRAL_NAT_STUN`; `SIPRAL_STATUS_INVALID_ARGUMENT`
  /// for one of the stack's own signalling sockets.
  ///
  /// Safety
  ///
  /// `local` must be readable for `local_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs) stackNatUnmap = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> local, ffi.Size localLen, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs)>('sipral_stack_nat_unmap');

  /// Whether the stack still needs a media socket after its call ended or
  /// sipral_stack_nat_unmap: `*out_held` is 1 while the TURN relay made on it is being
  /// given back and the server has not answered yet, and 0 once the socket can close.
  ///
  /// The relay goes back with a Refresh of lifetime zero (RFC 8656 §8) among the call's
  /// farewells or in sipral_stack_poll_stun. A server whose nonce went stale since the
  /// call's last request answers it with a 438, and the Refresh has to go again under the new
  /// nonce (§8.3); closed before that answer, the socket leaves the allocation to lapse at the
  /// end of its lifetime, up to ten minutes, holding the account's quota meanwhile. So while
  /// this says 1, keep the socket open, hand what arrives on it to
  /// sipral_stack_receive_stun (an ended call's `sipral_media_receive` answers
  /// `SIPRAL_STATUS_WRONG_STATE`), send what sipral_stack_poll_stun names from it, and ask
  /// again after each `sipral_stack_poll`. Usually one round trip; at most 39.5 seconds, the
  /// time a request waits for its answer (RFC 8489 §6.2.1).
  ///
  /// Also 1 for a socket whose relay waits for its call. 0 for a socket that never had a relay,
  /// for one a live call holds, and on a stack without a TURN server or without
  /// `SIPRAL_NAT_STUN`.
  ///
  /// Safety
  ///
  /// `local` must be readable for `local_len` bytes, and `out_held` must point at one
  /// `uint32_t`.
  late final int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, ffi.Pointer<ffi.Uint32> outHeld) stackNatHeld = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> local, ffi.Size localLen, ffi.Pointer<ffi.Uint32> outHeld),
      int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, ffi.Pointer<ffi.Uint32> outHeld)>('sipral_stack_nat_held');

  /// Take the next STUN request a media socket has to send.
  ///
  /// Same record and rules as `sipral_stack_poll_transmit`, on its own queue: loop until `len`
  /// is zero after every sipral_stack_nat_map, sipral_stack_receive_stun and
  /// `sipral_stack_poll`. Send from `source` exactly: the server reports the address it sees.
  /// `transport` is zero. `protocol` is UDP for a datagram, or TCP/TLS for bytes to write on
  /// the TURN connection from `source`.
  ///
  /// A call on a relayed socket also sends here until it has a media handle: Binding
  /// indications keeping the NAT open and the allocation refresh. After that they leave via
  /// `sipral_media_poll_transmit`. A call that moved to another socket gives the old one's
  /// relay back here: loop after `sipral_call_media_readdress` too.
  ///
  /// Safety
  ///
  /// `transmit` must point at a `sipral_transmit_t` whose `size` member says how long it is
  /// and whose buffers are writable for the capacities beside them.
  late final int Function(int stack, ffi.Pointer<SipralTransmit> transmit) stackPollStun = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralTransmit> transmit),
      int Function(int stack, ffi.Pointer<SipralTransmit> transmit)>('sipral_stack_poll_stun');

  /// Hand over a datagram that arrived on a media socket sipral_stack_nat_map named,
  /// before a call has media on it.
  ///
  /// Everything arriving on the socket comes here until the call's media handle exists:
  /// - TURN answers to what the call's relay sent (an unanswered refresh loses the relay);
  /// - the far end's early ICE checks: those signed with this call's password are kept, the
  ///   newest sixteen, and answered when the session opens (RFC 8445 §7.3), unless older than
  ///   39.5 seconds or the call ended;
  /// - between `SIPRAL_EVENT_KIND_MEDIA_STARTED` and `sipral_call_media`, anything, as through
  ///   `sipral_media_receive`.
  ///
  /// A socket shared by forked branches (`keep_all_forks`) keeps coming here; each datagram goes
  /// to the branch matching its ICE fragment, transaction or source (RFC 8839 §7.3). A stack
  /// without STUN accepts only that and returns `SIPRAL_STATUS_WRONG_STATE` otherwise.
  ///
  /// `to` is the receiving socket as named, `from` the sender. `SIPRAL_STATUS_OK` when taken;
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for anything else, dropping only that datagram. Only
  /// answers from the server's own address to this stack's own requests are believed: that is
  /// the defence against a forged mapping.
  ///
  /// Safety
  ///
  /// `data` must be readable for `len` bytes, `from` for `from_len`, and `to` for `to_len`.
  late final int Function(int stack, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, ffi.Pointer<ffi.Char> to, int toLen, int nowMs) stackReceiveStun = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Pointer<ffi.Char> from, ffi.Size fromLen, ffi.Pointer<ffi.Char> to, ffi.Size toLen, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, ffi.Pointer<ffi.Char> to, int toLen, int nowMs)>('sipral_stack_receive_stun');

  /// Say that the connection a `SIPRAL_TURN_STREAM_OPEN` asked for is open (for TLS, with the
  /// handshake done and the certificate checked by the platform).
  ///
  /// The socket's Allocate then waits in sipral_stack_poll_stun marked with `protocol`;
  /// the answer comes back through sipral_stack_turn_receive.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for a socket with no requested connection,
  /// `SIPRAL_STATUS_WRONG_STATE` without `SIPRAL_NAT_STUN`.
  ///
  /// Safety
  ///
  /// `local` must be readable for `local_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs) stackTurnConnected = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> local, ffi.Size localLen, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs)>('sipral_stack_turn_connected');

  /// Hand over bytes read from a media socket's TURN connection, in any chunking.
  ///
  /// Messages are reassembled (RFC 8656 §12.5) and routed like a datagram from the server: to
  /// the socket's relay, or to the call holding it (agent or media, audio included). Read the
  /// connection for as long as it is open; replies leave through `sipral_media_poll_transmit`.
  ///
  /// `SIPRAL_STATUS_STREAM_BROKEN` when the bytes are not TURN framing: close the connection.
  /// The relay is lost with it and no `SIPRAL_TURN_STREAM_CLOSE` follows.
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for a socket with no open connection.
  ///
  /// Safety
  ///
  /// `local` must be readable for `local_len` bytes, and `data` for `len`.
  late final int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, ffi.Pointer<ffi.Uint8> data, int len, int nowMs) stackTurnReceive = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> local, ffi.Size localLen, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, ffi.Pointer<ffi.Uint8> data, int len, int nowMs)>('sipral_stack_turn_receive');

  /// Say that a media socket's TURN connection closed, or could not be opened.
  ///
  /// The allocation was tied to the connection (RFC 8656 §3.2), so the relay is gone: one in
  /// progress becomes `SIPRAL_NAT_RELAY_FAILED`; a call using it loses that path when consent
  /// expires (RFC 7675). Name the socket again to get a new connection. `SIPRAL_STATUS_OK` for
  /// a connection already released.
  ///
  /// Safety
  ///
  /// `local` must be readable for `local_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs) stackTurnClosed = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> local, ffi.Size localLen, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<ffi.Char> local, int localLen, int nowMs)>('sipral_stack_turn_closed');

  /// Replace the TURN credential, for every relay allocated from now on.
  ///
  /// For a credential that expires, such as the time-limited ones a TURN REST service hands out
  /// (coturn's `use-auth-secret`, whose user name carries the expiry): once it has expired the
  /// server answers a new Allocate with 401, and the socket's `SIPRAL_EVENT_KIND_NAT_RELAY`
  /// says so. Hand in the next credential before then; the next `sipral_stack_nat_map` is
  /// allocated with it.
  ///
  /// Relays already asked for, waiting for their call, or held by a call keep the credential
  /// they were made with, through every Refresh, CreatePermission and ChannelBind: RFC 8656 §5
  /// requires every request on an allocation to carry the user name that created it, and a
  /// server answers another with 441. The server keeps honouring an allocation past its
  /// credential's expiry for as long as it is refreshed, which is what coturn does, so a call
  /// keeps its relay to the end.
  ///
  /// `password` is UTF-8 and need not end in a zero; it is copied and wiped from the stack's
  /// memory when replaced or destroyed. `SIPRAL_STATUS_INVALID_ARGUMENT` for an empty
  /// `username` or `password`; `SIPRAL_STATUS_WRONG_STATE` for a stack created without a
  /// `turn_server`; `SIPRAL_STATUS_NOT_SUPPORTED` without `SIPRAL_FEATURE_ICE`.
  ///
  /// Safety
  ///
  /// `username` must be readable for `username_len` bytes and `password` for `password_len`.
  late final int Function(int stack, ffi.Pointer<ffi.Char> username, int usernameLen, ffi.Pointer<ffi.Char> password, int passwordLen) stackTurnCredentials = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> username, ffi.Size usernameLen, ffi.Pointer<ffi.Char> password, ffi.Size passwordLen),
      int Function(int stack, ffi.Pointer<ffi.Char> username, int usernameLen, ffi.Pointer<ffi.Char> password, int passwordLen)>('sipral_stack_turn_credentials');

  /// The short name of an event kind, as a static NUL-terminated
  /// string, or null for a number this build has no kind for
  /// (reserved numbers included).
  ///
  /// The string belongs to the library and lives as long as it is
  /// loaded.
  ///
  /// Safety
  ///
  /// Reads no caller memory; safe from any thread.
  late final ffi.Pointer<ffi.Char> Function(int kind) eventKindName = library.lookupFunction<
      ffi.Pointer<ffi.Char> Function(ffi.Uint32 kind),
      ffi.Pointer<ffi.Char> Function(int kind)>('sipral_event_kind_name');

  /// How many lines a header field is on, in a whole SIP message.
  ///
  /// The name is case-insensitive and a compact form equals its long form
  /// (RFC 3261 §7.3.3). An absent field counts zero, not a failure.
  ///
  /// Safety
  ///
  /// `message` must be readable for `message_len` bytes and `name` for
  /// `name_len`, and `out_count` must point at one `size_t`.
  late final int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, ffi.Pointer<ffi.Size> outCount) messageHeaderCount = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> message, ffi.Size messageLen, ffi.Pointer<ffi.Char> name, ffi.Size nameLen, ffi.Pointer<ffi.Size> outCount),
      int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, ffi.Pointer<ffi.Size> outCount)>('sipral_message_header_count');

  /// Where one line of a header field is, in a whole SIP message.
  ///
  /// `index` is in arrival order, below `sipral_message_header_count`, else
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`. `out_offset` and `out_len` locate the
  /// value inside `message`, trimmed, line folds kept. For single list values
  /// use `sipral_message_header_element`.
  ///
  /// Safety
  ///
  /// As `sipral_message_header_count`, with `out_offset` and `out_len` each
  /// pointing at one `size_t`.
  late final int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, int index, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen) messageHeader = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> message, ffi.Size messageLen, ffi.Pointer<ffi.Char> name, ffi.Size nameLen, ffi.Size index, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen),
      int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, int index, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen)>('sipral_message_header');

  /// How many values a field whose value is a comma-separated list holds,
  /// across every line it is on.
  ///
  /// Per RFC 3261 §7.3.1 one line with commas equals several lines, so this
  /// splits at commas outside quotes and angle brackets. Only for list
  /// fields (`Diversion`, `Contact`...); a `Date` would split wrongly.
  ///
  /// Safety
  ///
  /// As `sipral_message_header_count`.
  late final int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, ffi.Pointer<ffi.Size> outCount) messageHeaderElementCount = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> message, ffi.Size messageLen, ffi.Pointer<ffi.Char> name, ffi.Size nameLen, ffi.Pointer<ffi.Size> outCount),
      int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, ffi.Pointer<ffi.Size> outCount)>('sipral_message_header_element_count');

  /// Where one value of a list field is, across every line the field is on.
  ///
  /// `index` is below `sipral_message_header_element_count`. Otherwise as
  /// `sipral_message_header`.
  ///
  /// Safety
  ///
  /// As `sipral_message_header`.
  late final int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, int index, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen) messageHeaderElement = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> message, ffi.Size messageLen, ffi.Pointer<ffi.Char> name, ffi.Size nameLen, ffi.Size index, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen),
      int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Char> name, int nameLen, int index, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen)>('sipral_message_header_element');

  /// The operating system says this process stops shortly.
  ///
  /// Synchronous, bounded by accounts and subscriptions, infallible. Nothing
  /// is sent (`docs/16-lifecycle.md` says why de-registering here is wrong)
  /// and nothing stays scheduled. Calls are left as they are. `out_report`
  /// receives the counts.
  ///
  /// Safety
  ///
  /// `out_report` must point at a `sipral_suspending_t` whose `size` member
  /// says how long it is.
  late final int Function(int stack, int nowMs, ffi.Pointer<SipralSuspending> outReport) stackSuspending = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 nowMs, ffi.Pointer<SipralSuspending> outReport),
      int Function(int stack, int nowMs, ffi.Pointer<SipralSuspending> outReport)>('sipral_stack_suspending');

  /// The process is awake again.
  ///
  /// An unmeasurable time passed and any transport may be dead. Beliefs are
  /// dropped and proved again, on the existing transport first (most wakes
  /// are short); sipral_account_rebind supplies a new one when asked.
  /// Safe without a matching sipral_stack_suspending: some platforms
  /// only notify on the way back.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int nowMs) stackResumed = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 nowMs),
      int Function(int stack, int nowMs)>('sipral_stack_resumed');

  /// The network changed; before and after are described.
  ///
  /// `*_link` is a SipralLink. `*_address` is the local address the
  /// transports are bound to, an IP literal without port; a change
  /// invalidates every transport and binding. `*_interface` is the
  /// platform's interface id, only compared, since two networks can hand out
  /// the same address. `*_resolves` says whether names resolve there, the
  /// one failure that looks healthy. Address and interface may be null with
  /// zero length.
  ///
  /// `out_recovery`, which may be null, receives a SipralRecovery.
  /// Cheap enough to call on every notification: usually the answer is
  /// `SIPRAL_RECOVERY_NOTHING` and nothing happens.
  ///
  /// Safety
  ///
  /// Every address and interface pointer must be readable for the length
  /// beside it or null with a length of zero, and `out_recovery` must point
  /// at one `uint32_t` or be null.
  late final int Function(int stack, int fromLink, ffi.Pointer<ffi.Char> fromAddress, int fromAddressLen, ffi.Pointer<ffi.Char> fromInterface, int fromInterfaceLen, int fromResolves, int toLink, ffi.Pointer<ffi.Char> toAddress, int toAddressLen, ffi.Pointer<ffi.Char> toInterface, int toInterfaceLen, int toResolves, int nowMs, ffi.Pointer<ffi.Uint32> outRecovery) stackNetworkChanged = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 fromLink, ffi.Pointer<ffi.Char> fromAddress, ffi.Size fromAddressLen, ffi.Pointer<ffi.Char> fromInterface, ffi.Size fromInterfaceLen, ffi.Uint32 fromResolves, ffi.Uint32 toLink, ffi.Pointer<ffi.Char> toAddress, ffi.Size toAddressLen, ffi.Pointer<ffi.Char> toInterface, ffi.Size toInterfaceLen, ffi.Uint32 toResolves, ffi.Uint64 nowMs, ffi.Pointer<ffi.Uint32> outRecovery),
      int Function(int stack, int fromLink, ffi.Pointer<ffi.Char> fromAddress, int fromAddressLen, ffi.Pointer<ffi.Char> fromInterface, int fromInterfaceLen, int fromResolves, int toLink, ffi.Pointer<ffi.Char> toAddress, int toAddressLen, ffi.Pointer<ffi.Char> toInterface, int toInterfaceLen, int toResolves, int nowMs, ffi.Pointer<ffi.Uint32> outRecovery)>('sipral_stack_network_changed');

  /// There is no usable interface. Nothing is tried or scheduled until
  /// sipral_stack_network_changed reports one back; the opposite of
  /// sipral_stack_name_resolution_lost.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int nowMs) stackInterfaceLost = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 nowMs),
      int Function(int stack, int nowMs)>('sipral_stack_interface_lost');

  /// Names no longer become addresses.
  ///
  /// Everything looks healthy while every address learned from a name may
  /// be wrong. Bindings whose registrar is a name stop being trusted; ones
  /// aimed at a literal address keep running.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int nowMs) stackNameResolutionLost = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 nowMs),
      int Function(int stack, int nowMs)>('sipral_stack_name_resolution_lost');

  /// Point an account at a transport and an address again.
  ///
  /// `remote` is where its requests go, `host:port`. `contact` is required:
  /// after an address change the old one is unreachable, and keeping it
  /// would register a binding that receives nothing.
  ///
  /// `transport` must already exist:
  /// SIPRAL_TRANSPORT_MAIN or
  /// one sipral_stack_transport_bind
  /// bound; anything else is `SIPRAL_STATUS_INVALID_ARGUMENT`. This does not
  /// open one.
  ///
  /// When recovery is waiting for it, the next rung runs at once instead of
  /// waiting out the back-off. Otherwise the account is still repointed and
  /// the next REGISTER uses it. A REGISTER its server's lookup released
  /// while the old `contact` could not reach the address found goes now:
  /// it waits two seconds after `SIPRAL_EVENT_KIND_LOCATED` for this call,
  /// for a socket bound on every interface whose route is known only then,
  /// and then fails as `SIPRAL_REGISTRATION_FAILURE_UNREACHABLE_CONTACT`.
  ///
  /// Safety
  ///
  /// `remote` must be readable for `remote_len` bytes and `contact` for
  /// `contact_len` bytes.
  late final int Function(int stack, int account, int transport, ffi.Pointer<ffi.Char> remote, int remoteLen, ffi.Pointer<ffi.Char> contact, int contactLen, int nowMs) accountRebind = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Uint32 transport, ffi.Pointer<ffi.Char> remote, ffi.Size remoteLen, ffi.Pointer<ffi.Char> contact, ffi.Size contactLen, ffi.Uint64 nowMs),
      int Function(int stack, int account, int transport, ffi.Pointer<ffi.Char> remote, int remoteLen, ffi.Pointer<ffi.Char> contact, int contactLen, int nowMs)>('sipral_account_rebind');

  /// Mark the process start, the zero of sipral_account_time_to_ready.
  ///
  /// Only the application knows the moment its users wait from. Each call
  /// clears and restarts every account's measurement.
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int nowMs) stackColdStart = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 nowMs),
      int Function(int stack, int nowMs)>('sipral_stack_cold_start');

  /// Write an account's registration down, so a later start can carry it
  /// on without a full handshake.
  ///
  /// `out_len` always receives the size; a null `buffer` with `capacity`
  /// zero asks for it and gets `SIPRAL_STATUS_BUFFER_TOO_SMALL`. Nothing is
  /// written to a short buffer.
  ///
  /// **The bytes are opaque; parsing them is not part of this ABI.** They are
  /// versioned and a build reads only its known layouts. Storing and
  /// protecting them is the application's: they name an address of record.
  ///
  /// A binding granted and not lapsed is kept while a REGISTER for it is
  /// unanswered too, with the sequence number that one used.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` when there is nothing to keep: never
  /// registered, never will, failed, or given up. The clock is read, not
  /// moved, so a snapshot on the way into suspend cannot reject a later
  /// `now_ms`.
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// `capacity` of zero, and `out_len` must point at one `size_t` or be
  /// null.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Uint8> buffer, int capacity, ffi.Pointer<ffi.Size> outLen, int nowMs) accountFreeze = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Uint8> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outLen, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Uint8> buffer, int capacity, ffi.Pointer<ffi.Size> outLen, int nowMs)>('sipral_account_freeze');

  /// Read one back, on an account that was added and has not registered.
  ///
  /// `asleep_ms` is how long the snapshot sat unused: only the application
  /// knows, since no wall clock is read here and instants die with the
  /// process. The binding keeps what it had left, less that.
  ///
  /// The account comes up
  /// SIPRAL_REGISTRATION_STATE_RESTORED,
  /// not registered, until the refresh this books confirms it.
  ///
  /// Refused with the account unchanged: `SIPRAL_STATUS_UNSUPPORTED_VERSION`
  /// for bytes a newer build wrote, `SIPRAL_STATUS_NOT_SUPPORTED` for an
  /// account that does not register, `SIPRAL_STATUS_INVALID_ARGUMENT` for
  /// bytes that are not a snapshot, are damaged, or belong to another
  /// address of record (which would register somebody else).
  ///
  /// Safety
  ///
  /// `snapshot` must be readable for `snapshot_len` bytes.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Uint8> snapshot, int snapshotLen, int asleepMs, int nowMs) accountThaw = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Uint8> snapshot, ffi.Size snapshotLen, ffi.Uint64 asleepMs, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Uint8> snapshot, int snapshotLen, int asleepMs, int nowMs)>('sipral_account_thaw');

  /// How long this account took to become reachable, from
  /// sipral_stack_cold_start. A queue's ring timeout must exceed it, or
  /// a waking phone is always skipped.
  ///
  /// `out_has_value` and `out_ms` are zero until there is an answer: before
  /// registration, for an account that never registers, or with no cold
  /// start declared. Zero with `out_has_value` set is a real answer.
  ///
  /// Safety
  ///
  /// `out_has_value` must point at one `uint32_t` and `out_ms` at one
  /// `uint64_t`.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Uint32> outHasValue, ffi.Pointer<ffi.Uint64> outMs) accountTimeToReady = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Uint32> outHasValue, ffi.Pointer<ffi.Uint64> outMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Uint32> outHasValue, ffi.Pointer<ffi.Uint64> outMs)>('sipral_account_time_to_ready');

  /// Say where a dialog's next hop actually is.
  ///
  /// The answer to
  /// SIPRAL_EVENT_KIND_RESOLVE_NEEDED,
  /// with `dialog` the handle that event carried. `addresses` is
  /// comma-separated `host:port` in RFC 3263 §4.3 priority order: the first
  /// one with an open transport of the wanted protocol is taken, the rest
  /// are kept for failover.
  ///
  /// `protocol` is a SipralTransport when the lookup named one (NAPTR,
  /// SRV), or zero to keep the flow's protocol. It is never opened: an
  /// address on an unbound protocol is passed over; answer again after
  /// sipral_stack_transport_bind.
  ///
  /// `SIPRAL_STATUS_OK` with nothing changed when no address is reachable.
  /// `SIPRAL_STATUS_STALE_HANDLE` for a dialog that has ended. No `now_ms`:
  /// nothing here is timed.
  ///
  /// Safety
  ///
  /// `addresses` must be readable for `addresses_len` bytes.
  late final int Function(int stack, int dialog, ffi.Pointer<ffi.Char> addresses, int addressesLen, int protocol) stackResolved = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle dialog, ffi.Pointer<ffi.Char> addresses, ffi.Size addressesLen, ffi.Uint32 protocol),
      int Function(int stack, int dialog, ffi.Pointer<ffi.Char> addresses, int addressesLen, int protocol)>('sipral_stack_resolved');

  /// Point an account's registration at another address.
  ///
  /// For a registrar with several targets. The binding's `Call-ID`,
  /// sequence and credentials are kept, so the registrar sees the same
  /// device continuing. A REGISTER in flight or booked is superseded at
  /// once; retargeting to the current address is `SIPRAL_STATUS_OK` and
  /// sends nothing.
  ///
  /// `registrar_address` is `host:port`, not a name.
  /// `SIPRAL_STATUS_NOT_SUPPORTED` for an account with no registrar.
  ///
  /// Safety
  ///
  /// `registrar_address` must be readable for `registrar_address_len`
  /// bytes.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Char> registrarAddress, int registrarAddressLen, int nowMs) accountRetarget = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Char> registrarAddress, ffi.Size registrarAddressLen, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Char> registrarAddress, int registrarAddressLen, int nowMs)>('sipral_account_retarget');

  /// Copy one call's diagnostic record into `buffer`, as the JSON
  /// `docs/14-diagnostics.md` describes.
  ///
  /// Readable during the call and after it, until the record is evicted
  /// (`sipral_stack_config_t::diagnostic_records` are kept, 32 when zero).
  /// An evicted or still empty record answers `SIPRAL_STATUS_OK` with `{}`.
  ///
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` when `buffer` cannot hold the whole
  /// document, with the length needed in `out_needed`.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// capacity of zero, and `out_needed` must point at one `size_t` or be null.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) callRecordJson = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_call_record_json');

  /// Copy the whole diagnostic document into `buffer`: what a bug report
  /// carries, as the JSON `docs/14-diagnostics.md` describes.
  ///
  /// The endpoint's own record (decisions outside any call), then one record
  /// per call still held, and the count of evicted records.
  ///
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` when `buffer` cannot hold the whole
  /// document, with the length needed in `out_needed`.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// capacity of zero, and `out_needed` must point at one `size_t` or be null.
  late final int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) stackDiagnosticsJson = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_stack_diagnostics_json');

  /// What a `conference` subscription holds about the conference as a
  /// whole (RFC 4575 §5.5). `SIPRAL_STATUS_NOT_SUPPORTED` when it holds
  /// none: another package, no document yet, or not live.
  ///
  /// Safety
  ///
  /// `out_conference` must point at a `sipral_conference_t` whose `size`
  /// member says how long it is.
  late final int Function(int stack, int subscription, ffi.Pointer<SipralConference> outConference) subscriptionConference = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Pointer<SipralConference> outConference),
      int Function(int stack, int subscription, ffi.Pointer<SipralConference> outConference)>('sipral_subscription_conference');

  /// One user of the conference, by index, in the order the focus first
  /// named them. The index is stable only until the next
  /// `SIPRAL_EVENT_KIND_CONFERENCE_CHANGED`.
  ///
  /// Safety
  ///
  /// `out_user` must point at a `sipral_conference_user_t` whose `size`
  /// member says how long it is.
  late final int Function(int stack, int subscription, int index, ffi.Pointer<SipralConferenceUser> outUser) subscriptionConferenceUserAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Size index, ffi.Pointer<SipralConferenceUser> outUser),
      int Function(int stack, int subscription, int index, ffi.Pointer<SipralConferenceUser> outUser)>('sipral_subscription_conference_user_at');

  /// Text about the conference or a user, as `which` (a
  /// SipralConferenceText) and `index` say. `out_needed` gets the bytes
  /// needed including the NUL; a small buffer is
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` with nothing written; absent text is
  /// just the NUL.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// capacity of zero, and `out_needed` must point at one `size_t` or be
  /// null.
  late final int Function(int stack, int subscription, int index, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) subscriptionConferenceText = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle subscription, ffi.Size index, ffi.Uint32 which, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, int subscription, int index, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_subscription_conference_text');

  /// Put (`focus` 1) or remove (0) `isfocus` on this call's `Contact` from
  /// the next message on (RFC 4579 §4.2): the answer, or the next re-INVITE
  /// or UPDATE on an established call.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int call, int focus) callSetFocus = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 focus),
      int Function(int stack, int call, int focus)>('sipral_call_set_focus');

  /// The conference URI when the far end's `Contact` has `isfocus` (RFC 4579
  /// §4.2), copied as `sipral_subscription_conference_text` copies.
  /// `SIPRAL_STATUS_NOT_A_FOCUS` otherwise.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// capacity of zero, and `out_needed` must point at one `size_t` or be
  /// null.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) callConferenceUri = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_call_conference_uri');

  /// Subscribe to the conference package of the call's focus (RFC 4579
  /// §3.4), outside the call's dialog, from the call's account. The
  /// subscription outlives the call. `SIPRAL_STATUS_NOT_A_FOCUS` when the
  /// far end is not a focus.
  ///
  /// Safety
  ///
  /// `out_subscription` must point at one `sipral_handle_t`.
  late final int Function(int stack, int call, ffi.Pointer<SipralHandle> outSubscription, int nowMs) callSubscribeConference = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralHandle> outSubscription, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralHandle> outSubscription, int nowMs)>('sipral_call_subscribe_conference');

  /// Publish this account's presence (RFC 3903, RFC 3856 §6.2). Later calls
  /// modify the same publication; the stack refreshes it until
  /// sipral_account_unpublish_presence.
  ///
  /// The PUBLISH is only queued on return; the outcome arrives as
  /// `SIPRAL_EVENT_KIND_PRESENCE_CHANGED` with `SIPRAL_PRESENCE_KIND_PUBLICATION`.
  ///
  /// Safety
  ///
  /// `presence` must point at a `sipral_presence_t` whose `size` member
  /// says how long it is, with its pointer readable for the length beside
  /// it.
  late final int Function(int stack, int account, ffi.Pointer<SipralPresence> presence, int nowMs) accountPublishPresence = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<SipralPresence> presence, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<SipralPresence> presence, int nowMs)>('sipral_account_publish_presence');

  /// Take this account's published presence away (RFC 3903 §4.5):
  /// `SIPRAL_PUBLICATION_STATE_REMOVED` says when it is gone.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` for an account that has published none.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int account, int nowMs) accountUnpublishPresence = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Uint64 nowMs),
      int Function(int stack, int account, int nowMs)>('sipral_account_unpublish_presence');

  /// Queue text the user typed for the far end, UTF-8.
  /// Sent every 300 ms within the far end's rate, with `red` redundancy
  /// when agreed. CR, LF or CR LF is a new line; U+0008 erases.
  ///
  /// `SIPRAL_STATUS_NOT_NEGOTIATED` without a text stream;
  /// `SIPRAL_STATUS_EXHAUSTED` when the queue is full (nothing queued).
  ///
  /// Safety
  ///
  /// `text` must be readable for `text_len` bytes.
  late final int Function(int media, ffi.Pointer<ffi.Char> text, int textLen) mediaSendText = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Char> text, ffi.Size textLen),
      int Function(int media, ffi.Pointer<ffi.Char> text, int textLen)>('sipral_media_send_text');

  /// The next datagram due on the call's text socket.
  /// `len` zero means nothing due; poll again at the stack's deadline. Send
  /// from the `text_address` socket, not the audio one.
  ///
  /// Safety
  ///
  /// `packet` must point at a `sipral_media_packet_t` as
  /// `sipral_media_capture` describes.
  late final int Function(int media, int nowMs, ffi.Pointer<SipralMediaPacket> packet) mediaPollText = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Uint64 nowMs, ffi.Pointer<SipralMediaPacket> packet),
      int Function(int media, int nowMs, ffi.Pointer<SipralMediaPacket> packet)>('sipral_media_poll_text');

  /// Take a datagram off the call's text socket.
  /// `out_taken` is 1 when it was this call's text, else 0 (not RTP, other
  /// payload type, not the latched source, or no text stream).
  ///
  /// Safety
  ///
  /// `data` must be readable for `len` bytes, `from` for `from_len`, and
  /// `out_taken` must point at one `uint32_t` or be null.
  late final int Function(int media, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, int nowMs, ffi.Pointer<ffi.Uint32> outTaken) mediaReceiveText = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Pointer<ffi.Char> from, ffi.Size fromLen, ffi.Uint64 nowMs, ffi.Pointer<ffi.Uint32> outTaken),
      int Function(int media, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, int nowMs, ffi.Pointer<ffi.Uint32> outTaken)>('sipral_media_receive_text');

  /// Record a call to a recording server (RFC 7866), and write the
  /// recording session's handle to `out_recording`.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` before `SIPRAL_EVENT_KIND_MEDIA_STARTED`,
  /// for a call whose media this stack does not run, or one already
  /// recorded. Sent from the call's account; a stream transport when too
  /// large for UDP. Stopped by sipral_call_stop_recording_to,
  /// `sipral_call_hangup` on it, or the server hanging up.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_record_config_t` whose `size` member
  /// says how long it is, with every pointer in it readable for the length
  /// beside it, and `out_recording` at one `sipral_handle_t`.
  late final int Function(int stack, int call, ffi.Pointer<SipralRecordConfig> config, ffi.Pointer<SipralHandle> outRecording, int nowMs) callRecordTo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralRecordConfig> config, ffi.Pointer<SipralHandle> outRecording, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralRecordConfig> config, ffi.Pointer<SipralHandle> outRecording, int nowMs)>('sipral_call_record_to');

  /// Stop copies at once and hang up the recording session. `call` is the
  /// recorded call. `SIPRAL_STATUS_WRONG_STATE` when nothing records it.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int nowMs) callStopRecordingTo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint64 nowMs),
      int Function(int stack, int call, int nowMs)>('sipral_call_stop_recording_to');

  /// The next copy of this call's audio for its recording server.
  /// `len` zero means none waiting. `out_far_end` is 0 to send from
  /// `this_end`, 1 from `far_end`. Drain every frame: copies older than a
  /// second are dropped, oldest first.
  ///
  /// Safety
  ///
  /// `packet` must point at a `sipral_media_packet_t` as
  /// `sipral_media_capture` describes, and `out_far_end` at one
  /// `uint32_t`.
  late final int Function(int media, ffi.Pointer<SipralMediaPacket> packet, ffi.Pointer<ffi.Uint32> outFarEnd) mediaPollRecording = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<SipralMediaPacket> packet, ffi.Pointer<ffi.Uint32> outFarEnd),
      int Function(int media, ffi.Pointer<SipralMediaPacket> packet, ffi.Pointer<ffi.Uint32> outFarEnd)>('sipral_media_poll_recording');

  /// Start recording the signalling this stack is fed (`docs/18-replay.md`).
  /// Starting moves the stack onto a fresh seed derived one way from
  /// `entropy`; the recording carries that seed, never `entropy`, and
  /// stopping moves the stack on again. It records what arrives, never what
  /// this end sent.
  ///
  /// `note` is one line of prose for whoever opens the file later, or null
  /// for none.
  ///
  /// A running recording is replaced, not refused: nothing is written until
  /// `sipral_stack_recording_stop`.
  ///
  /// Safety
  ///
  /// `note` must be readable for `note_len` bytes or be null with a length
  /// of zero.
  late final int Function(int stack, ffi.Pointer<ffi.Char> note, int noteLen) stackRecordingStart = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> note, ffi.Size noteLen),
      int Function(int stack, ffi.Pointer<ffi.Char> note, int noteLen)>('sipral_stack_recording_start');

  /// Stop the recording sipral_stack_recording_start began, and copy
  /// the text of it into `buffer` (`docs/18-replay.md`).
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` when no recording is running. Also
  /// `SIPRAL_STATUS_WRONG_STATE`, with the reason in the last error, when a
  /// message could not go in the text format (a non-text body); then nothing
  /// is produced, since a recording missing a message would replay differently.
  ///
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` when `buffer` cannot hold the whole
  /// text, with the length needed in `out_needed`; asking again returns the
  /// same recording. Once copied out whole, the recording is gone from the stack.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// capacity of zero, and `out_needed` must point at one `size_t` or be null.
  late final int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) stackRecordingStop = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_stack_recording_stop');

  /// Ask the platform for its devices and say how many the list holds.
  ///
  /// Known devices keep their ids; gone ones keep their rows, marked absent.
  /// For a settings screen, not polling: the engine refreshes on platform
  /// notices. `SIPRAL_STATUS_DEVICE_TIMED_OUT` past `audio_probe_ms`, with
  /// the list unchanged.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t` or be null.
  late final int Function(int stack, ffi.Pointer<ffi.Size> outCount) audioRefresh = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Size> outCount),
      int Function(int stack, ffi.Pointer<ffi.Size> outCount)>('sipral_audio_refresh');

  /// How many devices the list holds, present or not.
  ///
  /// The first read of a list asks the platform, so no refresh is needed.
  /// `SIPRAL_STATUS_DEVICE_TIMED_OUT` past `audio_probe_ms`; the next read
  /// asks again.
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(int stack, ffi.Pointer<ffi.Size> outCount) audioDeviceCount = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Size> outCount),
      int Function(int stack, ffi.Pointer<ffi.Size> outCount)>('sipral_audio_device_count');

  /// The device at `index` in the list, and its name into `buffer`.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` past the end. The name is UTF-8 with a
  /// trailing NUL; `out_needed`, when not null, receives its length with the
  /// NUL. `SIPRAL_STATUS_BUFFER_TOO_SMALL` writes neither `buffer` nor
  /// `out_device`.
  ///
  /// Safety
  ///
  /// `out_device` must point at a `sipral_audio_device_t` whose `size`
  /// member says how long it is; `buffer` must be writable for `capacity`
  /// bytes or null with a capacity of zero; `out_needed` must point at one
  /// `size_t` or be null.
  late final int Function(int stack, int index, ffi.Pointer<SipralAudioDevice> outDevice, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) audioDeviceAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Size index, ffi.Pointer<SipralAudioDevice> outDevice, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, int index, ffi.Pointer<SipralAudioDevice> outDevice, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_audio_device_at');

  /// Put a role on a device, or back on the system's route with a
  /// `device` of zero.
  ///
  /// Refused before any platform call, changing nothing:
  /// `SIPRAL_STATUS_NO_SUCH_DEVICE` for an unknown id,
  /// `SIPRAL_STATUS_DEVICE_UNUSABLE` for a device absent or without channels
  /// in the role's direction, `SIPRAL_STATUS_NOT_SUPPORTED` where the
  /// platform cannot separate the role (on macOS the microphone follows the
  /// system's input).
  ///
  /// While active the role reopens at once, keeping gain and mute, and
  /// `SIPRAL_AUDIO_CHANGE_SELECTED` follows. A chosen device that is
  /// unplugged stays the preference and is used again when it returns.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack, int role, int device) audioSelect = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 role, ffi.Uint32 device),
      int Function(int stack, int role, int device)>('sipral_audio_select');

  /// What a role was asked to be on (zero: the system's route) and what it
  /// runs on (zero: not open). They differ while a chosen device is absent.
  ///
  /// Safety
  ///
  /// Each out parameter must point at one `uint32_t` or be null.
  late final int Function(int stack, int role, ffi.Pointer<ffi.Uint32> outSelected, ffi.Pointer<ffi.Uint32> outRunning) audioSelection = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 role, ffi.Pointer<ffi.Uint32> outSelected, ffi.Pointer<ffi.Uint32> outRunning),
      int Function(int stack, int role, ffi.Pointer<ffi.Uint32> outSelected, ffi.Pointer<ffi.Uint32> outRunning)>('sipral_audio_selection');

  /// Set the gain of one direction, fixed-point with 256 for unity, capped
  /// at 1024. Input is the microphone gain, output the volume. Applied to
  /// the frames, not the OS control, and kept across device changes.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack, int direction, int gain) audioSetGain = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 direction, ffi.Uint32 gain),
      int Function(int stack, int direction, int gain)>('sipral_audio_set_gain');

  /// The gain of one direction, in the steps `sipral_audio_set_gain` takes.
  ///
  /// Safety
  ///
  /// `out_gain` must point at one `uint32_t`.
  late final int Function(int stack, int direction, ffi.Pointer<ffi.Uint32> outGain) audioGain = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 direction, ffi.Pointer<ffi.Uint32> outGain),
      int Function(int stack, int direction, ffi.Pointer<ffi.Uint32> outGain)>('sipral_audio_gain');

  /// Mute or unmute one direction, kept across device changes. A muted
  /// microphone sends silence, so the far end hears a stream, not a gap.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack, int direction, int muted) audioSetMuted = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 direction, ffi.Uint32 muted),
      int Function(int stack, int direction, int muted)>('sipral_audio_set_muted');

  /// Whether one direction is muted: one or zero into `out_muted`.
  ///
  /// Safety
  ///
  /// `out_muted` must point at one `uint32_t`.
  late final int Function(int stack, int direction, ffi.Pointer<ffi.Uint32> outMuted) audioMuted = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 direction, ffi.Pointer<ffi.Uint32> outMuted),
      int Function(int stack, int direction, ffi.Pointer<ffi.Uint32> outMuted)>('sipral_audio_muted');

  /// The meter of one direction: the peak sample of the last 100 ms, 0 to
  /// 32767, held one to two windows. Cheap to poll per frame; zero while
  /// nothing is open.
  ///
  /// Safety
  ///
  /// `out_peak` must point at one `uint32_t`.
  late final int Function(int stack, int direction, ffi.Pointer<ffi.Uint32> outPeak) audioLevel = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 direction, ffi.Pointer<ffi.Uint32> outPeak),
      int Function(int stack, int direction, ffi.Pointer<ffi.Uint32> outPeak)>('sipral_audio_level');

  /// Open the devices and start the pump now. The only way under
  /// `SIPRAL_AUDIO_ACTIVATION_MANUAL`; early under automatic activation.
  /// `SIPRAL_STATUS_DEVICE_UNUSABLE` or `SIPRAL_STATUS_DEVICE_TIMED_OUT` for
  /// a direction that failed: the engine is still active, silent there.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack) audioActivate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack),
      int Function(int stack)>('sipral_audio_activate');

  /// Close the devices and stop the pump. The calls stay attached and get
  /// their audio back on the next activation.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack) audioDeactivate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack),
      int Function(int stack)>('sipral_audio_deactivate');

  /// Ring on the ringer's device (or the loudspeaker) until
  /// `sipral_audio_stop_ringing`, or once when `looped` is zero. Mono 16-bit
  /// samples at `sample_rate_hz`, copied before return. Under automatic
  /// activation a ring opens the devices.
  ///
  /// Safety
  ///
  /// `samples` must be readable for `sample_count` `int16_t`.
  late final int Function(int stack, ffi.Pointer<ffi.Int16> samples, int sampleCount, int sampleRateHz, int looped) audioRing = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Int16> samples, ffi.Size sampleCount, ffi.Uint32 sampleRateHz, ffi.Uint32 looped),
      int Function(int stack, ffi.Pointer<ffi.Int16> samples, int sampleCount, int sampleRateHz, int looped)>('sipral_audio_ring');

  /// Stop the ring. Under automatic activation, with no call up, the
  /// devices close with it.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack) audioStopRinging = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack),
      int Function(int stack)>('sipral_audio_stop_ringing');

  /// What the engine is doing: whether it is active, whether the platform
  /// cancels echo, the delay a canceller needs, and where each role runs.
  ///
  /// Safety
  ///
  /// `out_info` must point at a `sipral_audio_info_t` whose `size` member
  /// says how long it is.
  late final int Function(int stack, ffi.Pointer<SipralAudioInfo> outInfo) audioInfo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralAudioInfo> outInfo),
      int Function(int stack, ffi.Pointer<SipralAudioInfo> outInfo)>('sipral_audio_info');

  /// Turn the platform's echo cancellation on or off on a running stack:
  /// `on` is a `SipralToggle`, and zero leaves it.
  ///
  /// Open devices are reopened at once with or without the platform
  /// processing, on the same devices with gain and mute, each reported as
  /// `SIPRAL_AUDIO_CHANGE_REOPENED`. A call hears a short gap; a refused
  /// direction is `SIPRAL_AUDIO_CHANGE_UNAVAILABLE`. Closed devices use it
  /// on the next open. `sipral_audio_info_t` says what the platform did.
  /// `SIPRAL_STATUS_WRONG_STATE` in application mode.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack, int on) audioSetSystemEchoCancellation = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 on),
      int Function(int stack, int on)>('sipral_audio_set_system_echo_cancellation');

  /// Send this stack's log to `callback`, at `level` and louder, or turn it
  /// off with `SIPRAL_LOG_LEVEL_OFF` or a null callback.
  ///
  /// Off by default and free when off. A second call replaces callback and
  /// level on this stack; queued lines go to the new callback. Turning off
  /// drops the queue. Details: `docs/17-observability.md`. A level above
  /// `SIPRAL_LOG_LEVEL_TRACE` is `SIPRAL_STATUS_INVALID_ARGUMENT`.
  ///
  /// Safety
  ///
  /// `callback`, when not null, is called inside later calls into this stack,
  /// after the stack is released (see SipralLogCallback). `user_data`
  /// must stay valid until the log is replaced or off and no thread is
  /// inside this stack.
  late final int Function(int stack, int level, ffi.Pointer<ffi.NativeFunction<SipralLogCallback>> callback, ffi.Pointer<ffi.Void> userData) stackLog = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 level, ffi.Pointer<ffi.NativeFunction<SipralLogCallback>> callback, ffi.Pointer<ffi.Void> userData),
      int Function(int stack, int level, ffi.Pointer<ffi.NativeFunction<SipralLogCallback>> callback, ffi.Pointer<ffi.Void> userData)>('sipral_stack_log');

  /// Copy a redacted snapshot of this stack into `buffer` for a crash
  /// report: accounts and registrations, calls and states, transports, media
  /// sessions, last refused calls, queues, RTP port range and counters. At
  /// most `SIPRAL_STATE_TEXT_MAX` bytes with the NUL.
  ///
  /// Safe from any thread and never waits. If another thread holds the
  /// stack, the last snapshot kept by a poll (at most once a second) is
  /// returned, and its first line says so. A media session busy on a frame
  /// is reported as busy.
  ///
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL`, with the length needed in `out_needed`,
  /// when it does not fit; `out_needed` may be null.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes or be null with a
  /// capacity of zero, and `out_needed` must point at one `size_t` or be null.
  late final int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) stackStateText = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_stack_state_text');

  /// Reserve a free even port from this stack's RTP range, with the odd
  /// port above it kept for RTCP, and write it to `out_port`.
  ///
  /// `SIPRAL_STATUS_EXHAUSTED` when every pair is taken (the last error
  /// gives the range size). `SIPRAL_STATUS_WRONG_STATE` without a range.
  ///
  /// Safety
  ///
  /// `out_port` must point at one `uint32_t`.
  late final int Function(int stack, ffi.Pointer<ffi.Uint32> outPort) stackRtpPortReserve = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Uint32> outPort),
      int Function(int stack, ffi.Pointer<ffi.Uint32> outPort)>('sipral_stack_rtp_port_reserve');

  /// Give back a reserved port no call used. A port a call took comes back
  /// by itself. `SIPRAL_STATUS_INVALID_ARGUMENT` for one not reserved,
  /// including a second release.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int port) stackRtpPortRelease = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 port),
      int Function(int stack, int port)>('sipral_stack_rtp_port_release');

  /// Verify incoming callers against `config`'s trust anchors from now on
  /// (RFC 8224 §6.2).
  ///
  /// Replaces any earlier setting. Reporting accounts verify only with at
  /// least one anchor; `SIPRAL_STIR_VERIFICATION_STRICT` accounts always do.
  /// `config.unix_seconds` sets the wall clock at `now_ms`; zero keeps the
  /// previous one and is `SIPRAL_STATUS_WRONG_STATE` the first time. A stack
  /// whose accounts only sign also calls this, with no anchors.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for anchors that are not P-256
  /// certificates; `SIPRAL_STATUS_NOT_SUPPORTED` without `SIPRAL_FEATURE_STIR`.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_stir_config_t` whose `size` member
  /// says how long it is, with `anchors` readable for `anchors_len` bytes.
  late final int Function(int stack, ffi.Pointer<SipralStirConfig> config, int nowMs) stackStir = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralStirConfig> config, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<SipralStirConfig> config, int nowMs)>('sipral_stack_stir');

  /// The certificate chain for a call's `Identity`, fetched from the URL of
  /// `SIPRAL_VERIFICATION_STAGE_CERTIFICATE_WANTED`: PEM or DER, signing
  /// certificate first. Null and zero if it could not be fetched.
  ///
  /// The verdict is reached and the call delivered or refused before this
  /// returns; the events come from the next `sipral_stack_poll`.
  /// `SIPRAL_STATUS_STALE_HANDLE` for a call no longer waiting.
  ///
  /// Safety
  ///
  /// `chain` must be readable for `chain_len` bytes, or null with a length
  /// of zero.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Uint8> chain, int chainLen, int nowMs) callStirCertificate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Uint8> chain, ffi.Size chainLen, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<ffi.Uint8> chain, int chainLen, int nowMs)>('sipral_call_stir_certificate');

  /// How many streams one call's encryption report has (one audio stream).
  ///
  /// Safety
  ///
  /// `out_count` must point at one `size_t`.
  late final int Function(int media, ffi.Pointer<ffi.Size> outCount) mediaEncryptionCount = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Size> outCount),
      int Function(int media, ffi.Pointer<ffi.Size> outCount)>('sipral_media_encryption_count');

  /// How one stream of a call is protected now. An index past the end is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`.
  ///
  /// Safety
  ///
  /// `out_stream` must point at a `sipral_stream_encryption_t` whose `size`
  /// member says how long it is.
  late final int Function(int media, int index, ffi.Pointer<SipralStreamEncryption> outStream) mediaEncryptionAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Size index, ffi.Pointer<SipralStreamEncryption> outStream),
      int Function(int media, int index, ffi.Pointer<SipralStreamEncryption> outStream)>('sipral_media_encryption_at');

  /// Listen for keypad digits in the far-end audio as `mode` (a
  /// SipralDtmfDetection) says. `SIPRAL_STATUS_WRONG_STATE` if this
  /// stack does not run the call's media.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int mode) callDtmfDetection = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 mode),
      int Function(int stack, int call, int mode)>('sipral_call_dtmf_detection');

  /// Listen for call progress and decide who answered, as `config` says;
  /// `config.listen` off stops. Call right after `sipral_call_place`. Each
  /// finding is a `SIPRAL_EVENT_KIND_PROGRESS_DETECTED`.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` if this stack does not run the call's media;
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for a bad value, changing nothing.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_progress_config_t` whose `size`
  /// member says how long it is.
  late final int Function(int stack, int call, ffi.Pointer<SipralProgressConfig> config) callDetectProgress = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralProgressConfig> config),
      int Function(int stack, int call, ffi.Pointer<SipralProgressConfig> config)>('sipral_call_detect_progress');

  /// Beep while the call is recorded, as `tone` says; `tone.enabled` off
  /// silences it. Applies at once to a running recording.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` if this stack does not run the call's media;
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` naming the bad member, changing nothing.
  ///
  /// Safety
  ///
  /// `tone` must point at a `sipral_consent_tone_t` whose `size` member
  /// says how long it is.
  late final int Function(int stack, int call, ffi.Pointer<SipralConsentTone> tone) callConsentTone = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralConsentTone> tone),
      int Function(int stack, int call, ffi.Pointer<SipralConsentTone> tone)>('sipral_call_consent_tone');

  /// Start recording this call to `path` as `options` say. With every option
  /// zero this is sipral_media_record_start.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for invalid options or a refused path;
  /// `SIPRAL_STATUS_NOT_SUPPORTED` for Ogg Opus in a build without Opus;
  /// `SIPRAL_STATUS_RECORDING_FAILED` when the header could not be written.
  ///
  /// Safety
  ///
  /// `path` must be readable for `path_len` bytes, and `options` must point
  /// at a `sipral_recording_options_t` whose `size` member says how long
  /// it is.
  late final int Function(int media, ffi.Pointer<ffi.Char> path, int pathLen, ffi.Pointer<SipralRecordingOptions> options) mediaRecordStartWith = library.lookupFunction<
      ffi.Int32 Function(SipralHandle media, ffi.Pointer<ffi.Char> path, ffi.Size pathLen, ffi.Pointer<SipralRecordingOptions> options),
      int Function(int media, ffi.Pointer<ffi.Char> path, int pathLen, ffi.Pointer<SipralRecordingOptions> options)>('sipral_media_record_start_with');

  /// Make a local conference on this stack, holding only this end if it
  /// takes part, and write its handle to `out_conference`.
  ///
  /// In device mode the engine carries it at once, opening the devices
  /// under automatic activation.
  ///
  /// `SIPRAL_STATUS_CONFERENCE_REFUSED` for a rate other than 8, 16, 32 or
  /// 48 kHz, or more than 1024 members.
  ///
  /// Safety
  ///
  /// `config` must point at a `sipral_local_conference_config_t` whose
  /// `size` says how long it is, and `out_conference` at one `sipral_handle_t`.
  late final int Function(int stack, ffi.Pointer<SipralLocalConferenceConfig> config, ffi.Pointer<SipralHandle> outConference) localConferenceCreate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralLocalConferenceConfig> config, ffi.Pointer<SipralHandle> outConference),
      int Function(int stack, ffi.Pointer<SipralLocalConferenceConfig> config, ffi.Pointer<SipralHandle> outConference)>('sipral_local_conference_create');

  /// End a conference. Its calls carry their own audio again (in device
  /// mode the engine takes them back), a running recording is finished, and
  /// the handle is stale.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int conference) localConferenceDestroy = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference),
      int Function(int conference)>('sipral_local_conference_destroy');

  /// Add a call, from the next tick, at its codec's rate; its far end hears
  /// everybody but itself.
  ///
  /// The call needs running media. `SIPRAL_STATUS_CONFERENCE_REFUSED` when
  /// full, for a call already in a conference or joined with
  /// `sipral_call_join`, or for an unmixable codec (rate not 8, 16, 32 or
  /// 48 kHz, or frames over 60 ms).
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int conference, int call) localConferenceAdd = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, SipralHandle call),
      int Function(int conference, int call)>('sipral_local_conference_add');

  /// Take a call out, from the next tick. Its media is the application's
  /// again (in device mode, the engine's).
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` for a call that is not in it.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int conference, int call) localConferenceRemove = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, SipralHandle call),
      int Function(int conference, int call)>('sipral_local_conference_remove');

  /// Mute or unmute one direction of a member from the next tick: input
  /// (others stop hearing it) or output (it stops hearing).
  /// `direction` is `SIPRAL_AUDIO_DIRECTION_INPUT` or `_OUTPUT`; `member` is a
  /// call in the conference, or the conference handle for this end.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` for a member that is not in it.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int conference, int member, int direction, int muted) localConferenceSetMuted = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, SipralHandle member, ffi.Uint32 direction, ffi.Uint32 muted),
      int Function(int conference, int member, int direction, int muted)>('sipral_local_conference_set_muted');

  /// Set one direction's level for a member, from the next tick, in
  /// `sipral_audio_set_gain` steps: 256 unity, 1024 at most. Input is what
  /// others hear of it; output is what it hears.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int conference, int member, int direction, int gain) localConferenceSetGain = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, SipralHandle member, ffi.Uint32 direction, ffi.Uint32 gain),
      int Function(int conference, int member, int direction, int gain)>('sipral_local_conference_set_gain');

  /// How the conference stands.
  ///
  /// Safety
  ///
  /// `out_info` must point at a `sipral_local_conference_info_t` whose
  /// `size` says how long it is.
  late final int Function(int conference, ffi.Pointer<SipralLocalConferenceInfo> outInfo) localConferenceInfo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, ffi.Pointer<SipralLocalConferenceInfo> outInfo),
      int Function(int conference, ffi.Pointer<SipralLocalConferenceInfo> outInfo)>('sipral_local_conference_info');

  /// One member by index: this end first if it takes part, then calls in
  /// join order. Stable until the next join or leave.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for an index past the last member.
  ///
  /// Safety
  ///
  /// `out_member` must point at a `sipral_local_conference_member_t` whose
  /// `size` says how long it is.
  late final int Function(int conference, int index, ffi.Pointer<SipralLocalConferenceMember> outMember) localConferenceMemberAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, ffi.Size index, ffi.Pointer<SipralLocalConferenceMember> outMember),
      int Function(int conference, int index, ffi.Pointer<SipralLocalConferenceMember> outMember)>('sipral_local_conference_member_at');

  /// Who talked in the last tick, loudest at index zero. Muted members are
  /// never listed.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` past the last talker (count in
  /// `sipral_local_conference_info_t::talkers`).
  ///
  /// Safety
  ///
  /// `out_member` must point at one `sipral_handle_t`.
  late final int Function(int conference, int index, ffi.Pointer<SipralHandle> outMember) localConferenceTalkerAt = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, ffi.Size index, ffi.Pointer<SipralHandle> outMember),
      int Function(int conference, int index, ffi.Pointer<SipralHandle> outMember)>('sipral_local_conference_talker_at');

  /// 20 ms of conference in application mode. `mic` is this end's frame,
  /// `sipral_local_conference_info_t::frame_samples` long; `speaker` gets
  /// what this end hears, same length, written to `out_written`. Without
  /// this end, `mic` may be null and `speaker` gets silence.
  ///
  /// Call every 20 ms from the audio thread, then drain
  /// `sipral_local_conference_poll_transmit`.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` in device mode;
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for a wrong frame length;
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` for a short speaker buffer, with the
  /// length needed in `out_written`.
  ///
  /// Safety
  ///
  /// `mic` readable for `mic_count` `int16_t`, `speaker` writable for
  /// `capacity` `int16_t`, `out_written` one `size_t` or null.
  late final int Function(int conference, int nowMs, ffi.Pointer<ffi.Int16> mic, int micCount, ffi.Pointer<ffi.Int16> speaker, int capacity, ffi.Pointer<ffi.Size> outWritten) localConferenceTick = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, ffi.Uint64 nowMs, ffi.Pointer<ffi.Int16> mic, ffi.Size micCount, ffi.Pointer<ffi.Int16> speaker, ffi.Size capacity, ffi.Pointer<ffi.Size> outWritten),
      int Function(int conference, int nowMs, ffi.Pointer<ffi.Int16> mic, int micCount, ffi.Pointer<ffi.Int16> speaker, int capacity, ffi.Pointer<ffi.Size> outWritten)>('sipral_local_conference_tick');

  /// The oldest packet a member's call owes its far end, in application
  /// mode. `out_call` names the call whose socket sends it; `packet` is
  /// filled as by `sipral_media_capture`. `len` zero with
  /// `SIPRAL_HANDLE_NONE` means nothing waits. Drain after every tick.
  ///
  /// Safety
  ///
  /// `out_call` must point at one `sipral_handle_t`, and `packet` at a
  /// `sipral_media_packet_t` as `sipral_media_capture` describes.
  late final int Function(int conference, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralMediaPacket> packet) localConferencePollTransmit = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralMediaPacket> packet),
      int Function(int conference, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralMediaPacket> packet)>('sipral_local_conference_poll_transmit');

  /// Record the whole conference mix to `path`, one channel, as `options`
  /// say (WAV or Ogg Opus, at the conference rate unless another is named).
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` if already recording;
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for stereo, unusable options or a
  /// refused path; `SIPRAL_STATUS_RECORDING_FAILED` if the header write fails.
  ///
  /// Safety
  ///
  /// `path` readable for `path_len` bytes; `options` a
  /// `sipral_recording_options_t` whose `size` says how long it is.
  late final int Function(int conference, ffi.Pointer<ffi.Char> path, int pathLen, ffi.Pointer<SipralRecordingOptions> options) localConferenceRecordStart = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference, ffi.Pointer<ffi.Char> path, ffi.Size pathLen, ffi.Pointer<SipralRecordingOptions> options),
      int Function(int conference, ffi.Pointer<ffi.Char> path, int pathLen, ffi.Pointer<SipralRecordingOptions> options)>('sipral_local_conference_record_start');

  /// Stop recording the conference, and finish the file.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` when nothing is being recorded.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int conference) localConferenceRecordStop = library.lookupFunction<
      ffi.Int32 Function(SipralHandle conference),
      int Function(int conference)>('sipral_local_conference_record_stop');

  /// Hand the resolver's answer to a
  /// SIPRAL_EVENT_KIND_LOOKUP_WANTED
  /// back to the account that asked.
  ///
  /// `name` and `record` are the event's; `answer` is a SipralDnsAnswer.
  /// With `SIPRAL_DNS_ANSWER_RECORDS`, `records` is comma-separated records,
  /// each space-separated: TTL in seconds, then zone-file data. A/AAAA:
  /// `300 192.0.2.40`; SRV: `300 10 60 5060 sip1.example.com`; NAPTR
  /// without the regexp: `300 10 50 S SIP+D2U _sip._udp.example.com`.
  /// Null or empty reads as `SIPRAL_DNS_ANSWER_NOTHING`.
  ///
  /// Answer every lookup, failures included: the procedure waits for each.
  /// An answer nothing waits for any more is `SIPRAL_STATUS_OK` and changes
  /// nothing.
  ///
  /// Safety
  ///
  /// `name` must be readable for `name_len` bytes and `records` for
  /// `records_len`.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Char> name, int nameLen, int record, int answer, ffi.Pointer<ffi.Char> records, int recordsLen, int nowMs) accountLookedUp = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Char> name, ffi.Size nameLen, ffi.Uint32 record, ffi.Uint32 answer, ffi.Pointer<ffi.Char> records, ffi.Size recordsLen, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<ffi.Char> name, int nameLen, int record, int answer, ffi.Pointer<ffi.Char> records, int recordsLen, int nowMs)>('sipral_account_looked_up');

  /// Check the server's leaf certificate (DER) against the account's pin:
  /// SHA-256 over the bytes, constant-time. `unix_seconds` is used only for
  /// the reported dates.
  ///
  /// `SIPRAL_STATUS_OK` with `pinned` 1: accept. With `pinned` 0: no pin,
  /// platform checks decide. `SIPRAL_STATUS_CERTIFICATE_REFUSED`: refuse;
  /// nothing written.
  ///
  /// Safety
  ///
  /// `certificate` must be readable for `certificate_len` bytes, and
  /// `out_pinned` must point at a `sipral_pinned_certificate_t` whose
  /// `size` member says how long it is.
  late final int Function(int stack, int account, ffi.Pointer<ffi.Uint8> certificate, int certificateLen, int unixSeconds, ffi.Pointer<SipralPinnedCertificate> outPinned) accountCheckCertificate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<ffi.Uint8> certificate, ffi.Size certificateLen, ffi.Uint64 unixSeconds, ffi.Pointer<SipralPinnedCertificate> outPinned),
      int Function(int stack, int account, ffi.Pointer<ffi.Uint8> certificate, int certificateLen, int unixSeconds, ffi.Pointer<SipralPinnedCertificate> outPinned)>('sipral_account_check_certificate');

  /// Read a TLS server's leaf certificate (DER) for the SIP domain `domain`, under `rules`
  /// (ABI 1.8), once the platform has verified its chain, its dates and what else it checks.
  ///
  /// The leaf is read alone: a `sip:` URI in its `subjectAltName` is held to no name
  /// constraint of the authorities above it, which the platforms apply to a `dNSName` and
  /// skip for a URI. `sipral_certificate_check_domain_in_chain` (ABI 1.11) takes those
  /// authorities too, and is the call to make where the platform hands the chain over.
  ///
  /// `domain` is the name the connection is checked against: the host of the account's
  /// `server_uri` (RFC 5922 §7.3), not the one its SRV record led to.
  /// `platform_matched` is the platform's own verdict on the name, by the HTTPS rules: one
  /// when it accepted the name, zero when it refused the name alone, everything else having
  /// held. A refusal for any other reason stands and never reaches this call.
  ///
  /// `SIPRAL_STATUS_OK`: accept. `SIPRAL_STATUS_CERTIFICATE_REFUSED`: refuse, as a name
  /// mismatch. Either way `out_identity`, when not null, is how the certificate names the
  /// domain, for the reason given. `SIPRAL_STATUS_INVALID_ARGUMENT` for bytes that are not a
  /// certificate or for `rules` out of range.
  ///
  /// Safety
  ///
  /// `certificate` must be readable for `certificate_len` bytes, `domain` for `domain_len`
  /// bytes, and `out_identity` must be null or point at one `sipral_domain_identity_t`.
  late final int Function(ffi.Pointer<ffi.Uint8> certificate, int certificateLen, ffi.Pointer<ffi.Char> domain, int domainLen, int rules, int platformMatched, ffi.Pointer<ffi.Uint32> outIdentity) certificateCheckDomain = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> certificate, ffi.Size certificateLen, ffi.Pointer<ffi.Char> domain, ffi.Size domainLen, ffi.Uint32 rules, ffi.Uint32 platformMatched, ffi.Pointer<ffi.Uint32> outIdentity),
      int Function(ffi.Pointer<ffi.Uint8> certificate, int certificateLen, ffi.Pointer<ffi.Char> domain, int domainLen, int rules, int platformMatched, ffi.Pointer<ffi.Uint32> outIdentity)>('sipral_certificate_check_domain');

  /// Read a TLS server's leaf certificate (DER) for the SIP domain `domain`, under `rules`,
  /// as `sipral_certificate_check_domain` does, with `issuers` the certificates above it in
  /// the chain the platform verified (ABI 1.11).
  ///
  /// `issuers` is their DER, one certificate after another in any order, the anchor the chain
  /// ends at among them: the platform holds a `dNSName` to the anchor's name constraints and
  /// never a `sip:` URI, so an anchor left out lets an authority constrained to one domain
  /// vouch for any. Where the platform hands over no chain of its own, the certificates the
  /// server sent serve with every trusted authority that could have signed one of them added,
  /// since one more constrained authority can only refuse a `sip:` URI. A `sip:` URI
  /// names the domain only while every `nameConstraints` extension among them allows the
  /// host of each of the leaf's `sip:` URIs, read as the `dNSName` or address it stands for:
  /// an authority constrained to `corp.example` vouches for `sip:pbx.corp.example`, never for
  /// `sip:example.com`. A constraint on URIs, or one that cannot be read, allows none. A
  /// `dNSName` is the platform's to hold to those constraints, and is read as the call
  /// without issuers reads it. No issuers, a length of zero, reads the leaf alone.
  ///
  /// The answers are `sipral_certificate_check_domain`'s, `out_identity` included, and
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` besides for `issuers` that do not end where a
  /// certificate does.
  ///
  /// Safety
  ///
  /// `certificate` must be readable for `certificate_len` bytes, `issuers` for `issuers_len`
  /// bytes, `domain` for `domain_len` bytes, and `out_identity` must be null or point at one
  /// `sipral_domain_identity_t`.
  late final int Function(ffi.Pointer<ffi.Uint8> certificate, int certificateLen, ffi.Pointer<ffi.Uint8> issuers, int issuersLen, ffi.Pointer<ffi.Char> domain, int domainLen, int rules, int platformMatched, ffi.Pointer<ffi.Uint32> outIdentity) certificateCheckDomainInChain = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> certificate, ffi.Size certificateLen, ffi.Pointer<ffi.Uint8> issuers, ffi.Size issuersLen, ffi.Pointer<ffi.Char> domain, ffi.Size domainLen, ffi.Uint32 rules, ffi.Uint32 platformMatched, ffi.Pointer<ffi.Uint32> outIdentity),
      int Function(ffi.Pointer<ffi.Uint8> certificate, int certificateLen, ffi.Pointer<ffi.Uint8> issuers, int issuersLen, ffi.Pointer<ffi.Char> domain, int domainLen, int rules, int platformMatched, ffi.Pointer<ffi.Uint32> outIdentity)>('sipral_certificate_check_domain_in_chain');

  /// The `host:port` to advertise for a socket bound at `bound` whose
  /// traffic goes to `peer` (both `host:port` addresses, not names),
  /// NUL-terminated into `buffer`.
  ///
  /// A specific address is used as is; loopback toward a non-loopback
  /// `peer` is `SIPRAL_STATUS_UNREACHABLE_ADDRESS`. A wildcard bind uses
  /// the OS route toward `peer` (found without sending);
  /// `SIPRAL_STATUS_TRANSPORT_DOWN` when there is none. Any thread.
  /// `out_needed` gets the length with the NUL; `buffer` may be null with
  /// `capacity` zero; `SIPRAL_STATUS_BUFFER_TOO_SMALL` writes nothing.
  ///
  /// Safety
  ///
  /// `bound` and `peer` must be readable for their lengths, `buffer` must
  /// be writable for `capacity` bytes or be null with a capacity of zero,
  /// and `out_needed` must point at one `size_t` or be null.
  late final int Function(ffi.Pointer<ffi.Char> bound, int boundLen, ffi.Pointer<ffi.Char> peer, int peerLen, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) advertisedAddress = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Char> bound, ffi.Size boundLen, ffi.Pointer<ffi.Char> peer, ffi.Size peerLen, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(ffi.Pointer<ffi.Char> bound, int boundLen, ffi.Pointer<ffi.Char> peer, int peerLen, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_advertised_address');

  /// Turn the diagnostic trace on or off: `on` is a `SipralToggle`, zero
  /// leaves it (ABI 0.34).
  ///
  /// On, the trace level writes whole SIP messages with the peer and no
  /// pseudonyms, to compare runs. Credentials and keys are never written
  /// (list in `sipral_stack_config_t::diagnostic_trace`). Off, the trace is
  /// pseudonymised. Only applies at `SIPRAL_LOG_LEVEL_TRACE`.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int on) stackDiagnosticTrace = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint32 on),
      int Function(int stack, int on)>('sipral_stack_diagnostic_trace');

  /// The SRTP suites calls use by default, in order, as `sipral_srtp_suite_t`
  /// numbers. `out_count` always receives the total; too small a capacity is
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL`.
  ///
  /// Safety
  ///
  /// `out_suites` must be writable for `capacity` `uint32_t` or null with a
  /// capacity of zero, and `out_count` must point at one `size_t` or be null.
  late final int Function(int stack, ffi.Pointer<ffi.Uint32> outSuites, int capacity, ffi.Pointer<ffi.Size> outCount) stackSrtpSuiteOrder = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Uint32> outSuites, ffi.Size capacity, ffi.Pointer<ffi.Size> outCount),
      int Function(int stack, ffi.Pointer<ffi.Uint32> outSuites, int capacity, ffi.Pointer<ffi.Size> outCount)>('sipral_stack_srtp_suite_order');

  /// Set one call's own gain in one direction, on top of the stack's, in
  /// `sipral_audio_set_gain` steps. Input is what the microphone sends that
  /// call; output is how loud it plays. Kept through hold and conference,
  /// gone when the call ends.
  ///
  /// In a local conference it acts on the call's path, on top of the
  /// conference's member controls: input on what its far end hears, output
  /// on what it says into the conference.
  /// `SIPRAL_STATUS_WRONG_STATE` when the engine is not carrying the call's
  /// media: before it starts, after it ends, or in application mode.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack, int call, int direction, int gain) audioCallSetGain = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 direction, ffi.Uint32 gain),
      int Function(int stack, int call, int direction, int gain)>('sipral_audio_call_set_gain');

  /// One call's own gain in one direction, in `sipral_audio_set_gain` steps.
  ///
  /// Safety
  ///
  /// `out_gain` must point at one `uint32_t`.
  late final int Function(int stack, int call, int direction, ffi.Pointer<ffi.Uint32> outGain) audioCallGain = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 direction, ffi.Pointer<ffi.Uint32> outGain),
      int Function(int stack, int call, int direction, ffi.Pointer<ffi.Uint32> outGain)>('sipral_audio_call_gain');

  /// Mute or unmute one call in one direction while other calls go on (a
  /// consultation). A muted direction sends silence. Kept, dropped and
  /// refused as `sipral_audio_call_set_gain` is, conference included.
  ///
  /// Safety
  ///
  /// Reads no memory the caller owns.
  late final int Function(int stack, int call, int direction, int muted) audioCallSetMuted = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 direction, ffi.Uint32 muted),
      int Function(int stack, int call, int direction, int muted)>('sipral_audio_call_set_muted');

  /// Whether one call is muted in one direction: one or zero.
  ///
  /// Safety
  ///
  /// `out_muted` must point at one `uint32_t`.
  late final int Function(int stack, int call, int direction, ffi.Pointer<ffi.Uint32> outMuted) audioCallMuted = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 direction, ffi.Pointer<ffi.Uint32> outMuted),
      int Function(int stack, int call, int direction, ffi.Pointer<ffi.Uint32> outMuted)>('sipral_audio_call_muted');

  /// One call's meter in one direction, after its own gain and mute: what
  /// `sipral_audio_level` reads, for one call of several.
  ///
  /// Safety
  ///
  /// `out_peak` must point at one `uint32_t`.
  late final int Function(int stack, int call, int direction, ffi.Pointer<ffi.Uint32> outPeak) audioCallLevel = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 direction, ffi.Pointer<ffi.Uint32> outPeak),
      int Function(int stack, int call, int direction, ffi.Pointer<ffi.Uint32> outPeak)>('sipral_audio_call_level');

  /// Where the ISUP body of a whole SIP message is (RFC 3204), as an offset
  /// into `message` and a length. ABI 1.4.
  ///
  /// The body itself when it is `application/ISUP`, else the first such part
  /// of a multipart body. A message that carries none is a length of zero,
  /// not a failure, as an absent header field counts zero. Hand the bytes
  /// found to `sipral_isup_read`.
  ///
  /// Safety
  ///
  /// `message` must be readable for `message_len` bytes, and `out_offset`
  /// and `out_len` must each point at one `size_t`.
  late final int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen) messageIsup = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> message, ffi.Size messageLen, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen),
      int Function(ffi.Pointer<ffi.Uint8> message, int messageLen, ffi.Pointer<ffi.Size> outOffset, ffi.Pointer<ffi.Size> outLen)>('sipral_message_isup');

  /// Read one ISUP message, from its message type code on (ITU-T Q.763),
  /// into `out_isup`. ABI 1.4.
  ///
  /// A message that does not fit what its type lays out is
  /// `SIPRAL_STATUS_INVALID_ARGUMENT`, the last error saying where it ends.
  /// A type other than the seven `sipral_isup_t::message_type` names is
  /// read for its code alone.
  ///
  /// Safety
  ///
  /// `body` must be readable for `body_len` bytes, and `out_isup` must point
  /// at a `sipral_isup_t` whose `size` member says how long it is.
  late final int Function(ffi.Pointer<ffi.Uint8> body, int bodyLen, ffi.Pointer<SipralIsup> outIsup) isupRead = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> body, ffi.Size bodyLen, ffi.Pointer<SipralIsup> outIsup),
      int Function(ffi.Pointer<ffi.Uint8> body, int bodyLen, ffi.Pointer<SipralIsup> outIsup)>('sipral_isup_read');

  /// One number of an ISUP message as text, copied into the caller's buffer
  /// with a trailing NUL. ABI 1.4.
  ///
  /// `+` and the digits for an international number, the digits alone for
  /// any other; the operator codes 11 and 12 are `B` and `C`, the end of
  /// pulsing signal `F`. A number the message does not carry is just the
  /// NUL. `out_needed` always receives the bytes needed including the NUL;
  /// too small is `SIPRAL_STATUS_BUFFER_TOO_SMALL` with nothing written.
  ///
  /// Safety
  ///
  /// `body` must be readable for `body_len` bytes, `buffer` writable for
  /// `capacity` bytes or null with a capacity of zero, and `out_needed`
  /// must point at one `size_t` or be null.
  late final int Function(ffi.Pointer<ffi.Uint8> body, int bodyLen, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) isupNumber = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<ffi.Uint8> body, ffi.Size bodyLen, ffi.Uint32 which, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(ffi.Pointer<ffi.Uint8> body, int bodyLen, int which, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_isup_number');

  /// Have the library run this stack's networking (ABI 1.6).
  ///
  /// From now on sipral_network_run does what the loop of `sipral_stack_poll`,
  /// `sipral_stack_poll_transmit` and `sipral_stack_receive_*` has the application do. The
  /// stack must have been created on `SIPRAL_TRANSPORT_UDP` with a `bind_address` that names
  /// an interface (`sipral_advertised_address` finds it), else `SIPRAL_STATUS_WRONG_STATE`:
  /// its socket is bound there now, at the port the system chooses when it named zero, and
  /// accounts on TCP or TLS reach their servers on connections of their own
  /// (`stream_protocol`), which are the component's too. Every
  /// `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` is answered with a connection bound under a number
  /// from 2^31 up, every `SIPRAL_EVENT_KIND_LOOKUP_WANTED` with the resolver's answer, and a
  /// connection that fails is reported with `sipral_stack_transport_failed_with`, its reason
  /// in `sipral_transport_failed_event_t::tls` as the bindings give it.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` when it already runs; `SIPRAL_STATUS_INVALID_ARGUMENT` for a
  /// configuration that cannot be read, saying which member; `SIPRAL_STATUS_TRANSPORT_DOWN`
  /// when the socket cannot be bound or the resolver's configuration read;
  /// `SIPRAL_STATUS_NOT_SUPPORTED` in a build without the component.
  ///
  /// Safety
  ///
  /// `config` must be null, for the defaults, or point at a `sipral_network_config_t` whose
  /// buffers are readable for their lengths.
  late final int Function(int stack, ffi.Pointer<SipralNetworkConfig> config, int nowMs) networkStart = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralNetworkConfig> config, ffi.Uint64 nowMs),
      int Function(int stack, ffi.Pointer<SipralNetworkConfig> config, int nowMs)>('sipral_network_start');

  /// One turn of the loop the component runs for this stack (ABI 1.6): poll the stack, write
  /// what it queued, act on what it asked for, then wait up to `wait_ms` — less when a timer
  /// of the stack's is due sooner — for anything to arrive, hand it in, and poll and write
  /// again. The callback runs inside it, on this thread, as it does inside
  /// `sipral_stack_poll`, and may call any entry point here but this one.
  ///
  /// `now_ms` is the caller's monotonic clock, as everywhere else. Call it in a loop; nothing
  /// in the library calls it for the application. `SIPRAL_STATUS_WRONG_STATE` before
  /// sipral_network_start, `SIPRAL_STATUS_BUSY` from inside its own callback.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack, int nowMs, int waitMs) networkRun = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Uint64 nowMs, ffi.Uint32 waitMs),
      int Function(int stack, int nowMs, int waitMs)>('sipral_network_run');

  /// Stop running this stack's networking (ABI 1.6): every socket and connection the
  /// component opened is closed, its media sockets with them, and the stack's events go to
  /// the callback alone again. The stack is told nothing; a stack about to be destroyed needs
  /// no stop, since `sipral_stack_destroy` does the same. `SIPRAL_STATUS_WRONG_STATE` when it
  /// was not running; `SIPRAL_STATUS_BUSY` when another thread stayed inside the stack for half
  /// a second, the component still running then, to be stopped again.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int stack) networkStop = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack),
      int Function(int stack)>('sipral_network_stop');

  /// Where RFC 3263 finds `server_uri`'s server for `protocol`, before any stack exists
  /// (ABI 1.6): NAPTR when the domain publishes it, SRV, then A or AAAA, ranked as the stack
  /// ranks them, every address comma-separated `host:port` and NUL-terminated into `buffer`.
  ///
  /// For the address to name in `bind_address` and `Contact`, with
  /// `sipral_advertised_address` toward the first of them. `config` is the resolver's (null
  /// for the system's); this blocks for as long as the lookups take, ten seconds each at
  /// most. `SIPRAL_STATUS_UNREACHABLE_ADDRESS` when the DNS names no address,
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` with `out_needed` set when they do not fit.
  ///
  /// Safety
  ///
  /// `config` must be null or point at a readable `sipral_network_config_t`, `server_uri`
  /// must be readable for `server_uri_len` bytes, `buffer` writable for `capacity` bytes or
  /// null with a capacity of zero, and `out_needed` null or pointing at one `size_t`.
  late final int Function(ffi.Pointer<SipralNetworkConfig> config, ffi.Pointer<ffi.Char> serverUri, int serverUriLen, int protocol, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) networkLocate = library.lookupFunction<
      ffi.Int32 Function(ffi.Pointer<SipralNetworkConfig> config, ffi.Pointer<ffi.Char> serverUri, ffi.Size serverUriLen, ffi.Uint32 protocol, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(ffi.Pointer<SipralNetworkConfig> config, ffi.Pointer<ffi.Char> serverUri, int serverUriLen, int protocol, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_network_locate');

  /// Open a UDP socket for one call's media (ABI 1.6), on the address the stack advertises,
  /// at a port from its RTP range when it has one (the odd one above kept for RTCP), and
  /// write its `host:port`, NUL-terminated, into `buffer`, for
  /// `sipral_call_config_t::media_address` or an answer's.
  ///
  /// `capacity` must be at least `SIPRAL_ADDRESS_BYTES`, so that nothing is opened that
  /// could not be named: below it is `SIPRAL_STATUS_BUFFER_TOO_SMALL` with `out_needed` set
  /// and nothing opened. `SIPRAL_STATUS_WRONG_STATE` before sipral_network_start or on a
  /// stack that advertises a wildcard address, `SIPRAL_STATUS_EXHAUSTED` when the range has
  /// no free pair.
  ///
  /// On a stack with `SIPRAL_NAT_STUN` the next sipral_network_run names the socket with
  /// `sipral_stack_nat_map` (ABI 1.9) and carries its STUN and TURN from then on, over UDP or
  /// on the TURN connection the component opens: place or answer the call on it once
  /// `SIPRAL_EVENT_KIND_NAT_MAPPING` about it has come, and with a `turn_server` its
  /// `SIPRAL_EVENT_KIND_NAT_RELAY` too, as the stack requires.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes and `out_needed` null or pointing at one
  /// `size_t`.
  late final int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded) networkMediaOpen = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outNeeded),
      int Function(int stack, ffi.Pointer<ffi.Char> buffer, int capacity, ffi.Pointer<ffi.Size> outNeeded)>('sipral_network_media_open');

  /// Give a call's media to the socket sipral_network_media_open opened at `address`
  /// (ABI 1.6), once `sipral_call_media` has minted its handle: from now on every packet that
  /// arrives there goes to `sipral_media_receive`, and what `sipral_media_poll_transmit`,
  /// `sipral_media_poll_rtcp` and the call's RTCP goodbye hand out leaves from it, inside
  /// sipral_network_run, or on its TURN connection when the stack marks it so. Before,
  /// what arrives goes to `sipral_stack_receive_stun`, which keeps the STUN and TURN servers'
  /// answers and the far end's early checks for the call (ABI 1.9). The socket closes, and
  /// its port goes back, when the call ends.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for an address the component has no socket at.
  ///
  /// Safety
  ///
  /// `address` must be readable for `address_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> address, int addressLen, int call, int media) networkMediaAttach = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> address, ffi.Size addressLen, SipralHandle call, SipralHandle media),
      int Function(int stack, ffi.Pointer<ffi.Char> address, int addressLen, int call, int media)>('sipral_network_media_attach');

  /// One frame of the microphone, encoded by `sipral_media_capture` and sent from the media
  /// socket the call's handle is attached to (ABI 1.6). The frame is as
  /// `sipral_media_capture` takes it, `sample_count` samples at the codec's rate; a frame
  /// with nothing to send, on hold, sends nothing and is `SIPRAL_STATUS_OK`.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for a handle no socket is attached to.
  ///
  /// Safety
  ///
  /// `samples` must be readable for `sample_count` samples.
  late final int Function(int stack, int media, int nowMs, ffi.Pointer<ffi.Int16> samples, int sampleCount) networkMediaCapture = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle media, ffi.Uint64 nowMs, ffi.Pointer<ffi.Int16> samples, ffi.Size sampleCount),
      int Function(int stack, int media, int nowMs, ffi.Pointer<ffi.Int16> samples, int sampleCount)>('sipral_network_media_capture');

  /// Close the media socket at `address` (ABI 1.6), and give its port back to the stack's
  /// range. For a socket whose call never came to media; one whose call ended has closed
  /// already. A socket the stack's STUN client was told of is released at the next
  /// sipral_network_run with `sipral_stack_nat_unmap`, its relay given back from it with
  /// a Refresh of lifetime zero (RFC 8656 §8), and closed then (ABI 1.9). While the server has
  /// not answered that Refresh, the socket stays open so that a 438 to it is answered (§8.3),
  /// and closes at the first run after the answer; the same for an ended call's socket
  /// (ABI 1.17).
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for an address the component has no socket at.
  ///
  /// Safety
  ///
  /// `address` must be readable for `address_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> address, int addressLen) networkMediaClose = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> address, ffi.Size addressLen),
      int Function(int stack, ffi.Pointer<ffi.Char> address, int addressLen)>('sipral_network_media_close');

  /// `sipral_call_place` with video offered beside the audio.
  ///
  /// `config.media_address` is required. A far end without video takes the
  /// call without it (`SIPRAL_VIDEO_CHANGE_REFUSED`), and the call keeps the
  /// offer until `sipral_call_remove_video` or its end.
  ///
  /// Safety
  ///
  /// `config` and `out_call` as for `sipral_call_place`. `video` must point at
  /// a `sipral_video_config_t` whose `size` member says how long it is, with
  /// every pointer in it readable for the length beside it.
  late final int Function(int stack, int account, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, ffi.Pointer<SipralHandle> outCall, int nowMs) callPlaceWithVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle account, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, ffi.Pointer<SipralHandle> outCall, ffi.Uint64 nowMs),
      int Function(int stack, int account, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, ffi.Pointer<SipralHandle> outCall, int nowMs)>('sipral_call_place_with_video');

  /// `sipral_call_ring_media`, describing the video too. The call keeps the
  /// video it rang with, answered with `sipral_call_answer_with` or with
  /// `sipral_call_answer_with_video`.
  ///
  /// Safety
  ///
  /// `config` as for `sipral_call_ring_media`, and `video` as for
  /// `sipral_call_place_with_video`.
  late final int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, int nowMs) callRingMediaWithVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, int nowMs)>('sipral_call_ring_media_with_video');

  /// `sipral_call_answer_with`, answering the video the far end offers too.
  ///
  /// A call without video in its offer is answered without, and video the far
  /// end adds later is then answered with `video`.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE`, with nothing sent, for a call rung with
  /// media and no video: what it was told stands, so answer without and call
  /// `sipral_call_add_video`. One rung with video keeps the video it rang
  /// with.
  ///
  /// Safety
  ///
  /// `config` as for `sipral_call_answer_with`, and `video` as for
  /// `sipral_call_place_with_video`.
  late final int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, int nowMs) callAnswerWithVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralCallConfig> config, ffi.Pointer<SipralVideoConfig> video, int nowMs)>('sipral_call_answer_with_video');

  /// Whether the far end's last description has video: for a call that came
  /// in, whether to answer it with some, and for a running one without video,
  /// whether the far end wanted it.
  ///
  /// Safety
  ///
  /// `out_offers` must point at one `uint32_t`.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Uint32> outOffers) callOffersVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Uint32> outOffers),
      int Function(int stack, int call, ffi.Pointer<ffi.Uint32> outOffers)>('sipral_call_offers_video');

  /// Add video to a call that has none, with a re-INVITE.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` for a call that has video or can have none,
  /// or with another change of it still unanswered.
  ///
  /// Safety
  ///
  /// `video` as for `sipral_call_place_with_video`.
  late final int Function(int stack, int call, ffi.Pointer<SipralVideoConfig> video, int nowMs) callAddVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralVideoConfig> video, ffi.Uint64 nowMs),
      int Function(int stack, int call, ffi.Pointer<SipralVideoConfig> video, int nowMs)>('sipral_call_add_video');

  /// Take the video out of a call and leave its audio. For a call whose video
  /// the far end refused, take back what it was offered: video the far end
  /// adds later is then `SIPRAL_VIDEO_CHANGE_OFFERED`.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int nowMs) callRemoveVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint64 nowMs),
      int Function(int stack, int call, int nowMs)>('sipral_call_remove_video');

  /// Change which way a call's video may flow, as a `sipral_direction_t`:
  /// `SIPRAL_DIRECTION_RECV_ONLY` turns this end's camera off.
  /// `SIPRAL_VIDEO_CHANGE_CHANGED` follows once the far end agrees. A far end
  /// that refuses is `SIPRAL_EVENT_KIND_SESSION_CHANGE_FAILED`, as for a hold,
  /// and the direction stays what sipral_video_info says.
  ///
  /// Safety
  ///
  /// Safe to call with any handle values.
  late final int Function(int stack, int call, int direction, int nowMs) callDirectVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Uint32 direction, ffi.Uint64 nowMs),
      int Function(int stack, int call, int direction, int nowMs)>('sipral_call_direct_video');

  /// Give a call's video another socket, before the
  /// `sipral_call_media_readdress` that tells the far end of both.
  /// `public_address` is that socket as seen from outside, or empty for what
  /// `sipral_stack_nat_map` learned of it.
  ///
  /// A video over ICE takes the socket's TURN relay too, and stays on its old
  /// socket until that re-INVITE goes. If the video ends before, the new
  /// socket carried no call: `sipral_stack_nat_unmap` gives its relay back.
  /// `SIPRAL_STATUS_WRONG_STATE` while its mapping, or its relay under ICE,
  /// is still awaited.
  ///
  /// Safety
  ///
  /// `address` must be readable for `address_len` bytes, and
  /// `public_address` null or readable for `public_address_len`.
  late final int Function(int stack, int call, ffi.Pointer<ffi.Char> address, int addressLen, ffi.Pointer<ffi.Char> publicAddress, int publicAddressLen) callMoveVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<ffi.Char> address, ffi.Size addressLen, ffi.Pointer<ffi.Char> publicAddress, ffi.Size publicAddressLen),
      int Function(int stack, int call, ffi.Pointer<ffi.Char> address, int addressLen, ffi.Pointer<ffi.Char> publicAddress, int publicAddressLen)>('sipral_call_move_video');

  /// The next thing that happened to a call's video. Call after every
  /// `sipral_stack_poll` until `change` is `SIPRAL_VIDEO_CHANGE_NONE`.
  ///
  /// Safety
  ///
  /// `event` must point at a `sipral_video_event_t` whose `size` member says
  /// how long it is.
  late final int Function(int stack, ffi.Pointer<SipralVideoEvent> event) stackPollVideoEvent = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralVideoEvent> event),
      int Function(int stack, ffi.Pointer<SipralVideoEvent> event)>('sipral_stack_poll_video_event');

  /// The last packets of a video that ended, from the socket the call named by
  /// `out_call` gave it: its RTCP goodbye, and the request that gives its TURN
  /// relay back. Call after every `sipral_stack_poll` until `packet` has `len`
  /// zero, and before closing the connection a `SIPRAL_TURN_STREAM_CLOSE`
  /// names. The socket is still needed while `sipral_stack_nat_held` says so.
  ///
  /// Safety
  ///
  /// `out_call` must point at one `sipral_handle_t`, and `packet` at a
  /// `sipral_video_packet_t` as `sipral_video_poll_transmit` describes.
  late final int Function(int stack, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralVideoPacket> packet) stackPollVideoFarewell = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralVideoPacket> packet),
      int Function(int stack, ffi.Pointer<SipralHandle> outCall, ffi.Pointer<SipralVideoPacket> packet)>('sipral_stack_poll_video_farewell');

  /// A handle on one call's running video, written to `out_video`.
  ///
  /// `SIPRAL_VIDEO_CHANGE_STARTED` says when there is one. Any thread may use
  /// it: no `sipral_video_` entry point takes the stack's lock or the audio's.
  /// Holds and changes keep it valid; once the video ends they answer
  /// `SIPRAL_STATUS_WRONG_STATE`, except `sipral_video_statistics`. Several handles on one call are the same
  /// video, and what one reads the others do not. Release each with
  /// `sipral_video_release`.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` for a call without video.
  ///
  /// Safety
  ///
  /// `out_video` must point at one `sipral_handle_t`.
  late final int Function(int stack, int call, ffi.Pointer<SipralHandle> outVideo) callVideo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, SipralHandle call, ffi.Pointer<SipralHandle> outVideo),
      int Function(int stack, int call, ffi.Pointer<SipralHandle> outVideo)>('sipral_call_video');

  /// Let a video handle go. The video itself is not touched.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int video) videoRelease = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video),
      int Function(int video)>('sipral_video_release');

  /// What the video runs with now.
  ///
  /// Safety
  ///
  /// `info` must point at a `sipral_video_info_t` whose `size` member says how
  /// long it is.
  late final int Function(int video, ffi.Pointer<SipralVideoInfo> info) videoInfo = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Pointer<SipralVideoInfo> info),
      int Function(int video, ffi.Pointer<SipralVideoInfo> info)>('sipral_video_info');

  /// What the video has counted since it started, whatever holds, moves and
  /// changes of format came between. Once it ended, what it had counted by
  /// then, until the handle is released.
  ///
  /// Safety
  ///
  /// `stats` must point at a `sipral_video_stats_t` whose `size` member says
  /// how long it is.
  late final int Function(int video, ffi.Pointer<SipralVideoStats> stats) videoStatistics = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Pointer<SipralVideoStats> stats),
      int Function(int video, ffi.Pointer<SipralVideoStats> stats)>('sipral_video_statistics');

  /// The H.264 parameter sets the far end described, as an Annex B stream to
  /// give the decoder before its first frame. `out_len` zero: it described
  /// none, and sends them in its stream.
  ///
  /// Always writes the length needed; `SIPRAL_STATUS_BUFFER_TOO_SMALL` when
  /// `capacity` is less.
  ///
  /// Safety
  ///
  /// `buffer` must be writable for `capacity` bytes, or null with a capacity
  /// of zero, and `out_len` must point at one `size_t`.
  late final int Function(int video, ffi.Pointer<ffi.Uint8> buffer, int capacity, ffi.Pointer<ffi.Size> outLen) videoParameterSets = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Pointer<ffi.Uint8> buffer, ffi.Size capacity, ffi.Pointer<ffi.Size> outLen),
      int Function(int video, ffi.Pointer<ffi.Uint8> buffer, int capacity, ffi.Pointer<ffi.Size> outLen)>('sipral_video_parameter_sets');

  /// Send one encoded frame, captured at `captured_ms` on the clock every
  /// other call here is given. `out_packets`, when not null, gets how many
  /// packets it made; `sipral_video_poll_transmit` gives them.
  ///
  /// H.264 parameter sets go in front of the first keyframe, in the same
  /// form, and of any keyframe they changed at; the ones after it carry them
  /// whether the encoder repeats them or not.
  ///
  /// `SIPRAL_STATUS_WRONG_STATE` while the video is not sending, or has no
  /// keys or no path yet (`sending` in sipral_video_info): the frame is
  /// gone, its parameter sets are kept for the keyframe asked for next.
  /// `SIPRAL_STATUS_EXHAUSTED` when the encoder writes faster than the rate
  /// set, with nothing of the frame queued: the next to send is a keyframe,
  /// since the ones that refer to this one no longer decode, and
  /// `SIPRAL_VIDEO_NEWS_KEYFRAME_REQUESTED` asks for it;
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for bytes that are no frame, and for a
  /// keyframe with no parameter sets in it or before it on this video.
  ///
  /// Safety
  ///
  /// `data` must be readable for `len` bytes, and `out_packets` null or
  /// pointing at one `uint32_t`.
  late final int Function(int video, ffi.Pointer<ffi.Uint8> data, int len, int capturedMs, ffi.Pointer<ffi.Uint32> outPackets) videoSendFrame = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Uint64 capturedMs, ffi.Pointer<ffi.Uint32> outPackets),
      int Function(int video, ffi.Pointer<ffi.Uint8> data, int len, int capturedMs, ffi.Pointer<ffi.Uint32> outPackets)>('sipral_video_send_frame');

  /// Have the far end's reports settle the encoder's bit rate, up to `most`:
  /// `SIPRAL_VIDEO_NEWS_BIT_RATE` says what to aim for, now and whenever it
  /// moves. It starts at 300 kbit/s, or at `most` if that is less, falls when
  /// packets are lost or pile up on the way, and rises again after; for a far
  /// end that sends no reports it stays where it starts.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int video, int most, int nowMs) videoAdaptBitRate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Uint32 most, ffi.Uint64 nowMs),
      int Function(int video, int most, int nowMs)>('sipral_video_adapt_bit_rate');

  /// The bit rate the encoder was set to, which paces the packets, whatever
  /// the way to the far end carries.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int video, int bitsPerSecond, int nowMs) videoSetBitRate = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Uint32 bitsPerSecond, ffi.Uint64 nowMs),
      int Function(int video, int bitsPerSecond, int nowMs)>('sipral_video_set_bit_rate');

  /// Hand in a datagram that arrived on the video socket, or on the port after
  /// it, whatever it is: ICE checks, the handshake and the TURN server's
  /// answers come here too. `out_taken`, when not null, is 1 when it was this
  /// video's. What arrives before there is a handle goes to
  /// `sipral_stack_receive_stun`, and bytes of a connection to the TURN server
  /// to `sipral_stack_turn_receive`; poll this video after both.
  ///
  /// Safety
  ///
  /// `data` must be readable for `len` bytes, `from` for `from_len`, and
  /// `out_taken` null or pointing at one `uint32_t`.
  late final int Function(int video, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, int nowMs, ffi.Pointer<ffi.Uint32> outTaken) videoReceive = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Pointer<ffi.Uint8> data, ffi.Size len, ffi.Pointer<ffi.Char> from, ffi.Size fromLen, ffi.Uint64 nowMs, ffi.Pointer<ffi.Uint32> outTaken),
      int Function(int video, ffi.Pointer<ffi.Uint8> data, int len, ffi.Pointer<ffi.Char> from, int fromLen, int nowMs, ffi.Pointer<ffi.Uint32> outTaken)>('sipral_video_receive');

  /// The next packet the video has to send, from its socket, or from the port
  /// after it when `control` is one, the way `protocol` says. Loop until `len`
  /// is zero, then again when `next_poll_in_ms` has passed, a frame or
  /// datagram went in, or the rate or a keyframe was asked for. It starts at
  /// once: the checks and the handshake that come before the first picture
  /// leave here. Read `has_news` and `poll_stack` every
  /// time. One thread at a time, so that packets leave in order.
  ///
  /// Safety
  ///
  /// `packet` must point at a `sipral_video_packet_t` whose `size` member says
  /// how long it is, with `data` writable for `capacity` bytes and
  /// `destination` null or writable for `destination_capacity`.
  late final int Function(int video, int nowMs, ffi.Pointer<SipralVideoPacket> packet) videoPollTransmit = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Uint64 nowMs, ffi.Pointer<SipralVideoPacket> packet),
      int Function(int video, int nowMs, ffi.Pointer<SipralVideoPacket> packet)>('sipral_video_poll_transmit');

  /// The next frame for the decoder, or word for the encoder: a keyframe the
  /// far end needs, or another bit rate. Loop until `kind` is
  /// `SIPRAL_VIDEO_NEWS_NONE`: once the video starts or changes, after every
  /// datagram taken in, and when `sipral_video_poll_transmit` sets
  /// `has_news`. H.264 comes as an Annex B stream. Until a second packet came
  /// the source is not believed, so a first picture that fits one packet
  /// waits for the next.
  ///
  /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` writes `len`, and the frame waits for a
  /// call with room for it, on this handle or another of the same call.
  ///
  /// Safety
  ///
  /// `frame` must point at a `sipral_video_frame_t` whose `size` member says
  /// how long it is, with `data` writable for `capacity` bytes or null with a
  /// capacity of zero.
  late final int Function(int video, ffi.Pointer<SipralVideoFrame> frame) videoNext = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Pointer<SipralVideoFrame> frame),
      int Function(int video, ffi.Pointer<SipralVideoFrame> frame)>('sipral_video_next');

  /// The decoder cannot go on without a keyframe: ask the far end for one.
  /// `sipral_video_poll_transmit` has the packet that does, or says that the
  /// stack does it.
  ///
  /// Safety
  ///
  /// Safe to call with any handle value.
  late final int Function(int video, int nowMs) videoRequestKeyframe = library.lookupFunction<
      ffi.Int32 Function(SipralHandle video, ffi.Uint64 nowMs),
      int Function(int video, int nowMs)>('sipral_video_request_keyframe');

  /// Give a call's video to a socket sipral_network_media_open opened at `address`, one of its
  /// own beside the audio's, once `SIPRAL_VIDEO_CHANGE_STARTED` has come and `sipral_call_video`
  /// has given `video`: from now on sipral_network_run does all that
  /// `sipral_video_poll_transmit`, `sipral_video_receive` and `sipral_stack_poll_video_farewell`
  /// have an application do. It is the one sender of the video's packets, on time and in order:
  /// call neither of the first two for it. RTCP has the port after the socket's, opened with it.
  ///
  /// The rest stays the application's, from any thread: `sipral_video_send_frame`, whose packets
  /// leave at once even while the loop waits, and `sipral_video_next`, to be called until it has
  /// nothing after every sipral_network_run. What it has to say waits there until read.
  ///
  /// The socket closes, and its port goes back, once the call no longer describes a video on it:
  /// the call or its video ended, or `sipral_call_move_video` took it to another socket, which is
  /// attached under the same handle; the old one then goes on taking pictures until none has come
  /// for a second. After a `SIPRAL_VIDEO_CHANGE_ENDED` with a `SIPRAL_VIDEO_CHANGE_STARTED` right
  /// behind it, attach the new handle at the same address. A socket the call never came to
  /// describe its video on, refused or not moved to, is closed with
  /// sipral_network_media_close.
  ///
  /// `SIPRAL_STATUS_INVALID_ARGUMENT` for an address the component has no socket at, or one a
  /// call's audio is attached to; `SIPRAL_STATUS_WRONG_STATE` for a video that is over;
  /// `SIPRAL_STATUS_TRANSPORT_DOWN` when the port after the socket's, RTCP's, is another
  /// program's.
  ///
  /// Safety
  ///
  /// `address` must be readable for `address_len` bytes.
  late final int Function(int stack, ffi.Pointer<ffi.Char> address, int addressLen, int call, int video) networkVideoAttach = library.lookupFunction<
      ffi.Int32 Function(SipralHandle stack, ffi.Pointer<ffi.Char> address, ffi.Size addressLen, SipralHandle call, SipralHandle video),
      int Function(int stack, ffi.Pointer<ffi.Char> address, int addressLen, int call, int video)>('sipral_network_video_attach');
}

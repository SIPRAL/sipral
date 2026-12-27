// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The names the native halves hand over: the library's enumerations in lower
// camel case (SIPRAL_CALL_STATE_EARLY_MEDIA is "earlyMedia").

/** `sipral_registration_state_t`. */
export type RegistrationState =
  | 'unknown'
  | 'idle'
  | 'registering'
  | 'registered'
  | 'refreshing'
  | 'retrying'
  | 'unregistered'
  | 'failed'
  | 'unverified'
  | 'restored'
  | 'notRegistering';

/** `sipral_call_state_t`. */
export type CallState =
  | 'unknown'
  | 'calling'
  | 'incoming'
  | 'ringing'
  | 'earlyMedia'
  | 'confirmed'
  | 'consulting'
  | 'terminating'
  | 'terminated';

/** `sipral_call_end_reason_t`. */
export type EndReason =
  | 'none'
  | 'localHangup'
  | 'remoteHangup'
  | 'refused'
  | 'cancelled'
  | 'unreachable'
  | 'forkLost'
  | 'abandoned'
  | 'expired';

/** How SIP travels between this phone and the server. */
export type Signalling = 'udp' | 'tcp' | 'tls';

/** `sipral_srtp_t`: what calls do about SRTP. */
export type Srtp =
  | 'notOffered'
  | 'offered'
  | 'required'
  | 'dtls'
  | 'dtlsRequired'
  | 'dtlsOrSdes'
  | 'bestEffort';

/** `sipral_registration_failure_t`. */
export type RegistrationFailure =
  | 'none'
  | 'rejected'
  | 'badCredentials'
  | 'unreachable'
  | 'redirected'
  | 'unreachableContact';

/** `sipral_locate_failure_t`: why a server named by a URI was not located. */
export type LocateFailure = 'none' | 'notFound' | 'unanswered' | 'unsupported';

/** `sipral_challenge_refusal_t`: why an account's password was not given to a challenge. */
export type ChallengeRefusal = 'unknown' | 'notTheAccountsServer' | 'notTheAccountsRealm';

/** `sipral_token_error_t`: what an account's server said was wrong with its access token (RFC 6750 section 3.1). */
export type TokenError =
  | 'none'
  | 'invalidRequest'
  | 'invalidToken'
  | 'insufficientScope'
  | 'invalidScope'
  | 'other';

/** `sipral_network_verdict_t`: what a network test, or one part of it, came to. */
export type NetworkVerdict = 'unknown' | 'good' | 'acceptable' | 'poor';

/** `sipral_network_probe_t`: whether one part of a network test was tried, and how it went. */
export type NetworkProbe = 'notTested' | 'succeeded' | 'failed';

/** `sipral_nat_kind_t`: what a STUN answer says about the NAT in front of this end. */
export type NatKind = 'unknown' | 'open' | 'portPreserved' | 'portChanged';

/** `sipral_server_reach_t`: what the account's server did with a network test's OPTIONS. */
export type ServerReach = 'notTested' | 'answered' | 'timedOut' | 'transportFailed';

export interface OpenOptions {
  /**
   * The local address for signalling and audio. Left out, the stack listens
   * on every interface and advertises the route toward each server. A
   * loopback address is never advertised to a remote server: the library
   * refuses it as `unreachableAddress`.
   */
  bindHost?: string;
  /** Zero, or left out, for any free port. */
  bindPort?: number;
  userAgent?: string;
  /** Codec names in order of preference, comma-separated: "opus/48000,PCMA/8000". */
  codecs?: string;
  /** "udp" unless said otherwise. */
  signalling?: Signalling;
  /** host:port of the server, required for "tcp" and "tls". */
  signallingServer?: string;
  /** host:port of a STUN server, for the address the phone is seen from. */
  stunServer?: string;
  /**
   * "automatic" (the default) opens the audio devices with the first call and
   * closes them with the last; "manual" opens them only between
   * `audio.activate()` and `audio.deactivate()`, for CallKit's audio session
   * callbacks and Android's audio focus.
   */
  audioActivation?: 'automatic' | 'manual';
  /**
   * "bestEffort" offers SDES on plain RTP/AVP and encrypts only if the answer
   * takes a key, for a PBX that answers an RTP/SAVP offer with 488.
   */
  srtp?: Srtp;
  /** SRTP suites, most preferred first, by their RFC 4568 and RFC 7714 names. */
  srtpSuites?: string[];
  /** The path MTU toward the server when the deployment knows it; RFC 3261 §18.1.1 moves a request to a stream within 200 bytes of it. */
  pathMtu?: number;
  /**
   * A deliberate deviation from RFC 3261 §18.1.1 for UDP-only servers: when
   * no stream can be had, requests up to this size go over UDP anyway. Zero
   * for never.
   */
  datagramWithoutStreamBytes?: number;
  /** At least 16 bytes, as hex, keying the log's pseudonyms so runs compare. A secret. */
  pseudonymSalt?: string;
  /** The trace writes whole SIP messages, credentials removed. */
  diagnosticTrace?: boolean;
  /**
   * The SHA-256 fingerprint of the one certificate `signallingServer` may
   * present, in any form `pinDigest` reads, for a self-signed PBX. No
   * authority or name is consulted.
   */
  tlsPin?: string;
  /**
   * False bypasses the platform's echo cancellation (voice processing on
   * iOS, the voice-recognition preset on Android), for a headset or an
   * application that cancels echo itself. On by default.
   */
  systemEchoCancellation?: boolean;
  /**
   * What a held party receives: silence by default; "application" sends what
   * the client sends (hold music, an announcement).
   */
  heldAudio?: 'silence' | 'application';
  /**
   * Maximum concurrent calls (0 for 128). Past it an incoming call gets 503
   * with `Retry-After: 2` and `placeCall` rejects with `limitReached`.
   */
  maxDialogs?: number;
  /**
   * Maximum concurrent incoming requests (0 for 256). Raise it with
   * `maxDialogs`, to three per call plus 256 (`docs/08-ffi.md`).
   */
  maxServerTransactions?: number;
}

/** Which way one call's audio goes: what the microphone sends it, or what it plays. */
export type AudioDirection = 'input' | 'output';

/** One call's own controls in one direction. */
export interface CallAudio {
  /** 1 is unity, 0.5 halves, 2 doubles. */
  gain: number;
  muted: boolean;
  /** The meter after the call's own gain and mute, 0 to 1. */
  level: number;
}

/** The rate a call's frames cross at, and how many samples one frame is there. */
export interface AppRate {
  sampleRate: number;
  frameSamples: number;
}

/** What the stack runs with, every default filled in. */
export interface Settings {
  transport: Signalling;
  codecCount: number;
  frameMs: number;
  /** The SRTP suites the calls offer and accept, in order, by their RFC 4568 and RFC 7714 names. */
  srtpSuites: string[];
  /** Whether a pseudonym salt was given; the salt itself is never read back. */
  pseudonymSalted: boolean;
  /** Whether the trace writes whole messages now. */
  diagnosticTrace: boolean;
  /** Whether the platform's echo cancellation is asked for. */
  systemEchoCancellation: boolean;
}

export interface AccountOptions {
  /** The account's address of record: "sip:alice@example.com". */
  aor: string;
  /** host:port that requests go to: the registrar, or the outbound proxy. One of this and `serverUri`. */
  registrarAddress?: string;
  /**
   * A server URI ("sip:pbx.example.com") located by RFC 3263 instead of
   * `registrarAddress`; `located` and `locateFailed` report the outcome.
   */
  serverUri?: string;
  /** Ask the domain for NAPTR records before SRV (RFC 3263 §4.1). */
  serverNaptr?: boolean;
  /** Keep the flow to the server open at this interval, 1 000 to 120 000 ms, whatever STUN found; zero for never. */
  keepaliveMs?: number;
  /** The registrar's URI. Without it the account never registers. */
  registrar?: string;
  contact?: string;
  displayName?: string;
  authUser?: string;
  authPassword?: string;
  /** Zero, or left out, for the library's own default. */
  expiresSeconds?: number;
  /**
   * "tcp", "tls", "ws" or "wss": the account gets its own connection to its
   * server, so one client can mix UDP and stream accounts. The REGISTER and
   * every call go over it; "ws"/"wss" run a WebSocket on it (RFC 7118). Only
   * on a client signalling over "udp".
   */
  streamProtocol?: 'tcp' | 'tls' | 'ws' | 'wss';
  /**
   * The SHA-256 fingerprint of the one certificate the account's own TLS
   * connection trusts, in any form `pinDigest` reads; it needs
   * `streamProtocol` "tls".
   */
  tlsPin?: string;
  /**
   * The realms the password answers (RFC 3261 §22.1). Left out: the first
   * challenge's realm plus every realm REGISTER is challenged with; an SBC
   * challenging calls under its own realm needs both named. Other challenges
   * are not answered and raise `challengeDeclined`.
   */
  realms?: string[];
  /**
   * The `Host` the WebSocket handshake of a "ws" or "wss" account names
   * (RFC 6455 §4.1), `host[:port]`; left out, the server's address.
   */
  websocketHost?: string;
  /**
   * The resource that handshake asks for, a path from "/" with any query;
   * left out, "/ws".
   */
  websocketResource?: string;
  /**
   * A PBX WebRTC line (Asterisk's `webrtc=yes`): the account's calls offer
   * and require DTLS-SRTP on `UDP/TLS/RTP/SAVPF`, with ICE, rtcp-mux and
   * BUNDLE, whatever the client's `srtp` says.
   */
  webrtc?: boolean;
  /**
   * The device's `+sip.instance` (RFC 5626 §4.1): `urn:uuid:` and a UUID
   * the application keeps for the installation. It goes on the `Contact` of
   * every REGISTER, which a push proxy (RFC 8599) may require.
   */
  instanceId?: string;
  /**
   * Header fields for every REGISTER of the account: the first, the one
   * answering a challenge, each refresh and the de-registration. The
   * library checks them as a call's: `Expires` is its own
   * (`expiresSeconds`), and an account with no `registrar` refuses them.
   */
  headers?: Header[];
  /**
   * Take a `message-summary` NOTIFY no subscription asked for, sent to the
   * account from its `registrarAddress`, for a PBX that ties the mailbox to
   * the extension, refuses a subscription to it and notifies unasked
   * (VitalPBX): it is answered 200 and raised as "messagesWaiting" with no
   * subscription. This departs from RFC 6665 §4.1.3 on purpose, so it is off
   * by default, when such a NOTIFY is answered 481 and raises nothing.
   */
  unsolicitedMwi?: boolean;
  /**
   * The longest, in seconds, a subscription of the account waits before
   * trying again after failing: the wait starts under 30 seconds and doubles
   * with each failure in a row up to this, for a busy-lamp panel that wants
   * its lamps back within minutes. Left out or zero, RFC 5626 §4.5's 1800;
   * under 30 is taken as 30, and a `Retry-After` from the notifier is still
   * honoured above it. A whole number from 0 to 4 294 967 295.
   */
  subscriptionRetryMaxSeconds?: number;
  /**
   * The same for the account's registration, so that a phone is reachable
   * again soon after a long outage of its registrar. The lower it is, the
   * more a registrar that has just come back is asked at once. Left out or
   * zero, RFC 5626 §4.5's 1800; under 30 is taken as 30, and a `Retry-After`
   * from the registrar is still honoured above it. A whole number from 0 to
   * 4 294 967 295.
   */
  registrationRetryMaxSeconds?: number;
}

export interface SubscribeMailboxOptions {
  /** The mailbox's URI; left out, the account's own `aor` (RFC 3842 §4). */
  target?: string;
  /** The duration asked for, in seconds; left out or zero, an hour. */
  expiresSeconds?: number;
  /** host:port the SUBSCRIBE goes to, when it is not the account's server. */
  destination?: string;
}

/**
 * What the native half does to the SIP messages that pass it, as they pass:
 * a message hook that needs no round trip to JavaScript, which runs too
 * late to answer one. Every rule whose `direction` and `method` fit a
 * message applies to it, in order.
 */
export interface MessageRule {
  /** "outgoing", just before a message is sent, or "incoming", just after one arrives; left out, both. */
  direction?: 'outgoing' | 'incoming';
  /**
   * Only messages of this method: a request's own, or a response's by its
   * `CSeq` (so "REGISTER" fits a REGISTER and every answer to one). Compared
   * as written, as RFC 3261 §7.1 has methods; left out, every message.
   */
  method?: string;
  /** Each field's first instance given this value and any other taken out, or the field added when there is none. */
  set?: Header[];
  /** Each field added after the others, beside any already there. */
  add?: Header[];
  /** Field names whose every instance is taken out. */
  remove?: string[];
}

/** One SIP message as it passed the stack, for `watchMessages`. */
export interface MessageSeenEvent {
  /** Whether it was on its way out. */
  outgoing: boolean;
  /** The whole message, start line to body, after the rules. */
  message: string;
  /** The far end, `host:port`. */
  remote: string;
}

/** One header field, as it goes on the line: `name: value`. */
export interface Header {
  /** The field name, `X-Push-Key`. */
  name: string;
  /** The value after the colon; empty for a field with none. */
  value: string;
}

export interface PlaceCallOptions {
  /** host:port the INVITE goes to, when it is not the account's registrar address. */
  destination?: string;
  /** This call's codecs, in place of the client's. */
  codecs?: string;
  /**
   * Follow a 3xx's targets (RFC 3261 §8.1.3.4). Off by default: a 3xx ends
   * the call with its status.
   */
  followRedirects?: boolean;
  /** Offer video beside the audio; {@link VideoOptions} says who carries it. */
  video?: VideoOptions;
}

export interface AnswerOptions {
  /**
   * The codecs this call takes ("PCMA,PCMU"). It chooses which, not their
   * order: an answer keeps the offer's order (RFC 3264 §6.1).
   */
  codecs?: string;
  /** Take the video the call offers, which is refused without it. */
  video?: VideoOptions;
}

/** Which way a video's pictures may flow; "recvOnly" has this end's camera off. */
export type VideoDirection = 'sendRecv' | 'sendOnly' | 'recvOnly' | 'inactive';

/**
 * What a call's video may be. Its encoded pictures go to and from the
 * application's own native code, never through JavaScript: that code sets
 * `SipralReactVideo.hook` when the application starts, and a call asked for
 * with video is refused as `notSupported` until it has.
 */
export interface VideoOptions {
  /** The codecs, most preferred first ("H264,VP8"). */
  codecs?: string;
  /** Both ways when left out. */
  direction?: VideoDirection;
}

/** What a call's video runs with. */
export interface CallVideo {
  codec: 'h264' | 'vp8' | 'unknown';
  direction: VideoDirection;
  /** Whether pictures are taken for sending: not on hold, nor before the video has its keys and its path. */
  sending: boolean;
  encrypted: boolean;
  /** Left out before it is known. */
  roundTripMs?: number;
}

/** What a call's video has counted since it started. */
export interface VideoStatistics {
  packetsSent: number;
  bytesSent: number;
  framesSent: number;
  keyframesSent: number;
  /** Times this end's encoder was asked for a keyframe. */
  keyframesRequested: number;
  packetsReceived: number;
  packetsLost: number;
  framesReceived: number;
  /** Pictures of the far end's given up on. */
  framesDropped: number;
  /** Times this end needed a keyframe of the far end's. */
  keyframesNeeded: number;
  jitterMs: number;
  /** Packets the far end counted lost, left out until it reported. */
  farLost?: number;
}

/**
 * What became of a call's video: running, its terms changed, over, refused by
 * the far end, offered by it to a call that has none, or failed.
 */
export type VideoChange = 'started' | 'changed' | 'ended' | 'refused' | 'offered' | 'failed' | 'pathFound';

/** Whether a call was placed here or arrived here. */
export type CallDirection = 'outgoing' | 'incoming';

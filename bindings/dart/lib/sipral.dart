// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

/// Sipral for Dart and Flutter: a SIP stack, its accounts and calls, and
/// its events as a stream, over the C ABI through dart:ffi.
///
/// `package:sipral/sipral_abi.dart` is the raw surface this is written
/// against, for what the idiomatic layer does not reach.
library;

export 'src/idiomatic.dart'
    show
        SipralAccount,
        SipralCall,
        SipralClientCertificate,
        SipralException,
        SipralDns,
        SipralFarEnd,
        SipralLookup,
        SipralMedia,
        SipralMediaStatistics,
        SipralMessageSummary,
        SipralMessageVerdict,
        SipralNetworkTestResult,
        SipralPicture,
        SipralPinnedCertificateInfo,
        SipralResolver,
        SipralSettings,
        SipralStack,
        SipralStackEvent,
        SipralVideo,
        SipralVideoNotice,
        SipralVideoOptions,
        SipralVideoSent,
        SipralVideoSnapshot,
        SipralVideoStatistics,
        advertisedAddress,
        routeHost,
        sipDomainOf,
        sipralPinDigest;
export 'src/sipral_abi.dart'
    show
        Sipral,
        SipralCallState,
        SipralChallengeRefusal,
        SipralDirection,
        SipralDnsAnswer,
        SipralDnsRecordType,
        SipralEventKind,
        SipralH264Input,
        SipralHeldAudio,
        SipralLoadError,
        SipralLocateFailure,
        SipralMediaFault,
        SipralNatKind,
        SipralNetworkProbe,
        SipralNetworkVerdict,
        SipralRegistrationFailure,
        SipralRegistrationState,
        SipralServerReach,
        SipralSrtp,
        SipralSrtpSuite,
        SipralStatus,
        SipralTlsFailure,
        SipralToggle,
        SipralTokenError,
        SipralTransport,
        SipralTransportError,
        SipralVideoChange,
        SipralVideoCodec;

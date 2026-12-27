// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Sipral;

/// <summary>
/// One event, copied out of <c>sipral_event_t</c> while it was live.
/// (<c>SipralEvent</c> is already the raw struct's name.)
///
/// <see cref="Kind"/> may hold a value this build's enum lacks: a newer
/// library's kinds still come through, and callers should ignore what they
/// do not know. <see cref="KindName"/> comes from the library and is always
/// current.
/// </summary>
public sealed class SipralEventArgs : EventArgs
{
    /// <summary>The raw <c>sipral_event_kind_t</c>.</summary>
    public SipralEventKind Kind { get; }
    /// <summary><c>sipral_event_kind_name</c>'s own answer for <see cref="Kind"/>.</summary>
    public string KindName { get; }
    /// <summary>The stack this event is about.</summary>
    public ulong Stack { get; }
    /// <summary>The account this event is about, or 0.</summary>
    public ulong Account { get; }
    /// <summary>The call this event is about, or 0.</summary>
    public ulong Call { get; }
    /// <summary>The SIP message behind it, whole and unparsed, when there is one.</summary>
    public byte[]? Message { get; }

    /// <summary>Set for <see cref="SipralEventKind.RegistrationChanged"/>.</summary>
    public SipralRegistrationEventInfo? Registration { get; }
    /// <summary>Set for every call-shaped kind.</summary>
    public SipralCallEventInfo? CallInfo { get; }
    /// <summary>Set for every media-shaped kind.</summary>
    public SipralMediaEventInfo? Media { get; }
    /// <summary>Set for the three transfer kinds.</summary>
    public SipralTransferEventInfo? Transfer { get; }
    /// <summary>Set for <see cref="SipralEventKind.ResolveNeeded"/>.</summary>
    public SipralResolveEventInfo? Resolve { get; }
    /// <summary>Set for <see cref="SipralEventKind.NatMapping"/>.</summary>
    public SipralNatEventInfo? Nat { get; }
    /// <summary>Set for <see cref="SipralEventKind.NatRelay"/>.</summary>
    public SipralNatRelayEventInfo? Relay { get; }
    /// <summary>Set for <see cref="SipralEventKind.Referral"/>.</summary>
    public SipralReferralEventInfo? Referral { get; }
    /// <summary>Set for <see cref="SipralEventKind.TurnStream"/>.</summary>
    public SipralTurnStreamEventInfo? TurnStream { get; }
    /// <summary>Set for <see cref="SipralEventKind.AudioDevicesChanged"/>.</summary>
    public SipralAudioEventInfo? Audio { get; }
    /// <summary>Set for <see cref="SipralEventKind.StunServer"/>.</summary>
    public SipralStunServerEventInfo? StunServer { get; }
    /// <summary>Set for <see cref="SipralEventKind.CallerVerification"/>.</summary>
    public SipralVerificationEventInfo? Verification { get; }
    /// <summary>Set for <see cref="SipralEventKind.ProgressDetected"/>.</summary>
    public SipralProgressEventInfo? Progress { get; }
    /// <summary>Set for <see cref="SipralEventKind.TransportFailed"/>.</summary>
    public SipralTransportFailedEventInfo? TransportFailed { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.TransportWanted"/>.</summary>
    public SipralTransportWantedEventInfo? TransportWanted { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.ConferenceChanged"/>.</summary>
    public SipralConferenceEventInfo? Conference { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.TextReceived"/>.</summary>
    public SipralTextEventInfo? Text { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.PresenceChanged"/>.</summary>
    public SipralPresenceEventInfo? Presence { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.LocalConferenceChanged"/>.</summary>
    public SipralLocalConferenceEventInfo? LocalConference { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.SubscriptionChanged"/> and
    /// <see cref="SipralEventKind.Notified"/>.</summary>
    public SipralSubscriptionEventInfo? Subscription { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.Recovery"/>.</summary>
    public SipralRecoveryEventInfo? Recovery { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.CallAnnounced"/> and
    /// <see cref="SipralEventKind.AnnouncedCallMissing"/>.</summary>
    public SipralAnnounceEventInfo? Announce { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.MessageReceived"/>,
    /// <see cref="SipralEventKind.MessageSent"/> and
    /// <see cref="SipralEventKind.MessagesWaiting"/>.</summary>
    public SipralMessageEventInfo? MessageInfo { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.LookupWanted"/>,
    /// <see cref="SipralEventKind.Located"/> and
    /// <see cref="SipralEventKind.LocateFailed"/>.</summary>
    public SipralLocateEventInfo? Locate { get; private init; }
    /// <summary>Set for <see cref="SipralEventKind.ChallengeDeclined"/>.</summary>
    public SipralChallengeEventInfo? Challenge { get; private init; }

    /// <summary>Set for <see cref="SipralEventKind.TokenRequired"/>.</summary>
    public SipralTokenEventInfo? Token { get; private init; }

    /// <summary>Set for <see cref="SipralEventKind.NetworkTest"/>.</summary>
    public SipralNetworkTestEventInfo? NetworkTest { get; private init; }

    private SipralEventArgs(
        SipralEventKind kind, string kindName, ulong stack, ulong account, ulong call, byte[]? message,
        SipralRegistrationEventInfo? registration, SipralCallEventInfo? callInfo,
        SipralMediaEventInfo? media, SipralTransferEventInfo? transfer, SipralResolveEventInfo? resolve,
        SipralNatEventInfo? nat, SipralNatRelayEventInfo? relay, SipralReferralEventInfo? referral,
        SipralTurnStreamEventInfo? turnStream, SipralAudioEventInfo? audio,
        SipralStunServerEventInfo? stunServer, SipralVerificationEventInfo? verification,
        SipralProgressEventInfo? progress)
    {
        Verification = verification;
        Audio = audio;
        StunServer = stunServer;
        Progress = progress;
        Kind = kind;
        KindName = kindName;
        Stack = stack;
        Account = account;
        Call = call;
        Message = message;
        Registration = registration;
        CallInfo = callInfo;
        Media = media;
        Transfer = transfer;
        Resolve = resolve;
        Nat = nat;
        Relay = relay;
        Referral = referral;
        TurnStream = turnStream;
    }

    private static readonly SipralEventKind[] CallKinds =
    {
        SipralEventKind.IncomingCall, SipralEventKind.CallProgress, SipralEventKind.CallForked,
        SipralEventKind.CallConfirmed, SipralEventKind.SessionChanged, SipralEventKind.SessionOffered,
        SipralEventKind.SessionChangeFailed, SipralEventKind.CallReplaced, SipralEventKind.CallEnded,
        SipralEventKind.DtmfSent, SipralEventKind.CallAddressWanted,
    };

    private static readonly SipralEventKind[] MediaKinds =
    {
        SipralEventKind.MediaStatistics, SipralEventKind.MediaStalled, SipralEventKind.MediaStarted,
        SipralEventKind.MediaChanged, SipralEventKind.MediaResumed, SipralEventKind.MediaFailed,
        SipralEventKind.RecordingStopped, SipralEventKind.DigitReceived, SipralEventKind.MediaSecured,
        SipralEventKind.MediaPathChosen, SipralEventKind.InBandDigit, SipralEventKind.QualityReportSent,
        SipralEventKind.MediaUnjoined,
    };

    /// <summary>
    /// Called only inside the native callback: <paramref name="raw"/> is the
    /// library's memory, so every field is copied before returning.
    /// </summary>
    internal static SipralEventArgs Decode(IntPtr raw)
    {
        var evt = Marshal.PtrToStructure<global::Sipral.SipralEvent>(raw);
        var kind = evt.Kind;
        var kindName = PtrToUtf8(NativeMethods.sipral_event_kind_name((uint)kind)) ?? kind.ToString();
        var message = ReadBytes(evt.Message, evt.MessageLen);

        SipralRegistrationEventInfo? registration = null;
        SipralCallEventInfo? callInfo = null;
        SipralMediaEventInfo? media = null;
        SipralTransferEventInfo? transfer = null;
        SipralResolveEventInfo? resolve = null;
        SipralNatEventInfo? nat = null;
        SipralNatRelayEventInfo? relay = null;
        SipralReferralEventInfo? referral = null;
        SipralTurnStreamEventInfo? turnStream = null;
        SipralAudioEventInfo? audio = null;
        SipralStunServerEventInfo? stunServer = null;
        SipralVerificationEventInfo? verification = null;
        SipralProgressEventInfo? progress = null;

        if (kind == SipralEventKind.RegistrationChanged)
        {
            var r = evt.Payload.Registration;
            registration = new SipralRegistrationEventInfo(
                (SipralRegistrationState)r.State, (SipralRegistrationFailure)r.Failure, r.StatusCode,
                r.ExpiresMs, r.RefreshInMs, r.RetryInMs);
        }
        else if (Array.IndexOf(CallKinds, kind) >= 0)
        {
            var c = evt.Payload.Call;
            callInfo = new SipralCallEventInfo(
                (SipralCallState)c.State, (SipralCallEndReason)c.EndReason, c.StatusCode, c.Other,
                c.HeldHere != 0, c.HeldThere != 0,
                ReadBytes(c.LocalSdp, c.LocalSdpLen), ReadBytes(c.RemoteSdp, c.RemoteSdpLen), c.RetryInMs,
                ReadUtf8(c.FromUri, c.FromUriLen), ReadUtf8(c.FromDisplay, c.FromDisplayLen),
                ReadUtf8(c.ToUri, c.ToUriLen), ReadUtf8(c.CallId, c.CallIdLen), c.Digit,
                new SipralCallerIdentity(
                    c.IdentityTrusted != 0, ReadUtf8(c.AssertedUri, c.AssertedUriLen),
                    ReadUtf8(c.AssertedDisplay, c.AssertedDisplayLen), (SipralVerstat)c.Verstat, c.Privacy,
                    ReadUtf8(c.DivertedFrom, c.DivertedFromLen), ReadUtf8(c.DiversionReason, c.DiversionReasonLen),
                    c.DiversionCount, c.HistoryCount, (SipralVerificationOutcome)c.Verification,
                    (SipralAttestation)c.Attestation, (SipralVerificationFailure)c.VerificationFailure),
                new SipralAnswering(
                    (SipralAnswerMode)c.AnswerMode, c.AnswerModeRequired != 0,
                    (SipralAnswerMode)c.PrivAnswerMode, c.PrivAnswerModeRequired != 0,
                    c.HasAnswerAfter != 0 ? c.AnswerAfterMs : null, (SipralRingSource)c.RingSource,
                    ReadUtf8(c.AlertInfo, c.AlertInfoLen)),
                kind == SipralEventKind.CallEnded && (c.CauseSip != 0 || c.CauseQ850 != 0 || c.CauseTextLen != 0)
                    ? new SipralEndCause(c.CauseSip, c.CauseQ850, ReadUtf8(c.CauseText, c.CauseTextLen))
                    : null);
        }
        else if (kind == SipralEventKind.AudioDevicesChanged)
        {
            var a = evt.Payload.Audio;
            audio = new SipralAudioEventInfo(
                (SipralAudioChange)a.Change, (SipralAudioOrigin)a.Origin,
                a.Role == 0 ? null : (SipralAudioRole)a.Role,
                a.Direction == 0 ? null : (SipralAudioDirection)a.Direction,
                a.Device == 0 ? null : a.Device);
        }
        else if (Array.IndexOf(MediaKinds, kind) >= 0)
        {
            var m = evt.Payload.Media;
            media = new SipralMediaEventInfo(
                (SipralCodec)m.Codec, (SipralDirection)m.Direction, m.SilentForMs, m.RecordedMs,
                (SipralMediaFault)m.Fault, ReadUtf8(m.Reason, m.ReasonLen), ReadStatistics(m.Statistics),
                m.Digit == 0 ? null : (char)m.Digit, m.EventCode, m.HeldMs,
                (SipralSrtpSuite)m.Suite, (SipralDigitSource)m.Source, (SipralKeyExchange)m.KeyExchange,
                m.Encrypted != 0, m.Authenticated != 0);
        }
        else if (kind == SipralEventKind.ResolveNeeded)
        {
            var res = evt.Payload.Resolve;
            resolve = new SipralResolveEventInfo(res.Dialog, ReadUtf8(res.Host, res.HostLen), res.Port,
                (SipralTransport)res.Protocol);
        }
        else if (kind is SipralEventKind.TransferRequested or SipralEventKind.TransferProgress
                 or SipralEventKind.TransferDone)
        {
            var t = evt.Payload.Transfer;
            transfer = new SipralTransferEventInfo(t.StatusCode, t.Attended != 0, ReadUtf8(t.Target, t.TargetLen));
        }
        else if (kind == SipralEventKind.NatMapping)
        {
            var n = evt.Payload.Nat;
            nat = new SipralNatEventInfo((SipralNatMapping)n.Mapping, n.Signalling != 0, n.Transport,
                n.Accounts, ReadUtf8(n.Local, n.LocalLen), ReadUtf8(n.Mapped, n.MappedLen),
                ReadUtf8(n.Previous, n.PreviousLen));
        }
        else if (kind == SipralEventKind.NatRelay)
        {
            var r = evt.Payload.Relay;
            relay = new SipralNatRelayEventInfo((SipralNatRelay)r.Outcome, r.Code,
                ReadUtf8(r.Local, r.LocalLen), ReadUtf8(r.Relayed, r.RelayedLen),
                ReadUtf8(r.Mapped, r.MappedLen), ReadUtf8(r.Reason, r.ReasonLen));
        }
        else if (kind == SipralEventKind.Referral)
        {
            var r = evt.Payload.Referral;
            referral = new SipralReferralEventInfo(r.StatusCode, r.Attended != 0,
                ReadUtf8(r.Target, r.TargetLen), ReadUtf8(r.ReferredBy, r.ReferredByLen));
        }
        else if (kind == SipralEventKind.TurnStream)
        {
            var s = evt.Payload.TurnStream;
            turnStream = new SipralTurnStreamEventInfo((SipralTurnStream)s.State, (SipralTransport)s.Protocol,
                ReadUtf8(s.Local, s.LocalLen), ReadUtf8(s.Server, s.ServerLen));
        }
        else if (kind == SipralEventKind.StunServer)
        {
            var s = evt.Payload.StunServer;
            stunServer = new SipralStunServerEventInfo((SipralStunServerState)s.State,
                ReadUtf8(s.Server, s.ServerLen), ReadUtf8(s.Previous, s.PreviousLen));
        }
        else if (kind == SipralEventKind.CallerVerification)
        {
            var v = evt.Payload.Verification;
            verification = new SipralVerificationEventInfo(
                (SipralVerificationStage)v.Stage, (SipralVerificationOutcome)v.Outcome,
                (SipralVerificationFailure)v.Failure, (SipralAttestation)v.Attestation, (SipralVerstat)v.Verstat,
                v.ResponseCode, v.Refused != 0, ReadUtf8(v.CertificateUrl, v.CertificateUrlLen),
                ReadUtf8(v.Orig, v.OrigLen), ReadUtf8(v.Origid, v.OrigidLen), ReadUtf8(v.Detail, v.DetailLen));
        }
        else if (kind == SipralEventKind.ProgressDetected)
        {
            var p = evt.Payload.Progress;
            progress = new SipralProgressEventInfo(
                (SipralProgressKind)p.What, (SipralProgressTone)p.Tone, (SipralAmdVerdict)p.Verdict,
                (SipralAmdReason)p.Reason, p.AtMs, p.InitialSilenceMs, p.GreetingMs, p.Words, p.FrequencyHz,
                p.LengthMs, new[] { p.SitHz1, p.SitHz2, p.SitHz3 }, new[] { p.SitMs1, p.SitMs2, p.SitMs3 });
        }
        SipralTransportFailedEventInfo? transportFailed = null;
        if (kind == SipralEventKind.TransportFailed)
        {
            var t = evt.Payload.TransportFailed;
            transportFailed = new SipralTransportFailedEventInfo(t.Transport, (SipralTransport)t.Protocol,
                (SipralTransportError)t.Error, (SipralTlsFailure)t.Tls, ReadUtf8(t.Detail, t.DetailLen));
        }

        SipralTransportWantedEventInfo? transportWanted = null;
        if (kind == SipralEventKind.TransportWanted)
        {
            var w = evt.Payload.TransportWanted;
            transportWanted = new SipralTransportWantedEventInfo((SipralTransport)w.Protocol,
                ReadUtf8(w.Destination, w.DestinationLen), w.RequestBytes, w.LimitBytes,
                ReadUtf8(w.ServerName, w.ServerNameLen) ?? "", ReadUtf8(w.TlsPinSha256, w.TlsPinSha256Len) ?? "",
                ReadUtf8(w.TlsClientTag, w.TlsClientTagLen) ?? "");
        }

        SipralConferenceEventInfo? conference = null;
        SipralTextEventInfo? text = null;
        SipralPresenceEventInfo? presence = null;
        if (kind == SipralEventKind.ConferenceChanged)
        {
            var c = evt.Payload.Conference;
            conference = new SipralConferenceEventInfo(c.Subscription, (SipralConferenceUpdate)c.Update, c.Version, c.Users);
        }
        else if (kind == SipralEventKind.TextReceived)
        {
            var t = evt.Payload.Text;
            text = new SipralTextEventInfo(ReadUtf8(t.Text, t.TextLen) ?? string.Empty, t.Missing);
        }
        else if (kind == SipralEventKind.PresenceChanged)
        {
            var p = evt.Payload.Presence;
            presence = new SipralPresenceEventInfo(
                (SipralPresenceKind)p.Kind, p.Subscription, (SipralBasic)p.Basic, (SipralActivity)p.Activity,
                ReadUtf8(p.Entity, p.EntityLen), ReadUtf8(p.Note, p.NoteLen),
                (SipralPublicationState)p.PublicationState, (SipralPublishFailure)p.Failure, p.StatusCode,
                p.ExpiresMs, p.RefreshInMs);
        }

        SipralLocalConferenceEventInfo? localConference = null;
        if (kind == SipralEventKind.LocalConferenceChanged)
        {
            var l = evt.Payload.LocalConference;
            localConference = new SipralLocalConferenceEventInfo(
                l.Conference, (SipralLocalConferenceChange)l.Change, (SipralDeparture)l.Departure, l.Member,
                l.Members, l.Talkers, l.Loudest);
        }

        SipralSubscriptionEventInfo? subscription = null;
        SipralRecoveryEventInfo? recovery = null;
        SipralAnnounceEventInfo? announce = null;
        SipralMessageEventInfo? messageInfo = null;
        SipralLocateEventInfo? locate = null;
        SipralChallengeEventInfo? challenge = null;
        SipralTokenEventInfo? token = null;
        SipralNetworkTestEventInfo? networkTest = null;
        if (kind == SipralEventKind.NetworkTest)
        {
            var n = evt.Payload.NetworkTest;
            networkTest = new SipralNetworkTestEventInfo(
                n.Test, (SipralNetworkVerdict)n.Verdict, (SipralNetworkProbe)n.Stun, (SipralNatKind)n.Nat,
                (SipralNetworkProbe)n.Turn, (SipralServerReach)n.Server, n.ServerStatus, n.ServerRoundTripMs,
                (SipralNetworkProbe)n.Echo, (SipralNetworkVerdict)n.EchoVerdict, n.LossPercent, n.JitterMs,
                n.HasRoundTrip != 0 ? n.RoundTripMs : null, n.RFactor, n.Mos,
                ReadUtf8(n.Local, n.LocalLen), ReadUtf8(n.Mapped, n.MappedLen));
        }
        else if (kind == SipralEventKind.TokenRequired)
        {
            var t = evt.Payload.Token;
            static string? NonEmpty(string? text) => string.IsNullOrEmpty(text) ? null : text;
            token = new SipralTokenEventInfo(
                (SipralTokenError)t.Error, NonEmpty(ReadUtf8(t.ErrorCode, t.ErrorCodeLen)),
                t.Proxy == (uint)SipralToggle.On, ReadUtf8(t.Server, t.ServerLen),
                ReadUtf8(t.Realm, t.RealmLen) ?? "", NonEmpty(ReadUtf8(t.Scope, t.ScopeLen)),
                NonEmpty(ReadUtf8(t.AuthzServer, t.AuthzServerLen)));
        }
        else if (kind == SipralEventKind.ChallengeDeclined)
        {
            var c = evt.Payload.Challenge;
            var realms = ReadUtf8(c.Realms, c.RealmsLen);
            challenge = new SipralChallengeEventInfo(
                (SipralChallengeRefusal)c.Refusal, ReadUtf8(c.Server, c.ServerLen),
                string.IsNullOrEmpty(realms) ? Array.Empty<string>() : realms.Split('\n'));
        }
        else if (kind is SipralEventKind.LookupWanted or SipralEventKind.Located or SipralEventKind.LocateFailed)
        {
            var l = evt.Payload.Locate;
            locate = new SipralLocateEventInfo(
                (SipralDnsRecordType)l.Record, (SipralLocateFailure)l.Failure, ReadUtf8(l.Name, l.NameLen),
                ReadUtf8(l.Targets, l.TargetsLen), l.RetryInMs);
        }
        else if (kind is SipralEventKind.SubscriptionChanged or SipralEventKind.Notified)
        {
            var s = evt.Payload.Subscription;
            subscription = new SipralSubscriptionEventInfo(
                s.Subscription, (SipralSubscriptionState)s.State, (SipralSubscriptionEnd)s.Reason, s.StatusCode,
                s.HasDialogInfo != 0, s.ExpiresMs, s.RefreshInMs, s.RetryInMs, s.ForkedFrom);
        }
        else if (kind == SipralEventKind.Recovery)
        {
            var r = evt.Payload.Recovery;
            recovery = new SipralRecoveryEventInfo(
                (SipralRecoveryOutcome)r.State, (SipralRecoveryRung)r.Rung, (SipralRecoveryFailure)r.Reason,
                r.Unverified);
        }
        else if (kind is SipralEventKind.CallAnnounced or SipralEventKind.AnnouncedCallMissing)
        {
            var a = evt.Payload.Announce;
            announce = new SipralAnnounceEventInfo(a.Announcement, a.WaitedMs);
        }
        else if (kind is SipralEventKind.MessageReceived or SipralEventKind.MessageSent
                 or SipralEventKind.MessagesWaiting)
        {
            var m = evt.Payload.Message;
            messageInfo = new SipralMessageEventInfo(
                m.Message, m.Subscription, m.StatusCode, ReadUtf8(m.ContentType, m.ContentTypeLen),
                ReadBytes(m.Body, m.BodyLen), m.Waiting != 0, m.NewMessages, m.OldMessages, m.UrgentNewMessages,
                m.UrgentOldMessages, ReadUtf8(m.MessageAccount, m.MessageAccountLen));
        }

        return new SipralEventArgs(kind, kindName, evt.Stack, evt.Account, evt.Call, message,
            registration, callInfo, media, transfer, resolve, nat, relay, referral, turnStream, audio,
            stunServer, verification, progress)
        {
            TransportFailed = transportFailed,
            TransportWanted = transportWanted,
            Conference = conference,
            Text = text,
            Presence = presence,
            LocalConference = localConference,
            Subscription = subscription,
            Recovery = recovery,
            Announce = announce,
            MessageInfo = messageInfo,
            Locate = locate,
            Challenge = challenge,
            Token = token,
            NetworkTest = networkTest,
        };
    }

    internal static SipralStreamStatistics? ReadStatistics(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero)
        {
            return null;
        }
        return Statistics(Marshal.PtrToStructure<SipralStreamStats>(ptr));
    }

    internal static SipralStreamStatistics Statistics(in SipralStreamStats s) =>
        new(
            (SipralCodec)s.Codec, s.HasRoundTrip != 0 ? s.RoundTripUs : null, s.PacketsSent, s.OctetsSent,
            s.PacketsReceived, s.PacketsLost, s.PacketsLate, s.PacketsOverflowed, s.PacketsDuplicated,
            s.PacketsReordered, s.DelayUs, s.TargetDelayUs, s.JitterUs, s.LossRate, s.Score,
            s.Suffering != 0, s.SilentForMs, s.FramesUnderrun,
            s.Feedback != 0
                ? new SipralFeedbackStatistics(
                    s.TrrIntervalMs, s.NacksSent, s.PacketsNacked, s.NacksReceived, s.PacketsAskedFor,
                    s.EarlyPackets, s.ReducedSizePackets, s.FeedbackSuppressed)
                : null,
            s.HasFarReport != 0
                ? new SipralFarEnd(s.FarLossRate256 / 256.0, s.FarPacketsLost, s.FarJitterUs, s.FarReportAgeMs)
                : null);

    private static byte[]? ReadBytes(IntPtr ptr, nuint len)
    {
        if (ptr == IntPtr.Zero || len == 0)
        {
            return null;
        }
        var buffer = new byte[(int)len];
        Marshal.Copy(ptr, buffer, 0, (int)len);
        return buffer;
    }

    private static string? ReadUtf8(IntPtr ptr, nuint len)
    {
        var bytes = ReadBytes(ptr, len);
        return bytes is null ? null : Encoding.UTF8.GetString(bytes);
    }

    private static string? PtrToUtf8(IntPtr ptr)
    {
        return ptr == IntPtr.Zero ? null : Marshal.PtrToStringUTF8(ptr);
    }
}

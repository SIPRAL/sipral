// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Sipral.Interop;
using static Sipral.Interop.NativeText;

namespace Sipral;

/// <summary>What <see cref="SipralEventKind.TransportWanted"/> carries: a
/// request too large for a datagram (RFC 3261 §18.1.1), or an account's own
/// connection, its destination and the two sizes, and what the connection is
/// checked against: <paramref name="ServerName"/>, the SIP domain of the
/// accounts it is for, lowercase (RFC 5922 §7.3), empty for the address; and
/// <paramref name="TlsPinSha256"/>, the one certificate trusted, empty for
/// none; and what it presents, <paramref name="TlsClientTag"/>, the tag of
/// the accounts' client certificate, empty for the stack's
/// <c>tlsClientCertificate</c>. One connection is opened for each such
/// identity at an address.</summary>
public sealed record SipralTransportWantedEventInfo(
    SipralTransport Protocol,
    string? Destination,
    ulong RequestBytes,
    uint LimitBytes,
    string ServerName = "",
    string TlsPinSha256 = "",
    string TlsClientTag = "");

public sealed partial class SipralStack
{
    // Transport ids for our connections start here, clear of TransportMain
    // and of small ids an application might pick itself.
    internal const uint FirstStream = 1024;

    private bool _streamFallback = true;

    private string? _streamServer;

    // Both queues are filled during the poll and acted on right after it.
    private readonly ConcurrentQueue<SipralTransportWantedEventInfo> _streamsAsked = new();

    // null: the destination's host.
    private string? _givenTlsServerName;

    private readonly ConcurrentQueue<uint> _streamsLetGo = new();

    // Guards the connections by transport id and those being connected.
    private readonly object _streamLock = new();
    private readonly Dictionary<uint, SipStream> _sipStreams = new();
    private readonly HashSet<StreamTarget> _streamsOpening = new();
    private uint _nextStream = FirstStream;

    // Where a connection the stack asked for goes, what it is checked against
    // and what it presents, as TransportWanted named them: one is opened for
    // each, since a certificate valid for one tenant's domain says nothing of
    // another's at the same address, and a server that admits clients by
    // certificate takes all a connection carries as from the user it
    // presented. Empty: the address, no pin, and tlsClientCertificate.
    private sealed record StreamTarget(string Destination, string ServerName, string Pin, string ClientTag);

    // A TCP connection for an oversized request, or an account's own
    // TCP/TLS connection.
    private sealed class SipStream
    {
        public required uint Transport { get; init; }
        public required StreamTarget Target { get; init; }
        public string Destination => Target.Destination;
        public required TcpClient Client { get; init; }
        public required Stream Stream { get; init; }
        // over TLS: how a later failure reads for the client certificate
        public ClientCertificateUse? Use { get; init; }
        // over TLS 1.3 with a certificate asked for: the read started while
        // the server's verdict was awaited, and its buffer; the reader's first
        public Task<int>? FirstRead { get; init; }
        public byte[]? FirstBuffer { get; init; }
        public object WriteLock { get; } = new();
    }

    // Deferred: nothing may call into the stack from its own callback.
    private void NoteStreamWanted(SipralEventArgs args)
    {
        if (!Streamed && args.TransportWanted is { Destination: not null } wanted)
        {
            _streamsAsked.Enqueue(wanted);
        }
        if (!Streamed && args.Kind == SipralEventKind.TransportFailed && args.TransportFailed is { } lost)
        {
            NoteStreamLetGo(lost.Transport);
        }
        if (Streamed && args.Kind == SipralEventKind.TransportFailed
            && args.TransportFailed?.Transport == global::Sipral.Sipral.TransportMain)
        {
            _mainLetGo = true;
        }
    }

    // The stack retires a connection that missed keep-alives (RFC 5626
    // §4.4.1) while our socket is still open; left open, it would stand in
    // for the new one the stack asks for.
    internal void NoteStreamLetGo(uint transport) => _streamsLetGo.Enqueue(transport);

    // One connecting thread per destination and identity asked for with
    // none open or opening, or with streamFallback off a report that none is
    // coming. Retired connections are closed first.
    private void ActOnStreamsWanted()
    {
        while (_streamsLetGo.TryDequeue(out var letGo))
        {
            LoseSipStream(letGo, tell: false);
        }
        var seen = new HashSet<StreamTarget>();
        while (_streamsAsked.TryDequeue(out var wanted))
        {
            var destination = wanted.Destination!;
            var target = new StreamTarget(destination, wanted.ServerName, wanted.TlsPinSha256, wanted.TlsClientTag);
            if (!seen.Add(target))
            {
                continue;
            }
            // an account's own connection (no sizes) opens regardless of
            // streamFallback
            var opens = _streamFallback || (wanted.RequestBytes == 0 && wanted.LimitBytes == 0);
            // a WebSocket is a TCP or TLS connection bound as WS or WSS, whose
            // handshake and frames are the stack's
            var bound = wanted.Protocol is SipralTransport.Tls or SipralTransport.Ws or SipralTransport.Wss
                ? wanted.Protocol
                : SipralTransport.Tcp;
            var over = bound is SipralTransport.Tls or SipralTransport.Wss ? SipralTransport.Tls : SipralTransport.Tcp;
            uint transport;
            lock (_streamLock)
            {
                if (_streamsOpening.Contains(target)
                    || _sipStreams.Values.Any(stream => stream.Target == target))
                {
                    continue;
                }
                transport = _nextStream++;
                if (opens)
                {
                    _streamsOpening.Add(target);
                }
            }
            if (!opens)
            {
                SayNoStream(transport, SipralTransportError.ConnectionRefused,
                    $"to {destination} not tried: streamFallback is off");
                continue;
            }
            Interlocked.Increment(ref _streamsUnsettled);
            new Thread(() => CarrySipStream(transport, target, over, bound))
            {
                IsBackground = true,
                Name = "sipral-stream",
            }.Start();
        }
    }

    // The pin the stack asked the connection to be held to if there is one,
    // else tlsTrust.
    private SipralTlsTrust StreamTrust(StreamTarget target) =>
        target.Pin.Length > 0 ? SipralTlsTrust.Pinned(target.Pin) : _tlsTrust;

    // The client certificate of the accounts the connection is for, which
    // the stack named by its tag, or tlsClientCertificate for an empty tag;
    // none when no account has that one any more.
    private SipralClientCertificate? StreamCertificate(StreamTarget target)
    {
        if (target.ClientTag.Length == 0)
        {
            return _tlsClientCertificate;
        }
        lock (_accounts)
        {
            return _accounts.Select(account => account.ClientCertificate)
                .FirstOrDefault(certificate => certificate?.Tag == target.ClientTag);
        }
    }

    // The name a TLS connection checks the certificate against:
    // tlsServerName when given; else the one the stack asked for, the domain
    // of the serverUri of the accounts it is for, the SIP domain the user
    // configured rather than the host its SRV record named (RFC 5922 §7.3);
    // else host, the address connected to.
    private string StreamServerName(StreamTarget target, string host) =>
        _givenTlsServerName ?? (target.ServerName.Length > 0 ? target.ServerName : host);

    // sipral_stack_stream_opening: the connection about to be made under
    // transport is checked against target and presents its certificate, and
    // once bound carries the accounts of that identity alone.
    private void SayOpening(uint transport, StreamTarget target, SipralTransport bound)
    {
        var texts = new[] { target.Destination, target.ServerName, target.Pin, target.ClientTag }
            .Select(Encoding.UTF8.GetBytes).ToArray();
        var pinned = texts.Select(text => GCHandle.Alloc(text, GCHandleType.Pinned)).ToArray();
        try
        {
            var opening = SipralStreamOpening.Sized();
            opening.Transport = transport;
            opening.Protocol = (uint)bound;
            opening.Destination = pinned[0].AddrOfPinnedObject();
            opening.DestinationLen = (nuint)texts[0].Length;
            opening.ServerName = pinned[1].AddrOfPinnedObject();
            opening.ServerNameLen = (nuint)texts[1].Length;
            opening.TlsPinSha256 = pinned[2].AddrOfPinnedObject();
            opening.TlsPinSha256Len = (nuint)texts[2].Length;
            opening.TlsClientTag = pinned[3].AddrOfPinnedObject();
            opening.TlsClientTagLen = (nuint)texts[3].Length;
            SipralErrors.Call(() => NativeMethods.sipral_stack_stream_opening(Handle, in opening),
                "sipral_stack_stream_opening");
        }
        finally
        {
            foreach (var one in pinned)
            {
                one.Free();
            }
        }
    }

    private void CarrySipStream(uint transport, StreamTarget target, SipralTransport over, SipralTransport bound)
    {
        SipStream? stream;
        try
        {
            stream = OpenSipStream(transport, target, over, bound);
        }
        finally
        {
            Interlocked.Decrement(ref _streamsUnsettled);
        }
        if (stream is not null)
        {
            ReadSipStream(stream);
        }
    }

    // Says so (SayOpening), connects (to streamServer instead, for TCP, when
    // given), checked against target, binds it as the stream to its
    // destination, as `bound` (WS/WSS for a WebSocket), and hands it back to
    // be read. A failure is reported on the same transport id, which ends whatever was
    // waiting: the accounts of that identity alone.
    private SipStream? OpenSipStream(uint transport, StreamTarget target, SipralTransport over, SipralTransport bound)
    {
        SipStream stream;
        var destination = target.Destination;
        var server = over == SipralTransport.Tcp ? _streamServer ?? destination : destination;
        try
        {
            SayOpening(transport, target, bound);
        }
        catch (Exception ex) when (ex is SipralException or ObjectDisposedException)
        {
            lock (_streamLock)
            {
                _streamsOpening.Remove(target);
            }
            SayNoStream(transport, SipralTransportError.Other, $"to {destination} not tried: {ex.Message}", over);
            return null;
        }
        try
        {
            // a client certificate that cannot be presented is reported
            // before any connection is made
            var use = over == SipralTransport.Tls ? ClientCertificateUse.Prepare(StreamCertificate(target)) : null;
            var (host, port) = ParseAddress(server);
            var address = IPAddress.Parse(host);
            var client = new TcpClient(address.AddressFamily) { NoDelay = true };
            try
            {
                if (!client.ConnectAsync(address, port).Wait(SignallingPatience))
                {
                    throw new SocketException((int)SocketError.TimedOut);
                }
            }
            catch
            {
                client.Dispose();
                throw;
            }
            Stream carried = client.GetStream();
            (Task<int>? First, byte[]? Buffer) first = (null, null);
            if (over == SipralTransport.Tls)
            {
                var tls = new SslStream(carried, leaveInnerStreamOpen: false);
                var verdict = new SipralTlsTrust.Verdict();
                var options = new SslClientAuthenticationOptions { TargetHost = StreamServerName(target, host) };
                StreamTrust(target).Apply(options, verdict, _tlsDomainRules);
                use!.Apply(options);
                var began = Stopwatch.GetTimestamp();
                try
                {
                    tls.AuthenticateAsClient(options);
                    first = use.AwaitVerdict(tls, Stopwatch.GetElapsedTime(began), TransmitBytes);
                }
                catch (Exception handshake) when (handshake is AuthenticationException or IOException)
                {
                    tls.Dispose();
                    client.Dispose();
                    throw Refused(verdict, handshake, use);
                }
                catch (SignallingRefusedException)
                {
                    tls.Dispose();
                    client.Dispose();
                    throw;
                }
                carried = tls;
            }
            stream = new SipStream
            {
                Transport = transport,
                Target = target,
                Client = client,
                Stream = carried,
                Use = use,
                FirstRead = first.First,
                FirstBuffer = first.Buffer,
            };
        }
        catch (Exception ex) when (ex is SocketException or AggregateException or FormatException
                                       or ArgumentException or IOException or SignallingRefusedException)
        {
            lock (_streamLock)
            {
                _streamsOpening.Remove(target);
            }
            var socket = ex as SocketException ?? ex.InnerException as SocketException;
            var refused = ex as SignallingRefusedException ?? (socket is not null ? Refused(socket) : null);
            var error = refused?.Error ?? SipralTransportError.Other;
            var reached = server == destination ? destination : $"{server} (for {destination})";
            var said = refused?.Message ?? ex.Message;
            SayNoStream(transport, error,
                $"to {reached} {Verdict(error)}{(said.Length == 0 ? "" : ": " + said)}", over,
                refused?.Tls ?? SipralTlsFailure.None);
            return null;
        }
        lock (_streamLock)
        {
            _streamsOpening.Remove(target);
            if (_closed.IsSet)
            {
                stream.Stream.Dispose();
                stream.Client.Dispose();
                return null;
            }
            _sipStreams[transport] = stream;
        }
        var local = ToSBytes(FormatAddress((IPEndPoint)stream.Client.Client.LocalEndPoint!));
        var remote = ToSBytes(destination);
        try
        {
            SipralErrors.Call(
                () => NativeMethods.sipral_stack_transport_bind(
                    Handle, transport, (uint)bound, local, (nuint)local.Length,
                    remote, (nuint)remote.Length, NowMs, out _),
                "sipral_stack_transport_bind");
        }
        catch (Exception ex) when (ex is SipralException or ObjectDisposedException)
        {
            LoseSipStream(transport, tell: false);
            SayNoStream(transport, SipralTransportError.Other,
                $"to {destination} connected, and the stack would not bind it: {ex.Message}");
            return null;
        }
        return stream;
    }

    private void ReadSipStream(SipStream stream)
    {
        var buffer = stream.FirstBuffer ?? new byte[TransmitBytes];
        var first = stream.FirstRead;
        while (!_closed.IsSet)
        {
            int read;
            try
            {
                read = first is not null ? first.GetAwaiter().GetResult() : stream.Stream.Read(buffer, 0, buffer.Length);
                first = null;
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException)
            {
                if (RefusedTheCertificate(stream, ex))
                {
                    return;
                }
                read = 0;
            }
            if (read == 0)
            {
                LoseSipStream(stream.Transport, tell: true);
                return;
            }
            var bytes = buffer.AsSpan(0, read).ToArray();
            var status = SipralStatus.Busy;
            while (!_closed.IsSet)
            {
                status = NativeMethods.sipral_stack_receive_stream(
                    Handle, stream.Transport, bytes, (nuint)bytes.Length, NowMs);
                if (status != SipralStatus.Busy)
                {
                    break;
                }
                Thread.Sleep(1);
            }
            if (status != SipralStatus.Ok && status != SipralStatus.Busy)
            {
                // the framing is lost: the stack retired the transport itself
                LoseSipStream(stream.Transport, tell: false);
                return;
            }
        }
    }

    // A failed write loses the connection.
    private void WriteSipStream(uint transport, byte[] payload)
    {
        SipStream? stream;
        lock (_streamLock)
        {
            _sipStreams.TryGetValue(transport, out stream);
        }
        if (stream is null)
        {
            return;
        }
        try
        {
            lock (stream.WriteLock)
            {
                stream.Stream.Write(payload, 0, payload.Length);
                stream.Stream.Flush();
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException)
        {
            if (!RefusedTheCertificate(stream, ex))
            {
                LoseSipStream(transport, tell: true);
            }
        }
    }

    // A connection the server closed over the client certificate (TLS 1.3
    // sends that verdict after the handshake) is reported with the reason,
    // rather than as an orderly close. Whether it was.
    private bool RefusedTheCertificate(SipStream stream, Exception ex)
    {
        if (stream.Use?.Explain(ex) is not { } refused)
        {
            return false;
        }
        LoseSipStream(stream.Transport, tell: false);
        if (!_closed.IsSet)
        {
            SayNoStream(stream.Transport, refused.Error, $"to {stream.Destination} {Verdict(refused.Error)}: {refused.Message}",
                SipralTransport.Tls, refused.Tls);
        }
        return true;
    }

    private void LoseSipStream(uint transport, bool tell)
    {
        SipStream? stream;
        lock (_streamLock)
        {
            if (!_sipStreams.Remove(transport, out stream))
            {
                return;
            }
        }
        lock (stream.WriteLock)
        {
            stream.Stream.Dispose();
            stream.Client.Dispose();
        }
        if (!tell || _closed.IsSet)
        {
            return;
        }
        try
        {
            SipralErrors.Call(() => NativeMethods.sipral_stack_stream_closed(Handle, transport, NowMs),
                "sipral_stack_stream_closed");
        }
        catch (Exception ex) when (ex is SipralException or ObjectDisposedException)
        {
            // the stack is going away
        }
    }

    // what: the rest of a sentence starting with "TCP" or "TLS", for the
    // event's detail.
    private void SayNoStream(uint transport, SipralTransportError error, string what,
        SipralTransport over = SipralTransport.Tcp, SipralTlsFailure tls = SipralTlsFailure.None)
    {
        var detail = Encoding.UTF8.GetBytes(Sentence((over == SipralTransport.Tls ? "TLS " : "TCP ") + what));
        var pinned = GCHandle.Alloc(detail, GCHandleType.Pinned);
        try
        {
            var failure = SipralTransportFailure.Sized();
            failure.Transport = transport;
            failure.Error = (uint)error;
            failure.Tls = (uint)tls;
            failure.Detail = pinned.AddrOfPinnedObject();
            failure.DetailLen = (nuint)detail.Length;
            SipralErrors.Call(() => NativeMethods.sipral_stack_transport_failed_with(Handle, in failure, NowMs),
                "sipral_stack_transport_failed_with");
        }
        catch (Exception ex) when (ex is SipralException or ObjectDisposedException)
        {
            // nothing was waiting any more, or the stack is going away
        }
        finally
        {
            pinned.Free();
        }
    }

    private static string Verdict(SipralTransportError error) => error switch
    {
        SipralTransportError.ConnectionRefused => "refused",
        SipralTransportError.TimedOut => "timed out",
        SipralTransportError.Unreachable => "unreachable",
        SipralTransportError.ConnectionReset => "reset",
        SipralTransportError.Closed => "closed",
        _ => "failed",
    };

    private void CloseSipStreams()
    {
        List<uint> open;
        lock (_streamLock)
        {
            open = _sipStreams.Keys.ToList();
        }
        foreach (var transport in open)
        {
            LoseSipStream(transport, tell: false);
        }
    }
}

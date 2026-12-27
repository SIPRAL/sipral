// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using Sipral.Interop;
using static Sipral.Interop.NativeText;

namespace Sipral;

/// <summary>What a call offers or answers with for its video
/// (<c>sipral_video_config_t</c>).</summary>
public sealed record SipralVideoOptions
{
    /// <summary><c>H264</c> and <c>VP8</c>, most preferred first, comma
    /// separated; null for both in that order.</summary>
    public string? Codecs { get; init; }

    /// <summary>The H.264 <c>profile-level-id</c> this end decodes, as a
    /// number; zero for constrained baseline at level 3.1
    /// (<c>0x42e01f</c>).</summary>
    public uint H264ProfileLevelId { get; init; }

    /// <summary>How the application's H.264 encoder writes a frame.</summary>
    public SipralH264Input H264Input { get; init; } = SipralH264Input.AnnexB;

    /// <summary><see cref="SipralDirection.RecvOnly"/> shows the far end's
    /// picture with this end's camera off.</summary>
    public SipralDirection Direction { get; init; } = SipralDirection.SendRecv;

    /// <summary>Where the video socket is bound; null for the host of the
    /// call's audio.</summary>
    public string? Host { get; init; }

    /// <summary>Its port, with the one after it for RTCP; zero to have one
    /// picked.</summary>
    public int Port { get; init; }

    // Runs `use` with the native form, the texts pinned meanwhile.
    internal void With(string address, ConfigUse use)
    {
        var addressBytes = System.Text.Encoding.UTF8.GetBytes(address);
        var codecs = Codecs is null ? null : System.Text.Encoding.UTF8.GetBytes(Codecs);
        using var addressPin = new PinnedBytes(addressBytes);
        using var codecsPin = new PinnedBytes(codecs);
        var config = SipralVideoConfig.Sized();
        config.Address = addressPin.Pointer;
        config.AddressLen = (nuint)addressBytes.Length;
        config.Codecs = codecsPin.Pointer;
        config.CodecsLen = (nuint)(codecs?.Length ?? 0);
        config.H264ProfileLevelId = H264ProfileLevelId;
        config.H264Input = (uint)H264Input;
        config.Direction = (uint)Direction;
        use(config);
    }

    internal delegate void ConfigUse(SipralVideoConfig config);
}

/// <summary>What became of a call's video (<see cref="Call.VideoChanged"/>).
/// <see cref="SipralVideoChange.Started"/>: <see cref="Call.Video"/> is there
/// to use. <see cref="SipralVideoChange.Refused"/>: the far end may still
/// take it later, unless <see cref="Call.RemoveVideo"/> takes it back.
/// <see cref="SipralVideoChange.Offered"/>: <see cref="Call.AddVideo"/> takes
/// what the far end added. <see cref="SipralVideoChange.Failed"/> with
/// <see cref="SipralMediaFault.Ice"/> that leaves <see cref="Call.Video"/> in
/// place is a lost path, which <see cref="Call.RestartIce"/> looks for again;
/// after any other the video is over.</summary>
public sealed record SipralVideoNotice(SipralVideoChange Change, SipralMediaFault Fault = SipralMediaFault.None);

/// <summary>A copy of <c>sipral_video_info_t</c>. <see cref="Sending"/>:
/// whether frames are taken, which waits for the video's keys (DTLS) and its
/// path (ICE); <see cref="CallVideo.KeyframeWanted"/> says when.
/// <see cref="H264SendLevel"/>: the highest <c>level_idc</c> to encode at.
/// The VP8 limits are zero when the far end said none.</summary>
public sealed record SipralVideoSnapshot(
    SipralVideoCodec Codec,
    SipralDirection Direction,
    bool Sending,
    bool Encrypted,
    uint H264ProfileLevelId,
    uint H264SendLevel,
    uint Vp8MaxFrameRate,
    uint Vp8MaxMacroblocks,
    TimeSpan? RoundTrip);

/// <summary>A copy of <c>sipral_video_stats_t</c>: what a video counted since
/// it started. <see cref="FarLost"/>: packets of this end's the far end
/// counted lost, null before its first report.</summary>
public sealed record SipralVideoStatistics(
    ulong PacketsSent,
    ulong BytesSent,
    ulong FramesSent,
    ulong KeyframesSent,
    ulong KeyframesRequested,
    ulong PacketsReceived,
    ulong PacketsLost,
    ulong FramesReceived,
    ulong FramesDropped,
    ulong KeyframesNeeded,
    TimeSpan Jitter,
    uint? FarLost);

/// <summary>One encoded frame from the far end. H.264 comes as Annex
/// B.</summary>
/// <param name="Data">The frame.</param>
/// <param name="Codec">What it is encoded in, which may change from one frame
/// to the next where the ends agreed several.</param>
/// <param name="Keyframe">Whether it decodes on its own.</param>
/// <param name="AfterLoss">Whether something was lost since the last frame
/// handed over.</param>
/// <param name="Timestamp">Its RTP timestamp, on the 90 kHz clock.</param>
/// <param name="ArrivedMs">When its last packet arrived, on
/// <see cref="SipralStack.NowMs"/>'s clock.</param>
/// <param name="ShowAtMs">When to show it for the picture to match the sound,
/// on the same clock: <paramref name="ArrivedMs"/> or later. Keep it encoded
/// until shortly before.</param>
public sealed record SipralVideoPicture(
    byte[] Data,
    SipralVideoCodec Codec,
    bool Keyframe,
    bool AfterLoss,
    uint Timestamp,
    ulong ArrivedMs,
    ulong ShowAtMs);

/// <summary>What became of a frame given to
/// <see cref="CallVideo.SendFrame"/>.</summary>
public enum SipralVideoSent
{
    /// <summary>On its way, paced.</summary>
    Queued,

    /// <summary>Dropped: more waits already than leaves at the encoder's bit
    /// rate. The frames that depend on it are of no use, so
    /// <see cref="CallVideo.KeyframeWanted"/> follows.</summary>
    TooFast,

    /// <summary>Dropped: the call is held, its direction does not send, it
    /// has no keys or no path yet, or the video is over.</summary>
    NotSending,
}

/// <summary>A call's video socket and, on the port after it, the one RTCP uses
/// unless the ends agree to share a port.</summary>
internal sealed class VideoSockets
{
    // How long a socket with no room is waited for: one datagram lost freezes
    // the picture until the next keyframe.
    private const int RoomMicroseconds = 20_000;

    public VideoSockets(Socket rtp, Socket rtcp)
    {
        Rtp = rtp;
        Rtcp = rtcp;
        var local = (IPEndPoint)rtp.LocalEndPoint!;
        Address = SipralStack.FormatAddress(local);
        Port = local.Port;
        // an address of this machine's own to wake the reader at
        _self = new IPEndPoint(local.Address.Equals(IPAddress.Any) ? IPAddress.Loopback : local.Address, local.Port);
    }

    private readonly IPEndPoint _self;

    public Socket Rtp { get; }

    public Socket Rtcp { get; }

    /// <summary><c>host:port</c> of the first, the name the stack knows it
    /// by.</summary>
    public string Address { get; }

    public int Port { get; }

    /// <summary>The video that reads them, once there is one.</summary>
    public volatile CallVideo? Running;

    public bool Hold(uint port) => port == Port || port == Port + 1;

    /// <summary>Send from the one at <paramref name="from"/>; best effort,
    /// like every media datagram.</summary>
    public void Send(uint from, ReadOnlySpan<byte> payload, IPEndPoint to)
    {
        var socket = from == Port ? Rtp : Rtcp;
        try
        {
            socket.SendTo(payload, SocketFlags.None, to);
        }
        catch (SocketException full) when (full.SocketErrorCode is SocketError.WouldBlock or SocketError.NoBufferSpaceAvailable)
        {
            try
            {
                if (socket.Poll(RoomMicroseconds, SelectMode.SelectWrite))
                {
                    socket.SendTo(payload, SocketFlags.None, to);
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
            }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
        }
    }

    /// <summary>End the reader's wait, with an empty datagram to the first
    /// from itself.</summary>
    public void Wake()
    {
        try
        {
            Rtp.SendTo(ReadOnlySpan<byte>.Empty, SocketFlags.None, _self);
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
        }
    }

    public void Close()
    {
        Rtp.Dispose();
        Rtcp.Dispose();
    }
}

/// <summary>
/// One call's running video, on a thread of its own that carries its datagrams
/// without the stack's lock or the audio's. Obtained from
/// <see cref="Call.Video"/> once <see cref="SipralVideoChange.Started"/> was
/// said, until it ends; one that starts again is another object.
///
/// The camera, the codec and the screen are the application's: encoded frames
/// go in through <see cref="SendFrame"/> and come out of
/// <see cref="FrameReceived"/>. The events are raised on the video's thread,
/// one at a time and in order: a handler that takes long holds up the pictures
/// both ways.
/// </summary>
public sealed class CallVideo : IDisposable
{
    private const int PacketBytes = 1500;
    private const int DatagramBytes = 2048;
    private const int AddressBytes = 128;
    private const int FirstFrameBytes = 64 * 1024;

    // The longest the thread waits with nothing due: a datagram, a frame or
    // Dispose ends the wait sooner.
    private const ulong IdleMs = 200;

    private readonly SipralStack _stack;
    private readonly VideoSafeHandle _handle = new();
    private readonly Thread _thread;
    private volatile VideoSockets _sockets;
    // The sockets a network change brought, for the thread to take up, and
    // what to do once it has let the others go.
    private Move? _moved;
    private volatile bool _closed;
    private int _disposed;
    private volatile SipralVideoStatistics? _counted;

    private EventHandler<SipralVideoPicture>? _frameReceived;
    private EventHandler? _keyframeWanted;
    private EventHandler<uint>? _bitRateChanged;

    // The thread's own, down to the constructor: what arrived with nobody to
    // take it is said once there is.
    private bool _frameMissed;
    private bool _keyframeOwed;
    private uint _rateOwed;
    private readonly byte[] _datagram = new byte[DatagramBytes];
    private readonly byte[] _packet = GC.AllocateArray<byte>(PacketBytes, pinned: true);
    private readonly byte[] _destination = GC.AllocateArray<byte>(AddressBytes, pinned: true);
    private byte[] _frame = GC.AllocateArray<byte>(FirstFrameBytes, pinned: true);
    // Where packets went and datagrams came from last, nearly always the
    // same again.
    private string _sentTo = string.Empty;
    private IPEndPoint _sentToEndPoint = new(IPAddress.Any, 0);
    private IPEndPoint? _cameFrom;
    private sbyte[] _cameFromText = Array.Empty<sbyte>();

    private sealed record Move(VideoSockets To, Action Left);

    internal CallVideo(SipralStack stack, ulong callHandle, VideoSockets sockets)
    {
        _stack = stack;
        _sockets = sockets;
        ulong video = 0;
        SipralErrors.Call(() => NativeMethods.sipral_call_video(stack.Handle, callHandle, out video), "sipral_call_video");
        _handle.SetValue(video);
        _thread = new Thread(Run) { IsBackground = true, Name = "sipral-video" };
        _thread.Start();
    }

    internal ulong Handle => _handle.Value;

    /// <summary>The video socket as <c>host:port</c>.</summary>
    public string LocalAddress => _sockets.Address;

    /// <summary>A frame for the decoder. Those that come with nobody
    /// subscribed are dropped, and a keyframe is asked for once somebody
    /// is.</summary>
    public event EventHandler<SipralVideoPicture>? FrameReceived
    {
        add
        {
            _frameReceived += value;
            Wake();
        }
        remove => _frameReceived -= value;
    }

    /// <summary>The far end needs a keyframe: the encoder's next frame should
    /// be one. Said when frames can go too: once the video starts and has the
    /// keys and the path its call asks for, when a lost path is found again,
    /// and after <see cref="SipralVideoSent.TooFast"/>.</summary>
    public event EventHandler? KeyframeWanted
    {
        add
        {
            _keyframeWanted += value;
            Wake();
        }
        remove => _keyframeWanted -= value;
    }

    /// <summary>The encoder is to aim for this many bits a second from now
    /// on: said once <see cref="AdaptBitRate"/> was called, then whenever it
    /// moves.</summary>
    public event EventHandler<uint>? BitRateChanged
    {
        add
        {
            _bitRateChanged += value;
            Wake();
        }
        remove => _bitRateChanged -= value;
    }

    /// <summary><c>sipral_video_info</c>, read fresh.</summary>
    public SipralVideoSnapshot Info()
    {
        var info = SipralVideoInfo.Sized();
        SipralErrors.Check(NativeMethods.sipral_video_info(Handle, ref info), "sipral_video_info");
        return new SipralVideoSnapshot(
            (SipralVideoCodec)info.Codec, (SipralDirection)info.Direction, info.Sending != 0, info.Encrypted != 0,
            info.H264ProfileLevelId, info.H264SendLevel, info.Vp8MaxFrameRate, info.Vp8MaxMacroblocks,
            info.HasRoundTrip != 0 ? TimeSpan.FromMicroseconds(info.RoundTripUs) : null);
    }

    /// <summary><c>sipral_video_statistics</c>; once the video is over, what
    /// it had counted by then.</summary>
    public SipralVideoStatistics Statistics() => _counted ?? Count();

    private SipralVideoStatistics Count()
    {
        var stats = SipralVideoStats.Sized();
        SipralErrors.Check(NativeMethods.sipral_video_statistics(Handle, ref stats), "sipral_video_statistics");
        return new SipralVideoStatistics(
            stats.PacketsSent, stats.BytesSent, stats.FramesSent, stats.KeyframesSent, stats.KeyframesRequested,
            stats.PacketsReceived, stats.PacketsLost, stats.FramesReceived, stats.FramesDropped, stats.KeyframesNeeded,
            TimeSpan.FromMicroseconds(stats.JitterUs), stats.HasFarLost != 0 ? stats.FarLost : null);
    }

    /// <summary>The H.264 parameter sets out of the far end's description, as
    /// Annex B, for a decoder that wants them before the first keyframe;
    /// empty when it gave none.</summary>
    public byte[] ParameterSets()
    {
        var buffer = new byte[512];
        var status = NativeMethods.sipral_video_parameter_sets(Handle, buffer, (nuint)buffer.Length, out var needed);
        if (status == SipralStatus.BufferTooSmall)
        {
            buffer = new byte[(int)needed];
            status = NativeMethods.sipral_video_parameter_sets(Handle, buffer, (nuint)buffer.Length, out needed);
        }
        SipralErrors.Check(status, "sipral_video_parameter_sets");
        return buffer[..(int)needed];
    }

    /// <summary>
    /// <c>sipral_video_send_frame</c>: one encoded frame, captured at
    /// <paramref name="capturedMs"/> on <see cref="SipralStack.NowMs"/>'s
    /// clock, or now. Any thread, one frame at a time.
    ///
    /// The first H.264 keyframe carries its parameter sets, and any keyframe
    /// they changed at: one without any before it throws with
    /// <see cref="SipralStatus.InvalidArgument"/>.
    /// </summary>
    public SipralVideoSent SendFrame(byte[] frame, ulong? capturedMs = null)
    {
        var status = NativeMethods.sipral_video_send_frame(
            Handle, frame, (nuint)frame.Length, capturedMs ?? _stack.NowMs, out _);
        switch (status)
        {
            case SipralStatus.WrongState or SipralStatus.StaleHandle:
                return SipralVideoSent.NotSending;
            case SipralStatus.Exhausted:
                Wake();
                return SipralVideoSent.TooFast;
            default:
                SipralErrors.Check(status, "sipral_video_send_frame");
                Wake();
                return SipralVideoSent.Queued;
        }
    }

    /// <summary><c>sipral_video_adapt_bit_rate</c>: have the far end's
    /// reports settle the encoder's bit rate, up to
    /// <paramref name="most"/> bits a second. <see cref="BitRateChanged"/>
    /// says what to aim for, 300 kbit/s to begin with.</summary>
    public void AdaptBitRate(uint most)
    {
        SipralErrors.Check(NativeMethods.sipral_video_adapt_bit_rate(Handle, most, _stack.NowMs), "sipral_video_adapt_bit_rate");
        Wake();
    }

    /// <summary><c>sipral_video_set_bit_rate</c>: what an encoder that does
    /// not follow <see cref="AdaptBitRate"/> is set to, so that its frames
    /// are paced to match.</summary>
    public void SetBitRate(uint bitsPerSecond)
    {
        SipralErrors.Check(
            NativeMethods.sipral_video_set_bit_rate(Handle, bitsPerSecond, _stack.NowMs), "sipral_video_set_bit_rate");
    }

    /// <summary><c>sipral_video_request_keyframe</c>: ask the far end for a
    /// keyframe, after a decoder failed or was made anew.</summary>
    public void RequestKeyframe()
    {
        SipralErrors.Check(NativeMethods.sipral_video_request_keyframe(Handle, _stack.NowMs), "sipral_video_request_keyframe");
        Wake();
    }

    // Have the thread look at once: something changed that no datagram of the
    // video's says.
    internal void Wake() => _sockets.Wake();

    // Carry the video on `fresh` from now on, and run `left` once nothing here
    // reads the sockets before.
    internal void MoveTo(VideoSockets fresh, Action left)
    {
        var before = Interlocked.Exchange(ref _moved, null);
        Interlocked.Exchange(ref _moved, new Move(fresh, () =>
        {
            before?.Left();
            left();
        }));
        Wake();
        if (_closed)
        {
            Interlocked.Exchange(ref _moved, null)?.Left();
        }
    }

    /// <summary>Stops the thread and releases the handle, once. The call does
    /// it when the video ends. Its sockets are the call's, which still has a
    /// goodbye to send from them.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }
        _closed = true;
        Wake();
        if (Thread.CurrentThread != _thread)
        {
            _thread.Join(TimeSpan.FromSeconds(5));
        }
        try
        {
            _counted = Count();
        }
        catch (SipralException)
        {
            // the stack is gone, and its numbers with it
        }
        _handle.Dispose();
        Interlocked.Exchange(ref _moved, null)?.Left();
    }

    private void Run()
    {
        _sockets.Running = this;
        var readable = new List<Socket>(2);
        while (!_closed)
        {
            if (Interlocked.Exchange(ref _moved, null) is { } move)
            {
                _sockets = move.To;
                _sockets.Running = this;
                move.Left();
            }
            Receive(_sockets.Rtp);
            Receive(_sockets.Rtcp);
            if (!News() || !Transmit(_sockets, out var waitMs))
            {
                return;
            }
            if (waitMs == 0 || Volatile.Read(ref _moved) is not null)
            {
                continue;
            }
            readable.Clear();
            readable.Add(_sockets.Rtp);
            readable.Add(_sockets.Rtcp);
            try
            {
                Socket.Select(readable, null, null, (int)waitMs * 1000);
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                // closed with the call while this was reading
                Thread.Sleep(1);
            }
        }
    }

    private void Receive(Socket socket)
    {
        while (true)
        {
            EndPoint from = new IPEndPoint(IPAddress.Any, 0);
            int count;
            try
            {
                if (!socket.Poll(0, SelectMode.SelectRead))
                {
                    return;
                }
                count = socket.ReceiveFrom(_datagram, ref from);
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                return;
            }
            if (count == 0)
            {
                continue; // Wake
            }
            if (!from.Equals(_cameFrom))
            {
                _cameFrom = (IPEndPoint)from;
                _cameFromText = ToSBytes(SipralStack.FormatAddress(_cameFrom));
            }
            // refused or over: one datagram's worth, and Transmit finds out
            NativeMethods.sipral_video_receive(
                Handle, _datagram, (nuint)count, _cameFromText, (nuint)_cameFromText.Length, _stack.NowMs, out _);
        }
    }

    // Hand over what arrived; false once the video is over.
    private bool News()
    {
        if (_rateOwed != 0 && _bitRateChanged is not null)
        {
            AimFor(_rateOwed);
        }
        if (_keyframeOwed && _keyframeWanted is not null)
        {
            WantKeyframe();
        }
        if (_frameMissed && _frameReceived is not null)
        {
            _frameMissed = false;
            NativeMethods.sipral_video_request_keyframe(Handle, _stack.NowMs);
        }
        while (true)
        {
            var frame = SipralVideoFrame.Sized();
            frame.Data = Marshal.UnsafeAddrOfPinnedArrayElement(_frame, 0);
            frame.Capacity = (nuint)_frame.Length;
            var status = NativeMethods.sipral_video_next(Handle, ref frame);
            if (status == SipralStatus.BufferTooSmall)
            {
                _frame = GC.AllocateArray<byte>((int)frame.Len * 3 / 2, pinned: true);
                continue;
            }
            if (status != SipralStatus.Ok)
            {
                return false;
            }
            switch ((SipralVideoNews)frame.Kind)
            {
                case SipralVideoNews.None:
                    return true;
                case SipralVideoNews.Frame when _frameReceived is { } handler:
                    var picture = new SipralVideoPicture(
                        _frame[..(int)frame.Len], (SipralVideoCodec)frame.Codec, frame.Keyframe != 0,
                        frame.AfterLoss != 0, frame.Timestamp, frame.ArrivedMs, frame.ShowAtMs);
                    Raise(nameof(FrameReceived), () => handler(this, picture));
                    break;
                case SipralVideoNews.Frame:
                    _frameMissed = true;
                    break;
                case SipralVideoNews.KeyframeRequested:
                    WantKeyframe();
                    break;
                case SipralVideoNews.BitRate:
                    AimFor(frame.BitRate);
                    break;
            }
        }
    }

    private void WantKeyframe()
    {
        var handler = _keyframeWanted;
        _keyframeOwed = handler is null;
        if (handler is not null)
        {
            Raise(nameof(KeyframeWanted), () => handler(this, EventArgs.Empty));
        }
    }

    private void AimFor(uint bitsPerSecond)
    {
        var handler = _bitRateChanged;
        _rateOwed = handler is null ? bitsPerSecond : 0;
        if (handler is not null)
        {
            Raise(nameof(BitRateChanged), () => handler(this, bitsPerSecond));
        }
    }

    // An unhandled exception on any thread ends the process.
    private static void Raise(string name, Action handler)
    {
        try
        {
            handler();
        }
        catch (Exception ex)
        {
            Trace.TraceError($"Sipral: CallVideo.{name} handler threw: {ex}");
        }
    }

    // Send what is due; how long until more may be, zero with news to read
    // first. False once the video is over. `poll_stack` asks for nothing more:
    // the stack's thread polls within 50 ms as it is.
    private bool Transmit(VideoSockets sockets, out ulong waitMs)
    {
        waitMs = IdleMs;
        while (true)
        {
            var packet = SipralVideoPacket.Sized();
            packet.Data = Marshal.UnsafeAddrOfPinnedArrayElement(_packet, 0);
            packet.Capacity = PacketBytes;
            packet.Destination = Marshal.UnsafeAddrOfPinnedArrayElement(_destination, 0);
            packet.DestinationCapacity = AddressBytes;
            if (NativeMethods.sipral_video_poll_transmit(Handle, _stack.NowMs, ref packet) != SipralStatus.Ok)
            {
                return false;
            }
            if (packet.Len == 0)
            {
                waitMs = packet.HasNews != 0 ? 0
                    : packet.HasDeadline != 0 ? Math.Clamp(packet.NextPollInMs, 1, IdleMs)
                    : IdleMs;
                return true;
            }
            // the stack knows of a move before this thread does
            var own = sockets.Hold(packet.FromPort) ? sockets : _stack.VideoAt(packet.FromPort);
            if (own is null)
            {
                continue;
            }
            var payload = _packet.AsSpan(0, (int)packet.Len);
            if (SipralStack.OverStream(packet.Protocol))
            {
                _stack.WriteTurn(own.Address, payload.ToArray());
                continue;
            }
            own.Send(packet.FromPort, payload, EndPointOf(packet));
        }
    }

    private IPEndPoint EndPointOf(in SipralVideoPacket packet)
    {
        var text = Marshal.PtrToStringUTF8(packet.Destination, (int)packet.DestinationLen);
        if (text != _sentTo)
        {
            var (host, port) = SipralStack.ParseAddress(text);
            _sentToEndPoint = new IPEndPoint(IPAddress.Parse(host), port);
            _sentTo = text;
        }
        return _sentToEndPoint;
    }
}

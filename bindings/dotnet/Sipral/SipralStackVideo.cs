// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

namespace Sipral;

public sealed partial class SipralStack
{
    // Every video's sockets still open, by the first one's address.
    private readonly ConcurrentDictionary<string, VideoSockets> _videoPlaces = new();

    // Those of videos that are over, until their goodbyes are out.
    private readonly ConcurrentQueue<VideoSockets> _leavingVideo = new();

    // The poll thread's own: what it took out of _leavingVideo before a poll.
    private readonly List<VideoSockets> _videoOver = new();

    // Rounds the poll thread has finished, and connections being made whose
    // end the stack was not told of.
    private long _rounds;
    private int _streamsUnsettled;

    internal int OpenVideoSockets => _videoPlaces.Count;

    /// <summary><c>sipral_call_offers_video</c>: whether an
    /// <see cref="SipralEventKind.IncomingCall"/> offers video, before it is
    /// answered.</summary>
    public bool OffersVideo(SipralEventArgs args) => FarEndOffersVideo(args.Call);

    internal bool FarEndOffersVideo(ulong call)
    {
        uint offers = 0;
        SipralErrors.Call(() => NativeMethods.sipral_call_offers_video(Handle, call, out offers), "sipral_call_offers_video");
        return offers != 0;
    }

    // A pair of sockets for a call's video, RTCP on the odd port after the
    // even one (RFC 3550 section 11).
    internal VideoSockets OpenVideo(string host, int port)
    {
        SocketException? failure = null;
        for (var attempt = 0; attempt < (port == 0 ? 64 : 1); attempt++)
        {
            var rtp = OpenMediaSocket(host, port);
            var local = (IPEndPoint)rtp.LocalEndPoint!;
            if (port == 0 && local.Port % 2 != 0)
            {
                CloseSocket(rtp);
                continue;
            }
            var rtcp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { Blocking = false };
            try
            {
                rtcp.Bind(new IPEndPoint(local.Address, local.Port + 1));
            }
            catch (SocketException taken)
            {
                failure = taken;
                rtcp.Dispose();
                CloseSocket(rtp);
                continue;
            }
            var pair = new VideoSockets(rtp, rtcp);
            _videoPlaces[pair.Address] = pair;
            return pair;
        }
        throw failure ?? new SocketException((int)SocketError.AddressAlreadyInUse);
    }

    // The sockets one of which is at `port`: what a packet the stack named
    // leaves from.
    internal VideoSockets? VideoAt(uint port) => _videoPlaces.Values.FirstOrDefault(pair => pair.Hold(port));

    // Close sockets no call was described with, and give their relay back.
    internal void GiveBackVideo(VideoSockets sockets)
    {
        _videoPlaces.TryRemove(sockets.Address, out _);
        sockets.Rtcp.Dispose();
        ForgetMediaSocket(sockets.Address);
        CloseMediaSocket(sockets.Rtp, sockets.Address);
    }

    // For the sockets a video moved from, which nothing reads any more: what
    // gives their relay back leaves from them.
    internal void LeaveVideo(VideoSockets sockets)
    {
        _videoPlaces.TryRemove(sockets.Address, out _);
        sockets.Rtcp.Dispose();
        LeaveMediaSocket(sockets.Rtp, sockets.Address);
        CloseMediaSocket(sockets.Rtp, sockets.Address);
    }

    // Close the sockets of a video that is over, once what it still owes has
    // left from them: its goodbye, and with TURN the request that gives its
    // relay back.
    internal void CloseVideo(VideoSockets sockets) => _leavingVideo.Enqueue(sockets);

    private void NoteVideoOver()
    {
        while (_leavingVideo.TryDequeue(out var sockets))
        {
            _videoOver.Add(sockets);
        }
    }

    // After every poll: what became of each call's video, the goodbyes of
    // those that ended, and then their sockets.
    private void ActOnVideo()
    {
        while (true)
        {
            var said = SipralVideoEvent.Sized();
            var status = NativeMethods.sipral_stack_poll_video_event(Handle, ref said);
            if (status == SipralStatus.Busy)
            {
                Thread.Sleep(1);
                continue;
            }
            if (status != SipralStatus.Ok || said.Change == (uint)SipralVideoChange.None)
            {
                break;
            }
            CallFor(said.Call)?.DeliverVideo((SipralVideoChange)said.Change, (SipralMediaFault)said.Fault);
        }
        DrainVideoFarewells();
        foreach (var sockets in _videoOver)
        {
            _videoPlaces.TryRemove(sockets.Address, out _);
            sockets.Rtcp.Dispose();
            CloseMediaSocket(sockets.Rtp, sockets.Address);
        }
        _videoOver.Clear();
        foreach (var call in _calls.Values)
        {
            call.SettleVideo();
        }
    }

    private void DrainVideoFarewells()
    {
        while (true)
        {
            var packet = SipralVideoPacket.Sized();
            packet.Data = _farewellData;
            packet.Capacity = TransmitBytes;
            packet.Destination = _farewellDestination;
            packet.DestinationCapacity = AddressBytes;
            var status = NativeMethods.sipral_stack_poll_video_farewell(Handle, out _, ref packet);
            if (status == SipralStatus.Busy)
            {
                Thread.Sleep(1);
                continue;
            }
            if (status != SipralStatus.Ok || packet.Len == 0)
            {
                return;
            }
            if (VideoAt(packet.FromPort) is not { } sockets)
            {
                continue;
            }
            var payload = new byte[(int)packet.Len];
            Marshal.Copy(_farewellData, payload, 0, payload.Length);
            if (OverStream(packet.Protocol))
            {
                WriteTurn(sockets.Address, payload);
                continue;
            }
            var (host, port) = ParseAddress(Marshal.PtrToStringUTF8(_farewellDestination, (int)packet.DestinationLen));
            sockets.Send(packet.FromPort, payload, new IPEndPoint(IPAddress.Parse(host), port));
        }
    }

    private void CloseVideoSockets()
    {
        foreach (var sockets in _videoPlaces.Values)
        {
            sockets.Close();
        }
        _videoPlaces.Clear();
    }

    // Runs `ask`, and once more when its request was too large for a datagram:
    // the stack refuses it with nothing sent and asks for a connection, so it
    // is asked again once that is open or known not to be. ICE with video
    // comes to that: two streams with their candidates seldom fit.
    internal void Asking(Func<SipralStatus> ask, string where)
    {
        try
        {
            SipralErrors.Call(ask, where);
            return;
        }
        catch (SipralException refused) when (refused.Status == SipralStatus.NotSent && !Streamed && !OnPollThread)
        {
        }
        // the round under way may have read its events already
        var heard = Interlocked.Read(ref _rounds) + 2;
        var until = Environment.TickCount64 + (long)SignallingPatience.TotalMilliseconds + 1000;
        while (!_closed.IsSet && Environment.TickCount64 < until
            && (Interlocked.Read(ref _rounds) < heard || Volatile.Read(ref _streamsUnsettled) > 0))
        {
            _closed.Wait(5);
        }
        SipralErrors.Call(ask, where);
    }
}

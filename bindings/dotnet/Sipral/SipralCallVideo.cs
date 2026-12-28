// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Channels;
using static Sipral.Interop.NativeText;

namespace Sipral;

public sealed partial class Call
{
    private readonly Channel<SipralVideoNotice> _videoNotices =
        Channel.CreateUnbounded<SipralVideoNotice>(new UnboundedChannelOptions { SingleWriter = true });

    // Guarded by _mediaLock: the sockets video was given for this call,
    // whether or not it runs, since a far end that refused it may still add it.
    private VideoSockets? _videoSockets;
    private volatile CallVideo? _video;

    // What RingCallWithMedia described, which the answer keeps.
    private SipralVideoOptions? _rungVideo;

    // The poll thread's own: the sockets of a video that ended, until it is
    // known whether it started again on them.
    private VideoSockets? _videoOver;

    /// <summary>The running video, set before
    /// <see cref="SipralVideoChange.Started"/> is told and null once it
    /// ended.</summary>
    public CallVideo? Video => _video;

    /// <summary>What becomes of this call's video, in order.</summary>
    public IAsyncEnumerable<SipralVideoNotice> VideoChanges => _videoNotices.Reader.ReadAllAsync();

    /// <summary>Raised on the poll thread with everything
    /// <see cref="VideoChanges"/> carries.</summary>
    public event EventHandler<SipralVideoNotice>? VideoChanged;

    /// <summary><c>sipral_call_offers_video</c>: whether the far end's last
    /// description has video.</summary>
    public bool OffersVideo => _stack.FarEndOffersVideo(Handle);

    /// <summary>
    /// <c>sipral_call_add_video</c>: offer video in a running call that has
    /// none, or take what the far end added
    /// (<see cref="SipralVideoChange.Offered"/>), with a re-INVITE;
    /// <see cref="VideoChanged"/> says what came of it.
    /// <see cref="SipralStatus.WrongState"/> for a call that has video, or
    /// with another change still unanswered. Behind a STUN server this blocks
    /// like <see cref="SipralStack.PlaceCall"/>.
    /// </summary>
    public void AddVideo(SipralVideoOptions? options = null)
    {
        options ??= new SipralVideoOptions();
        var fresh = _stack.OpenVideo(options.Host ?? SipralStack.ParseAddress(_mediaAddress).Host, options.Port);
        VideoSockets? before = null;
        try
        {
            if (!_stack.OnPollThread)
            {
                _stack.MapMediaSocket(fresh.Rtp, fresh.Address);
            }
            // in place first: the far end's answer may start the video before
            // this returns
            before = ExchangeVideoSockets(fresh);
            options.With(fresh.Address, config => _stack.Asking(
                () => NativeMethods.sipral_call_add_video(_stack.Handle, Handle, config, _stack.NowMs),
                "sipral_call_add_video"));
        }
        catch
        {
            lock (_mediaLock)
            {
                if (ReferenceEquals(_videoSockets, fresh))
                {
                    _videoSockets = before;
                }
            }
            _stack.GiveBackVideo(fresh);
            throw;
        }
        if (before is not null)
        {
            _stack.CloseVideo(before);
        }
    }

    /// <summary><c>sipral_call_remove_video</c>: take the video out and leave
    /// the audio; <see cref="SipralVideoChange.Ended"/> once the far end
    /// agrees. After <see cref="SipralVideoChange.Refused"/> it takes back
    /// the offer, which stands until then, and nothing is said.</summary>
    public void RemoveVideo()
    {
        _stack.Asking(
            () => NativeMethods.sipral_call_remove_video(_stack.Handle, Handle, _stack.NowMs), "sipral_call_remove_video");
        // one that never started ends without a word
        VideoSockets? unused = null;
        lock (_mediaLock)
        {
            if (_video is null)
            {
                (unused, _videoSockets) = (_videoSockets, null);
            }
        }
        if (unused is not null)
        {
            _stack.CloseVideo(unused);
        }
    }

    /// <summary><c>sipral_call_direct_video</c>: which way pictures may flow.
    /// <see cref="SipralDirection.RecvOnly"/> turns this end's camera off and
    /// keeps the far end's picture; <see cref="SipralVideoChange.Changed"/>
    /// once the far end agrees.</summary>
    public void DirectVideo(SipralDirection direction)
    {
        _stack.Asking(
            () => NativeMethods.sipral_call_direct_video(_stack.Handle, Handle, (uint)direction, _stack.NowMs),
            "sipral_call_direct_video");
    }

    internal VideoSockets? ExchangeVideoSockets(VideoSockets? fresh)
    {
        lock (_mediaLock)
        {
            var before = _videoSockets;
            _videoSockets = fresh;
            return before;
        }
    }

    internal void RungWith(SipralVideoOptions options) => _rungVideo = options;

    // Runs `answer` with the call's config and the video's: `options`, or
    // what the call rang with.
    private bool AnswerWithVideo(SipralVideoOptions? options, Action<SipralVideoConfig> answer)
    {
        VideoSockets? sockets;
        lock (_mediaLock)
        {
            sockets = _videoSockets;
        }
        if (sockets is null || (_rungVideo ?? options) is not { } video)
        {
            return false;
        }
        video.With(sockets.Address, config => answer(config));
        return true;
    }

    // On the poll thread, after the poll. Video is right before a reader sees
    // the notice.
    internal void DeliverVideo(SipralVideoChange change, SipralMediaFault fault)
    {
        switch (change)
        {
            case SipralVideoChange.Started:
                EndVideo();
                StartVideo();
                break;
            case SipralVideoChange.Failed when fault == SipralMediaFault.Ice && _video is { } lost:
                // the video stays, for RestartIce to find it another path
                lost.Wake();
                break;
            case SipralVideoChange.Failed or SipralVideoChange.Ended:
                EndVideo();
                lock (_mediaLock)
                {
                    _videoOver = _videoSockets;
                }
                break;
            case SipralVideoChange.Changed or SipralVideoChange.PathFound:
                _video?.Wake();
                break;
            case SipralVideoChange.KeyframeRequested:
                // told by CallVideo.KeyframeWanted, like one asked for by RTCP
                _video?.Wake();
                return;
        }
        var notice = new SipralVideoNotice(change, fault);
        try
        {
            VideoChanged?.Invoke(this, notice);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceError($"Sipral: Call.VideoChanged handler threw: {ex}");
        }
        _videoNotices.Writer.TryWrite(notice);
    }

    private void StartVideo()
    {
        _videoOver = null;
        lock (_mediaLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || _videoSockets is not { } sockets)
            {
                return;
            }
            _stack.ReleaseStunSocket(sockets.Address);
            try
            {
                _video = new CallVideo(_stack, Handle, sockets);
            }
            catch (SipralException gone) when (gone.Status is SipralStatus.WrongState or SipralStatus.StaleHandle)
            {
                // over already, and the end is on its way
            }
        }
    }

    // Disposed outside the lock: its thread may be in the application's hands.
    private void EndVideo()
    {
        CallVideo? ended;
        lock (_mediaLock)
        {
            (ended, _video) = (_video, null);
        }
        ended?.Dispose();
    }

    // Everything that became of the video in this poll was told: the sockets
    // of one that ended, and did not start again with it, are not needed.
    internal void SettleVideo()
    {
        if (_videoOver is not { } over)
        {
            return;
        }
        _videoOver = null;
        lock (_mediaLock)
        {
            // AddVideo or Close may have put others in their place
            if (!ReferenceEquals(_videoSockets, over))
            {
                return;
            }
            _videoSockets = null;
        }
        _stack.CloseVideo(over);
    }

    // sipral_call_move_video; false for a call that has no video to move.
    // Under ICE the video stays where it is until the offer has gone.
    private bool TellVideoAt(VideoSockets at)
    {
        var address = ToSBytes(at.Address);
        try
        {
            SipralErrors.Call(
                () => NativeMethods.sipral_call_move_video(_stack.Handle, Handle, address, (nuint)address.Length, null!, 0),
                "sipral_call_move_video");
            return true;
        }
        catch (SipralException refused) when (refused.Status == SipralStatus.WrongState)
        {
            return false;
        }
    }

    // The video goes on from `fresh`, unless it ended or was replaced on the
    // way.
    private void MoveVideo(VideoSockets old, VideoSockets fresh)
    {
        CallVideo? running = null;
        bool moved;
        lock (_mediaLock)
        {
            moved = ReferenceEquals(_videoSockets, old);
            if (moved)
            {
                _videoSockets = fresh;
                running = _video;
            }
        }
        if (!moved)
        {
            _stack.GiveBackVideo(fresh);
            return;
        }
        if (running is null)
        {
            _stack.LeaveVideo(old);
            return;
        }
        _stack.ReleaseStunSocket(fresh.Address);
        running.MoveTo(fresh, () => _stack.LeaveVideo(old));
    }

    private void CloseVideo()
    {
        EndVideo();
        if (ExchangeVideoSockets(null) is { } sockets)
        {
            _stack.CloseVideo(sockets);
        }
        _videoNotices.Writer.TryComplete();
    }
}

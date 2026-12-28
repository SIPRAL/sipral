// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Sipral;
using Xunit;

namespace Sipral.Tests;

/// <summary>
/// Video between two stacks, and against the harness's picture echo, with
/// frames that only look like H.264: what an encoder and a decoder would
/// exchange, without either.
/// </summary>
public sealed class VideoTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    /// <summary>What an application's encoder and decoder would see of one
    /// call's video.</summary>
    private sealed class Pictures
    {
        private readonly List<SipralVideoPicture> _frames = new();
        private int _wanted;

        public Pictures(CallVideo video)
        {
            video.FrameReceived += (_, frame) =>
            {
                lock (_frames)
                {
                    _frames.Add(frame);
                }
            };
            video.KeyframeWanted += (_, _) => Interlocked.Increment(ref _wanted);
            video.BitRateChanged += (_, rate) => BitRates.Enqueue(rate);
        }

        public ConcurrentQueue<uint> BitRates { get; } = new();

        public int Wanted => Volatile.Read(ref _wanted);

        public List<SipralVideoPicture> Frames
        {
            get
            {
                lock (_frames)
                {
                    return _frames.ToList();
                }
            }
        }
    }

    /// <summary>Everything one call's video said, in order.</summary>
    private sealed class Notices
    {
        private readonly ConcurrentQueue<SipralVideoNotice> _said = new();

        public Notices(Call call) => call.VideoChanged += (_, notice) => _said.Enqueue(notice);

        public int Count(SipralVideoChange change) => _said.Count(notice => notice.Change == change);
    }

    private sealed class Pair : IDisposable
    {
        public required SipralStack Alice { get; init; }
        public required SipralStack Bob { get; init; }
        public required Call AliceCall { get; init; }
        public required Call BobCall { get; init; }
        public required Notices AliceSaid { get; init; }
        public required Notices BobSaid { get; init; }
        public required bool Offered { get; init; }

        public void Dispose()
        {
            AliceCall.Close();
            BobCall.Close();
            Alice.Dispose();
            Bob.Dispose();
        }
    }

    private static SipralStack Stack() => new(audio: SipralAudio.Application, bindHost: "127.0.0.1");

    /// <summary>A call that is up both ways, with video as each end asks for
    /// it.</summary>
    private static async Task<Pair> CallAsync(
        SipralVideoOptions? alice, SipralVideoOptions? bob, SipralStack? caller = null, SipralStack? callee = null)
    {
        var a = caller ?? Stack();
        var b = callee ?? Stack();
        var account = a.AddAccount("sip:alice@sipral.invalid", registrarAddress: b.BindAddress);
        b.AddAccount("sip:bob@sipral.invalid", registrarAddress: a.BindAddress);
        var aliceCall = a.PlaceCall(account, $"sip:bob@{b.BindAddress}", options: new SipralCallOptions { Video = alice });
        var aliceSaid = new Notices(aliceCall);
        var incoming = await FirstAsync(
            b.Events, e => e.Kind == SipralEventKind.IncomingCall, Timeout);
        var offered = b.OffersVideo(incoming);
        var bobCall = b.AnswerCall(incoming, options: new SipralCallOptions { Video = bob });
        var pair = new Pair
        {
            Alice = a, Bob = b, AliceCall = aliceCall, BobCall = bobCall,
            AliceSaid = aliceSaid, BobSaid = new Notices(bobCall), Offered = offered,
        };
        await Until(() => aliceCall.Media is not null && bobCall.Media is not null, "the call never came up");
        return pair;
    }

    private static async Task<SipralEventArgs> FirstAsync(
        IAsyncEnumerable<SipralEventArgs> source, Func<SipralEventArgs, bool> wanted, TimeSpan timeout)
    {
        using var patience = new CancellationTokenSource(timeout);
        await foreach (var args in source.WithCancellation(patience.Token))
        {
            if (wanted(args))
            {
                return args;
            }
        }
        throw new InvalidOperationException("the events ended without the one waited for");
    }

    private static async Task Until(Func<bool> done, string what)
    {
        var watch = Stopwatch.StartNew();
        while (!done())
        {
            Assert.True(watch.Elapsed < Timeout, what);
            await Task.Delay(10);
        }
    }

    private static async Task<CallVideo> Started(Call call)
    {
        await Until(() => call.Video is not null, "the video never started");
        return call.Video!;
    }

    private static byte[] Unit(byte header, int size, byte fill) =>
        [0, 0, 0, 1, header, .. Enumerable.Repeat((byte)(fill | 0x80), size)];

    private static byte[] Keyframe(int size, byte fill = 1) =>
        [0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2, .. Unit(0x65, size, fill)];

    /// <summary>A keyframe arrives on the other side as it was sent. One of
    /// 3000 bytes takes more than a packet: a source is believed after two in
    /// a row (RFC 3550 A.1).</summary>
    private static async Task Crosses(CallVideo sender, Pictures to, byte fill, int size = 3000)
    {
        var picture = Keyframe(size, fill);
        Assert.Equal(SipralVideoSent.Queued, sender.SendFrame(picture));
        await Until(() => to.Frames.Any(frame => frame.Data.SequenceEqual(picture)), $"no frame arrived: {sender.Statistics()}");
        Assert.True(to.Frames.Last(frame => frame.Data.SequenceEqual(picture)).Keyframe);
    }

    [Fact]
    public async Task PicturesCrossBothWaysAndKeyframesAreAskedFor()
    {
        using var pair = await CallAsync(new() { Codecs = "H264" }, new());
        Assert.True(pair.Offered);
        var alice = await Started(pair.AliceCall);
        var bob = await Started(pair.BobCall);
        foreach (var video in new[] { alice, bob })
        {
            var info = video.Info();
            Assert.Equal((SipralVideoCodec.H264, SipralDirection.SendRecv, true, false, 31u),
                (info.Codec, info.Direction, info.Sending, info.Encrypted, info.H264SendLevel));
            Assert.Empty(video.ParameterSets());
            video.SetBitRate(4_000_000);
        }
        var atAlice = new Pictures(alice);
        await Crosses(bob, atAlice, 2);

        // one that nobody took is made up for with a keyframe once somebody does
        Assert.Equal(SipralVideoSent.Queued, alice.SendFrame(Keyframe(3000)));
        await Until(() => bob.Statistics().FramesReceived == 1, "the first frame never came");
        var before = atAlice.Wanted;
        var atBob = new Pictures(bob);
        await Until(() => atAlice.Wanted > before, "no keyframe was asked for in place of the one missed");

        // larger than the buffer a frame is first read in
        await Crosses(alice, atBob, 3, 90_000);
        var small = Unit(0x41, 2000, 4);
        alice.SendFrame(small);
        await Until(() => atBob.Frames[^1].Data.SequenceEqual(small), "the frame after it never came");
        var last = atBob.Frames[^1];
        Assert.Equal((false, false, SipralVideoCodec.H264), (last.Keyframe, last.AfterLoss, last.Codec));
        Assert.InRange(last.ArrivedMs, 1ul, pair.Bob.NowMs);
        Assert.InRange(last.ShowAtMs, last.ArrivedMs, last.ArrivedMs + 3000);

        var wanted = atAlice.Wanted;
        bob.RequestKeyframe();
        await Until(() => atAlice.Wanted > wanted, "the keyframe asked for was not passed on");
        var sent = alice.Statistics();
        Assert.Equal((3ul, 2ul), (sent.FramesSent, sent.KeyframesSent));
        Assert.True(sent.BytesSent > 92_000);
        Assert.Equal(0ul, bob.Statistics().PacketsLost);

        pair.AliceCall.RemoveVideo();
        await Until(() => pair.AliceCall.Video is null, "the video never ended");
        Assert.Throws<SipralException>(() => alice.Info());
        Assert.Equal(SipralVideoSent.NotSending, alice.SendFrame(small));
        Assert.Equal(3ul, alice.Statistics().FramesSent);
    }

    [Fact]
    public async Task AnEndThatTakesNoVideoRefusesItAndTheOfferIsTakenBack()
    {
        using var pair = await CallAsync(new(), null);
        Assert.True(pair.Offered);
        await Until(() => pair.AliceSaid.Count(SipralVideoChange.Refused) == 1, "the refusal was not told");
        Assert.Null(pair.AliceCall.Video);
        Assert.Equal(1, pair.Alice.OpenVideoSockets);
        pair.AliceCall.RemoveVideo();
        await Until(() => pair.Alice.OpenVideoSockets == 0, "the socket of the offer stayed open");
    }

    /// <summary>Added by one end, taken by the other, a camera off and on, and
    /// gone again with the audio still up; then once more on fresh
    /// sockets.</summary>
    [Fact]
    public async Task VideoJoinsACallAndLeavesItTwice()
    {
        using var pair = await CallAsync(null, null);
        Assert.False(pair.Offered);
        for (var round = 1; round <= 2; round++)
        {
            pair.AliceCall.AddVideo();
            await Until(() => pair.BobSaid.Count(SipralVideoChange.Offered) == round, "the video added was not told");
            Assert.True(pair.BobCall.OffersVideo);
            // the first offer is refused until this end offers its own back
            await Until(() => Adds(pair.BobCall), "the video offered was never taken");
            var alice = await Started(pair.AliceCall);
            var atBob = new Pictures(await Started(pair.BobCall));
            await Crosses(alice, atBob, (byte)round);

            pair.AliceCall.DirectVideo(SipralDirection.RecvOnly);
            await Until(() => !alice.Info().Sending, "the camera stayed on");
            Assert.Equal(SipralVideoSent.NotSending, alice.SendFrame(Keyframe(10)));
            await Until(() => pair.BobCall.Video!.Info().Direction == SipralDirection.SendOnly, "the far end was not told");
            pair.AliceCall.DirectVideo(SipralDirection.SendRecv);
            await Until(() => alice.Info().Sending, "the camera never came back");
            await Crosses(alice, atBob, (byte)(round + 10));

            pair.AliceCall.RemoveVideo();
            await Until(() => pair.AliceSaid.Count(SipralVideoChange.Ended) == round
                && pair.BobSaid.Count(SipralVideoChange.Ended) == round, "the end was not told");
            Assert.Null(pair.AliceCall.Video);
            await Until(() => pair.Alice.OpenVideoSockets + pair.Bob.OpenVideoSockets == 0, "a socket stayed open");
            Assert.Equal(SipralCallState.Confirmed, pair.AliceCall.State);
        }
    }

    private static bool Adds(Call call)
    {
        try
        {
            call.AddVideo();
            return true;
        }
        catch (SipralException busy) when (busy.Status == SipralStatus.WrongState)
        {
            return false;
        }
    }

    [Fact]
    public async Task VideoFollowsItsCallToOtherSockets()
    {
        using var pair = await CallAsync(new(), new());
        var alice = await Started(pair.AliceCall);
        var bob = await Started(pair.BobCall);
        var (atAlice, atBob) = (new Pictures(alice), new Pictures(bob));
        await Crosses(alice, atBob, 1);
        var left = alice.LocalAddress;
        pair.AliceCall.Readdress("127.0.0.1");
        await FirstAsync(pair.AliceCall.Events, e => e.Kind == SipralEventKind.SessionChanged, Timeout);
        await Until(() => alice.LocalAddress != left && pair.Alice.OpenVideoSockets == 1, "the video stayed behind");
        Assert.Same(alice, pair.AliceCall.Video);
        await Crosses(alice, atBob, 2);
        await Crosses(bob, atAlice, 3);
    }

    /// <summary>Over ICE the video has a path of its own to find and, with
    /// DTLS-SRTP, keys of its own; its socket has a relay of its own, given
    /// back when the call moves and when the video leaves. The INVITE is over
    /// what a datagram carries and no TCP is to be had: it goes as one once
    /// that is known.</summary>
    [Fact]
    public async Task VideoOverIceHasItsOwnPathKeysAndRelay()
    {
        var host = NatTests.RoutableAddress();
        Assert.NotNull(host);
        const string password = "turn-secret-47";
        const string fresh = "fedcba9876543210";
        using var server = new NatTests.FakeStunServer("203.0.113.9", 40007, ("alice-turn", password), fresh);
        using var pair = await CallAsync(
            new() { Codecs = "H264" }, new(),
            new SipralStack(
                audio: SipralAudio.Application, bindHost: host, ice: SipralIce.Required, srtp: SipralSrtp.DtlsRequired,
                nat: SipralNat.Stun, stunServer: server.Address, turnServer: server.Address, turnUsername: "alice-turn",
                turnPassword: password, datagramWithoutStreamBytes: 8000),
            new SipralStack(
                audio: SipralAudio.Application, bindHost: host, ice: SipralIce.Required, srtp: SipralSrtp.DtlsRequired));
        var alice = await Started(pair.AliceCall);
        var bob = await Started(pair.BobCall);
        var (atAlice, atBob) = (new Pictures(alice), new Pictures(bob));
        await Until(() => atAlice.Wanted > 0 && atBob.Wanted > 0, "the encoders were never told to start");
        Assert.True(alice.Info() is { Sending: true, Encrypted: true });
        await Crosses(alice, atBob, 1);
        await Crosses(bob, atAlice, 2);
        var first = alice.LocalAddress;
        Assert.NotEmpty(server.AskedFrom(0x0003, first));

        pair.AliceCall.RestartIce();
        await FirstAsync(
            pair.AliceCall.Events, e => e.Kind == SipralEventKind.SessionChanged, Timeout);
        Assert.Equal(first, alice.LocalAddress);
        await Until(() => alice.Info().Sending, "the path was lost to the restart");
        await Crosses(alice, atBob, 3);

        pair.AliceCall.Readdress(host);
        await Until(() => alice.LocalAddress != first && pair.Alice.OpenVideoSockets == 1, "the video stayed behind");
        await Until(() => server.AskedFrom(0x0004, first).Any(Released), "the relay left behind was not given back");
        await Until(() => alice.Info().Sending && bob.Info().Sending, "no path from the new sockets");
        await Crosses(alice, atBob, 4);
        await Crosses(bob, atAlice, 5);

        var second = alice.LocalAddress;
        pair.AliceCall.RemoveVideo();
        await Until(() => server.AskedFrom(0x0004, second).Any(Released), "the last relay was not given back");
        await Until(() => pair.Alice.OpenVideoSockets == 0, "a socket stayed open");

        static bool Released(Dictionary<ushort, byte[]> refresh) =>
            refresh[0x000D].All(octet => octet == 0) && Encoding.UTF8.GetString(refresh[0x0015]) == fresh;
    }

    /// <summary>A lost path leaves the video in place; the same video under
    /// other keys ends and starts in one round, and keeps its
    /// socket.</summary>
    [Fact]
    public async Task ALostPathKeepsTheVideoAndOneStartedAnewKeepsItsSocket()
    {
        using var pair = await CallAsync(new(), new());
        var alice = await Started(pair.AliceCall);
        var atBob = new Pictures(await Started(pair.BobCall));
        pair.AliceCall.DeliverVideo(SipralVideoChange.Failed, SipralMediaFault.Ice);
        pair.AliceCall.SettleVideo();
        Assert.Same(alice, pair.AliceCall.Video);

        pair.AliceCall.DeliverVideo(SipralVideoChange.Ended, SipralMediaFault.None);
        pair.AliceCall.DeliverVideo(SipralVideoChange.Started, SipralMediaFault.None);
        pair.AliceCall.SettleVideo();
        var again = await Started(pair.AliceCall);
        Assert.NotSame(alice, again);
        Assert.Equal(alice.LocalAddress, again.LocalAddress);
        await Crosses(again, atBob, 1);
    }

    [Fact]
    public async Task TheBitRateIsSaidAndAFrameTooManyIsRefused()
    {
        using var pair = await CallAsync(new(), new());
        var alice = await Started(pair.AliceCall);
        var atAlice = new Pictures(alice);
        await Until(() => atAlice.Wanted > 0, "the first keyframe was not asked for");
        alice.AdaptBitRate(900_000);
        await Until(() => !atAlice.BitRates.IsEmpty, "no bit rate was said");
        Assert.Equal(300_000u, atAlice.BitRates.First());
        var bare = Assert.Throws<SipralException>(() => alice.SendFrame(Unit(0x65, 100, 1)));
        Assert.Equal(SipralStatus.InvalidArgument, bare.Status);

        // more than two seconds of the rate: the frame is gone, and a keyframe
        // is wanted in its place
        var wanted = atAlice.Wanted;
        Assert.Contains(SipralVideoSent.TooFast, Enumerable.Range(0, 40).Select(_ => alice.SendFrame(Keyframe(30_000))));
        await Until(() => atAlice.Wanted > wanted, "no keyframe was asked for in place of the frame refused");
    }

    /// <summary>Seen before it is answered, and answered with the same
    /// video.</summary>
    [Fact]
    public async Task ACallRungWithVideoKeepsIt()
    {
        using var alice = Stack();
        using var bob = Stack();
        var account = alice.AddAccount("sip:alice@sipral.invalid", registrarAddress: bob.BindAddress);
        bob.AddAccount("sip:bob@sipral.invalid", registrarAddress: alice.BindAddress);
        using var placed = alice.PlaceCall(
            account, $"sip:bob@{bob.BindAddress}", options: new SipralCallOptions { Video = new() });
        var incoming = await FirstAsync(
            bob.Events, e => e.Kind == SipralEventKind.IncomingCall, Timeout);
        using var taken = bob.RingCallWithMedia(incoming, video: new());
        var atAlice = new Pictures(await Started(placed));
        await Crosses(await Started(taken), atAlice, 1);
        Assert.NotEqual(SipralCallState.Confirmed, taken.State);
        taken.Answer();
        await Until(() => taken.State == SipralCallState.Confirmed, "the answer never went");
        Assert.Equal(1, bob.OpenVideoSockets);
        await Crosses(taken.Video!, atAlice, 2);
    }

    /// <summary>The harness's echo (<c>sipral-interop --video-echo</c>), which
    /// packs every picture anew: what comes back is what was sent.</summary>
    [Fact]
    public async Task PicturesSentToTheEchoComeBackAsTheyLeft()
    {
        var tool = Environment.GetEnvironmentVariable("SIPRAL_VIDEO_ECHO");
        Assert.True(tool is not null,
            "SIPRAL_VIDEO_ECHO names the harness: cargo build -p sipral-interop --features video");
        using var spare = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var there = spare.Client.LocalEndPoint!.ToString()!;
        spare.Dispose();
        using var echo = Process.Start(new ProcessStartInfo(tool!, ["--video-echo", there]) { RedirectStandardOutput = true })!;
        try
        {
            Assert.StartsWith("echoing pictures", await echo.StandardOutput.ReadLineAsync().WaitAsync(Timeout));
            _ = echo.StandardOutput.ReadToEndAsync();
            using var stack = Stack();
            var account = stack.AddAccount("sip:caller@sipral.invalid", registrarAddress: there);
            using var call = stack.PlaceCall(
                account, $"sip:echo@{there}", options: new SipralCallOptions { Video = new() });
            var video = await Started(call);
            var back = new Pictures(video);
            for (byte at = 1; at <= 10; at++)
            {
                var sent = Keyframe(3000, at);
                bool Came() => back.Frames is [.., var last] && last.Data.SequenceEqual(sent);
                // like an encoder, which goes on: the echo drops what comes
                // before the ACK that brings its call up
                var last = Stopwatch.StartNew();
                Assert.Equal(SipralVideoSent.Queued, video.SendFrame(sent));
                await Until(
                    () =>
                    {
                        if (!Came() && last.ElapsedMilliseconds > 500)
                        {
                            last.Restart();
                            video.SendFrame(sent);
                        }
                        return Came();
                    },
                    $"picture {at} never came back: {video.Statistics()}");
            }
        }
        finally
        {
            echo.Kill();
            await echo.WaitForExitAsync().WaitAsync(Timeout);
        }
    }
}

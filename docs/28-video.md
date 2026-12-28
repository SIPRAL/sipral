<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Video in a call

A call can carry a picture beside its audio, in H.264 or VP8, from every
language Sipral is used in. The application encodes and decodes with the codec
of the platform it runs on: VideoToolbox on Apple systems, MediaCodec on
Android, whatever it has elsewhere. Sipral does what lies between two encoders:
the offer and the answer, the packets, the encryption, the way through a NAT,
the repair of what a network loses, and the word to the encoder when it has to
change.

| Sipral does | The application does |
|---|---|
| Offers, answers, adds and removes video, and turns it one way | The camera and its permission |
| Splits a frame into packets and puts it together again (RFC 6184, RFC 7741) | Encoding, H.264 or VP8 |
| Encrypts with SRTP, keyed by SDES or DTLS | Decoding |
| ICE, STUN and a TURN relay of the picture's own | Drawing |
| Sends lost packets again, and asks for a keyframe when that is not enough | Encodes a keyframe when asked |
| Says which bit rate the network carries | Sets the encoder to it |
| Says when to show a picture, so that it goes with the voice | Shows it then |

No codec is in the library, so an application's use of H.264 is covered by the
platform whose encoder it calls, or by its own licence.

## A call with video

Python, with `encoder` and `screen` standing for the application's own:

```python
from sipral import VideoOptions
from sipral.enums import VideoChange

call = stack.place_call(account, "sip:anna@example.com", video=VideoOptions())
while (await call.video_changes.get()).change is not VideoChange.STARTED:
    pass
call.video.adapt_bit_rate(1_500_000)
while True:
    picture = await call.video.frames.get()
    screen.show(picture.data, at=picture.show_at_ms)
```

Swift, where the receiver is told of frames, of keyframes the far end needs and
of the bit rate to aim for (`CallVideoReceiver`):

```swift
try call.answer(video: VideoOptions())
for await event in call.videoEvents() where event.change == .started {
    call.video?.setReceiver(self)
    try call.video?.adaptBitRate(upTo: 1_500_000)
}
// from the encoder, for each frame it made:
try call.video?.sendFrame(frame, capturedUptimeNs: captured)
```

The same calls are in Kotlin and Java, .NET, Node.js, Dart, React Native and
C++ under the names those languages use, and in C as `sipral_video_*` and
`sipral_call_*_video` (`sipral.h`). The language layers open the picture's
sockets and carry its packets. A C or C++ program without networking of its own
gives them to the networking component with `sipral_network_video_attach`
([`26-network.md`](26-network.md), "Video").

**An incoming call** says whether it comes with video before it is answered
(`offers_video`, `offersVideo()`), so the screen can ask. A call answered
without video can take it later.

**During a call** video is added and removed with a re-INVITE, and turned one
way: `recv_only` is a camera switched off while the far end's picture stays. A
far end that has no video takes the call without it, and the audio is not
touched by anything that becomes of the picture.

**What became of it** arrives as a change: started, changed, ended, refused,
offered by the far end, failed, or on a new path after the network was lost.

## What an application has to do well

- **Make a keyframe when asked.** The far end asks when it cannot go on, and
  the library asks at the start, after a hold and after a frame it had no room
  for. A frame that refers to one the library did not take is of no use, so
  only a keyframe goes after it.
- **Follow the bit rate.** With `adapt_bit_rate` the rate starts at
  300 kbit/s, falls when packets are lost or pile up on the way, and rises
  again after.
- **Encode what was agreed.** `info` says the codec, the far end's H.264
  profile and the highest level to encode at. The default offer is constrained
  baseline at level 3.1, up to 1280 by 720 at 30 frames a second.
- **Stop the camera when nobody sees the call.** Turn the direction to
  `recv_only` or `inactive` when the application leaves the screen, and back
  when it returns.
- **On an iPhone, use the encoder's mode for calls**
  (`kVTVideoEncoderSpecification_EnableLowLatencyRateControl`). Without it the
  encoder makes a keyframe of a camera's picture every second, whatever
  interval it is given.

Sipral Phone does all of this on both platforms and is there to be read
(`apps/phone`, `VideoEncoder.swift` and `VideoCodecs.kt`).

## Signalling over TCP or TLS

An INVITE that carries ICE, DTLS and video is larger than the 1300 bytes a UDP
datagram is trusted with, so such an account signals over TCP or TLS. Over UDP
the call is refused with the reason, and the video never disappears without a
word.

## Limits

- **H.264 and VP8.** VP9 and AV1 are not there yet.
- **The picture has a socket of its own**, beside the audio's; the two are not
  bundled on one port.
- **On a network that keeps losing packets the picture can stand still for a
  few seconds** until a whole one gets through. The voice goes on.
- **A PBX has to let video through.** One that offers its phones audio codecs
  only takes the picture out of the call, which goes on as an audio call.

## Proven

- **On phones.** Sipral Phone in calls with the camera, on an iPhone and on two
  Android phones: the camera off and on, the application left and returned
  to, and on Android the Wi-Fi lost and back and the screen locked and
  unlocked.
- **Against others in the lab** (`scripts/lab.sh video`): Asterisk in H.264
  and VP8, plain, with SDES and on a WebRTC line, and FreeSWITCH, where a film
  goes out, comes back and is compared picture by picture; and Chrome, baresip
  and Linphone, called and calling.
- **On bad networks**: real encoders over links that lose, delay and reorder,
  with the frozen time and the picture's quality measured
  (`interop/video/links.sh`).
- **Beside the voice**: over 800 calls the voice scored within 0.01 of the same
  call without video, and came at most 2 ms later.
- **Against malformed input**: six fuzz targets read what a far end can send
  for video, an hour each with nothing found, on 28 December 2026.

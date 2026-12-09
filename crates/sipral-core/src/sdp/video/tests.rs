// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{
    AgreedVideo, H264Format, Level, PacketizationMode, ProfileLevelId, VideoAgreement,
    VideoCapabilities, VideoCodec, VideoFormat, Vp8Format,
};
use crate::sdp::{
    AcceptedStream, Connection, Direction, MediaCapabilities, NegotiatedCodec, Origin, RtcpPlan,
    RtpMap, SdpError, SessionDescription, StreamAnswer, parse,
};

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

fn sdp(text: &str) -> SessionDescription {
    parse(text.replace('\n', "\r\n").as_bytes()).unwrap()
}

fn cb31() -> H264Format {
    H264Format::new(
        ProfileLevelId::CONSTRAINED_BASELINE_3_1,
        PacketizationMode::NonInterleaved,
    )
}

/// What a softphone of this stack could say it does: VP8 first, then H.264
/// Constrained Baseline in both packetization modes.
fn ours() -> VideoCapabilities {
    VideoCapabilities::new(vec![
        VideoFormat::new(96, VideoCodec::Vp8(Vp8Format::new(30, 3600))),
        VideoFormat::new(97, VideoCodec::H264(cb31())),
        VideoFormat::new(
            98,
            VideoCodec::H264(H264Format::new(
                ProfileLevelId::CONSTRAINED_BASELINE_3_1,
                PacketizationMode::SingleNalUnit,
            )),
        ),
    ])
    .with_rtcp_mux(true)
}

/// A description of ours around the given sections.
fn ours_around(sections: Vec<crate::sdp::MediaDescription>) -> SessionDescription {
    let mut description = SessionDescription::new(Origin::new(7, 7, ip(1)), Connection::new(ip(1)));
    description.media = sections;
    description
}

fn answer_to(offer: &SessionDescription, streams: &[StreamAnswer]) -> SessionDescription {
    offer
        .answer(Origin::new(9, 9, ip(1)), Connection::new(ip(1)), streams)
        .unwrap()
}

/// The shape of a FreeSWITCH offer with video, written from RFC 4566's
/// grammar and the attributes its documentation shows for a video call:
/// `a=rtcp` with an address, `b=AS`, per-payload `a=rtcp-fb` including
/// `ccm tmmbr`, and all of it on plain `RTP/AVP`.
const FREESWITCH_SHAPE: &str = "v=0
o=FreeSWITCH 1733400000 1733400001 IN IP4 192.0.2.20
s=FreeSWITCH
c=IN IP4 192.0.2.20
t=0 0
m=audio 21234 RTP/AVP 0 8 101
a=rtpmap:0 PCMU/8000
a=rtpmap:8 PCMA/8000
a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-16
a=ptime:20
a=sendrecv
a=rtcp:21235 IN IP4 192.0.2.20
m=video 21236 RTP/AVP 102 103
b=AS:1024
a=rtpmap:102 VP8/90000
a=rtpmap:103 H264/90000
a=fmtp:103 profile-level-id=42e01f;packetization-mode=1
a=sendrecv
a=rtcp-fb:102 ccm fir
a=rtcp-fb:102 ccm tmmbr
a=rtcp-fb:102 nack
a=rtcp-fb:102 nack pli
a=rtcp-fb:103 ccm fir
a=rtcp-fb:103 ccm tmmbr
a=rtcp-fb:103 nack
a=rtcp-fb:103 nack pli
a=rtcp:21237 IN IP4 192.0.2.20
";

/// The shape of an Asterisk offer with video from its documented SDP:
/// H.264 whose only parameter is the packetization mode, VP8 without
/// parameters, wildcard `a=rtcp-fb` lines, `RTP/AVP`.
const ASTERISK_SHAPE: &str = "v=0
o=- 1102 1102 IN IP4 192.0.2.30
s=Asterisk
c=IN IP4 192.0.2.30
t=0 0
m=audio 10000 RTP/AVP 0 101
a=rtpmap:0 PCMU/8000
a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-16
a=ptime:20
a=maxptime:150
a=sendrecv
m=video 10002 RTP/AVP 99 100
a=rtpmap:99 H264/90000
a=fmtp:99 packetization-mode=1
a=rtpmap:100 VP8/90000
a=rtcp-fb:* ccm fir
a=rtcp-fb:* goog-remb
a=rtcp-fb:* nack
a=rtcp-fb:* nack pli
a=sendrecv
";

#[test]
fn an_offer_names_every_format_its_parameters_and_a_feedback_profile() {
    let offer = ours().offer(5004, Direction::SendRecv);
    assert_eq!(
        offer.to_string(),
        "m=video 5004 RTP/AVPF 96 97 98\r\n\
         a=rtpmap:96 VP8/90000\r\n\
         a=fmtp:96 max-fr=30;max-fs=3600\r\n\
         a=rtpmap:97 H264/90000\r\n\
         a=fmtp:97 profile-level-id=42e01f;packetization-mode=1\r\n\
         a=rtpmap:98 H264/90000\r\n\
         a=fmtp:98 profile-level-id=42e01f;packetization-mode=0\r\n\
         a=rtcp-mux\r\n\
         a=sendrecv\r\n"
    );
    let plain = ours()
        .with_feedback_profile(false)
        .offer(5004, Direction::RecvOnly);
    assert_eq!(plain.proto, "RTP/AVP");
    assert_eq!(plain.direction(), Some(Direction::RecvOnly));
}

#[test]
fn an_offer_this_module_wrote_is_one_it_answers_and_plans_for() {
    let offer = ours_around(vec![ours().offer(5004, Direction::SendRecv)]);
    let offered = offer.media.first().unwrap();
    let answer = answer_to(&offer, &[ours().answer(offered, 6004, Direction::SendRecv)]);
    let video = answer.media.first().unwrap();
    assert_eq!(video.formats, ["96", "97", "98"]);
    assert!(video.has_rtcp_mux());

    let plan = offer.video_plan(&answer, 0).unwrap().unwrap();
    assert_eq!(plan.local, SocketAddr::new(ip(1), 5004));
    assert_eq!(plan.remote, SocketAddr::new(ip(1), 6004));
    assert_eq!(plan.rtcp, RtcpPlan::Muxed);
    assert_eq!(plan.direction, Direction::SendRecv);
    let payloads: Vec<(u8, u8)> = plan
        .formats
        .iter()
        .map(|format| (format.payload, format.payload_in))
        .collect();
    assert_eq!(payloads, [(96, 96), (97, 97), (98, 98)]);
    let Some(AgreedVideo {
        codec: VideoAgreement::H264(agreed),
        ..
    }) = plan.formats.get(1)
    else {
        panic!("H.264 second");
    };
    assert_eq!(agreed.send_level, Level::from_idc(31));
    assert_eq!(agreed.packetization_mode, PacketizationMode::NonInterleaved);
}

#[test]
fn a_freeswitch_shaped_offer_is_answered_on_its_own_numbers_and_profile() {
    let offer = sdp(FREESWITCH_SHAPE);
    let video = offer.media.get(1).unwrap();
    let accepted = ours().accept(video, 6000, Direction::SendRecv).unwrap();
    assert_eq!(accepted.formats, ["102", "103"]);
    let answer = answer_to(
        &offer,
        &[
            StreamAnswer::Accept(AcceptedStream::new(
                4000,
                vec!["0".to_owned(), "101".to_owned()],
            )),
            StreamAnswer::Accept(accepted),
        ],
    );
    // the lines of the answerer's own come after the direction, as every
    // `AcceptedStream` attribute does
    let written = answer.media.get(1).unwrap().to_string();
    assert_eq!(
        written,
        "m=video 6000 RTP/AVP 102 103\r\n\
         a=rtpmap:102 VP8/90000\r\n\
         a=rtpmap:103 H264/90000\r\n\
         a=sendrecv\r\n\
         a=fmtp:102 max-fr=30;max-fs=3600\r\n\
         a=fmtp:103 profile-level-id=42e01f;packetization-mode=1\r\n"
    );
    // the plan, read from our side: FreeSWITCH's a=rtcp port is where RTCP
    // goes, since neither side multiplexed
    let plan = answer.video_plan(&offer, 1).unwrap().unwrap();
    assert_eq!(plan.remote, SocketAddr::new(ip(20), 21236));
    assert_eq!(
        plan.rtcp,
        RtcpPlan::SeparatePort {
            local: SocketAddr::new(ip(1), 6001),
            remote: SocketAddr::new(ip(20), 21237),
        }
    );
    assert_eq!(plan.formats.len(), 2);
}

#[test]
fn the_audio_answer_is_the_same_with_or_without_a_video_section_beside_it() {
    let with_video = sdp(FREESWITCH_SHAPE);
    let mut audio_only = with_video.clone();
    audio_only.media.truncate(1);
    let audio = || {
        StreamAnswer::Accept(
            AcceptedStream::new(4000, vec!["0".to_owned(), "101".to_owned()])
                .with_attribute(crate::sdp::Attribute::with_value("ptime", "20")),
        )
    };
    let alone = answer_to(&audio_only, &[audio()]);
    for video in [
        StreamAnswer::Reject,
        ours().answer(with_video.media.get(1).unwrap(), 6000, Direction::SendRecv),
    ] {
        let beside = answer_to(&with_video, &[audio(), video]);
        assert_eq!(
            beside.media.first().unwrap().to_string(),
            alone.media.first().unwrap().to_string()
        );
        assert_eq!(
            beside.media_plan(&with_video, 0),
            alone.media_plan(&audio_only, 0)
        );
    }
    // and an audio offer written from capabilities is what it always was:
    // no line of it depends on whether video exists
    let audio_caps = MediaCapabilities::new(vec![NegotiatedCodec::new(RtpMap::new(
        0, "PCMU", 8000, None,
    ))]);
    assert_eq!(
        audio_caps
            .offer("audio", 4000, Direction::SendRecv)
            .to_string(),
        "m=audio 4000 RTP/AVP 0\r\n\
         a=rtpmap:0 PCMU/8000\r\n\
         a=rtcp-xr:voip-metrics\r\n\
         a=sendrecv\r\n"
    );
}

#[test]
fn an_asterisk_shaped_h264_with_no_profile_is_baseline_level_1() {
    let offer = sdp(ASTERISK_SHAPE);
    let video = offer.media.get(1).unwrap();
    // RFC 6184 §8.1: no profile-level-id is Baseline at Level 1, which is
    // not Constrained Baseline: a build that decodes only the latter keeps
    // VP8 and drops H.264
    let accepted = ours().accept(video, 6000, Direction::SendRecv).unwrap();
    assert_eq!(accepted.formats, ["100"]);
    // one that claims Baseline takes it, at the offer's level
    let baseline = VideoCapabilities::new(vec![VideoFormat::new(
        97,
        VideoCodec::H264(H264Format::new(
            ProfileLevelId::parse("42001f").unwrap(),
            PacketizationMode::NonInterleaved,
        )),
    )]);
    let accepted = baseline.accept(video, 6000, Direction::SendRecv).unwrap();
    assert_eq!(accepted.formats, ["99"]);
    let answer = answer_to(
        &offer,
        &[StreamAnswer::Reject, StreamAnswer::Accept(accepted)],
    );
    let fmtp = answer.media.get(1).unwrap().fmtp(99).unwrap();
    assert_eq!(fmtp, "profile-level-id=42000a;packetization-mode=1");
    let plan = answer.video_plan(&offer, 1).unwrap().unwrap();
    let Some(VideoAgreement::H264(agreed)) = plan.formats.first().map(|f| &f.codec) else {
        panic!("H.264");
    };
    assert_eq!(agreed.send_level, Level::from_idc(10));
}

#[test]
fn a_video_section_with_nothing_this_end_does_is_refused_with_port_zero() {
    let offer = sdp("v=0
o=- 1 1 IN IP4 192.0.2.40
s=-
c=IN IP4 192.0.2.40
t=0 0
m=audio 4000 RTP/AVP 0
m=video 4002 RTP/AVP 34 96
a=rtpmap:96 H264/90000
a=fmtp:96 profile-level-id=64001f;packetization-mode=1
");
    let video = offer.media.get(1).unwrap();
    assert_eq!(
        ours().answer(video, 6000, Direction::SendRecv),
        StreamAnswer::Reject
    );
    let answer = answer_to(
        &offer,
        &[
            StreamAnswer::Accept(AcceptedStream::new(5000, vec!["0".to_owned()])),
            StreamAnswer::Reject,
        ],
    );
    assert_eq!(
        answer.media.get(1).unwrap().to_string(),
        "m=video 0 RTP/AVP 34\r\n"
    );
    assert_eq!(answer.video_plan(&offer, 1), Ok(None));
    // a section that is not video is not taken as one
    let audio = offer.media.first().unwrap();
    assert_eq!(ours().accept(audio, 6000, Direction::SendRecv), None);
    assert_eq!(
        answer.video_plan(&offer, 0),
        Err(SdpError::NoCodec { stream: 0 })
    );
    // and a refused offer is refused again
    let mut refused = video.clone();
    refused.port = 0;
    assert_eq!(ours().accept(&refused, 6000, Direction::SendRecv), None);
}

#[test]
fn a_format_is_answered_as_the_offer_spelled_it_and_only_once() {
    let offer = sdp("v=0
o=- 1 1 IN IP4 192.0.2.40
s=-
c=IN IP4 192.0.2.40
t=0 0
m=video 4002 RTP/AVPF 096 96 x
a=rtpmap:96 VP8/90000
");
    let accepted = ours()
        .accept(offer.media.first().unwrap(), 6000, Direction::SendRecv)
        .unwrap();
    assert_eq!(accepted.formats, ["096"]);
    // and the answer that names it is one SessionDescription::answer writes
    let answer = answer_to(&offer, &[StreamAnswer::Accept(accepted)]);
    assert_eq!(answer.media.first().unwrap().formats, ["096"]);
}

#[test]
fn a_clock_other_than_90_khz_is_not_the_codec() {
    let map = RtpMap::new(96, "VP8", 8000, None);
    assert_eq!(VideoCodec::read(&map, None), None);
    let map = RtpMap::new(96, "vp8", 90_000, None);
    assert_eq!(
        VideoCodec::read(&map, None),
        Some(VideoCodec::Vp8(Vp8Format::default()))
    );
    let map = RtpMap::new(96, "h264", 90_000, None);
    assert_eq!(VideoCodec::read(&map, Some("packetization-mode=9")), None);
}

#[test]
fn the_direction_is_narrowed_by_the_offer_and_read_back_by_the_plan() {
    let offer = ours_around(vec![ours().offer(5004, Direction::SendOnly)]);
    let offered = offer.media.first().unwrap();
    let answer = answer_to(&offer, &[ours().answer(offered, 6004, Direction::SendRecv)]);
    assert_eq!(
        answer.media.first().unwrap().direction(),
        Some(Direction::RecvOnly)
    );
    let at_offerer = offer.video_plan(&answer, 0).unwrap().unwrap();
    assert_eq!(at_offerer.direction, Direction::SendOnly);
    let at_answerer = answer.video_plan(&offer, 0).unwrap().unwrap();
    assert_eq!(at_answerer.direction, Direction::RecvOnly);
}

#[test]
fn a_renumbered_h264_is_matched_by_configuration_not_by_name_alone() {
    let offer = ours_around(vec![ours().offer(5004, Direction::SendRecv)]);
    // the peer answers mode 1 as 120 and nothing else
    let answer = sdp("v=0
o=- 2 2 IN IP4 192.0.2.50
s=-
c=IN IP4 192.0.2.50
t=0 0
m=video 7000 RTP/AVPF 120
a=rtpmap:120 H264/90000
a=fmtp:120 profile-level-id=42e01e;packetization-mode=1
a=sendrecv
");
    let plan = offer.video_plan(&answer, 0).unwrap().unwrap();
    assert_eq!(plan.formats.len(), 1);
    let agreed = plan.formats.first().unwrap();
    // our 97 is mode 1; our 98, the other H.264, is mode 0 and not a match
    assert_eq!((agreed.payload, agreed.payload_in), (120, 97));
    let VideoAgreement::H264(h264) = &agreed.codec else {
        panic!("H.264");
    };
    assert_eq!(h264.send_level, Level::from_idc(30));
}

#[test]
fn a_plan_with_no_codec_in_common_is_an_error_not_a_silent_stream() {
    let offer = ours_around(vec![ours().offer(5004, Direction::SendRecv)]);
    let answer = sdp("v=0
o=- 2 2 IN IP4 192.0.2.50
s=-
c=IN IP4 192.0.2.50
t=0 0
m=video 7000 RTP/AVPF 96
a=rtpmap:96 H264/90000
a=fmtp:96 profile-level-id=64001f;packetization-mode=1
");
    assert_eq!(
        offer.video_plan(&answer, 0),
        Err(SdpError::NoCodec { stream: 0 })
    );
}

#[test]
fn h264_answered_from_a_lower_level_keeps_the_offers_octets() {
    let lower = VideoCapabilities::new(vec![VideoFormat::new(
        97,
        VideoCodec::H264(H264Format::new(
            ProfileLevelId::parse("42e016").unwrap(),
            PacketizationMode::NonInterleaved,
        )),
    )]);
    let offer = sdp(FREESWITCH_SHAPE);
    let accepted = lower
        .accept(offer.media.get(1).unwrap(), 6000, Direction::SendRecv)
        .unwrap();
    assert_eq!(accepted.formats, ["103"]);
    let line = accepted
        .attributes
        .iter()
        .find(|line| line.name == "fmtp")
        .and_then(|line| line.value.clone());
    assert_eq!(
        line.as_deref(),
        Some("103 profile-level-id=42e016;packetization-mode=1")
    );
}

#[test]
fn vp8_written_without_limits_leaves_the_offers_line_to_the_answer() {
    let bare = VideoCapabilities::new(vec![VideoFormat::new(
        96,
        VideoCodec::Vp8(Vp8Format::default()),
    )]);
    let offer = sdp("v=0
o=- 1 1 IN IP4 192.0.2.40
s=-
c=IN IP4 192.0.2.40
t=0 0
m=video 4002 RTP/AVPF 98
a=rtpmap:98 VP8/90000
a=fmtp:98 max-fr=30; max-fs=3600;
");
    let accepted = bare
        .accept(offer.media.first().unwrap(), 6000, Direction::SendRecv)
        .unwrap();
    let answer = answer_to(&offer, &[StreamAnswer::Accept(accepted)]);
    assert_eq!(
        answer.media.first().unwrap().fmtp(98),
        Some("max-fr=30; max-fs=3600;")
    );
}

/* SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
 * Copyright (c) 2026 Sipral
 *
 * Sipral from C++: the stack, its accounts and calls, its events and its
 * message hook as classes over the C ABI in sipral.h, header only, C++17.
 *
 * What it adds to the C ABI is the bookkeeping a C program writes by hand:
 * a stack is destroyed with its object, an account removed with its, the
 * networking component stopped before its stack goes; a failed call into the
 * library is a sipral::Error carrying the status and the library's own
 * sentence; an event or hook handler is a std::function, and an exception it
 * throws never crosses into the library but comes out of the next poll() or
 * run(), the events after it delivered all the same.
 * Everything else in sipral.h stays reachable through each object's handle().
 * docs/27-cpp.md has the whole of it.
 */
#ifndef SIPRAL_HPP
#define SIPRAL_HPP

#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "sipral.h"

namespace sipral {

using Handle = sipral_handle_t;

/** A call into the library that did not succeed: its status, and the library's sentence about it. */
class Error : public std::runtime_error {
public:
    Error(sipral_status_t status, const std::string &what) : std::runtime_error(what), status_(status) {}

    /** The status the library answered. */
    sipral_status_t status() const noexcept { return status_; }

private:
    sipral_status_t status_;
};

namespace detail {

/** The library's last error on this thread, or the status's name when it kept none. */
inline std::string last_error(sipral_status_t status)
{
    std::size_t needed = 0;
    std::string text(256, '\0');
    if (sipral_last_error_message(text.data(), text.size(), &needed) == SIPRAL_STATUS_BUFFER_TOO_SMALL) {
        text.assign(needed, '\0');
        sipral_last_error_message(text.data(), text.size(), &needed);
    }
    text.resize(needed > 0 ? needed - 1 : 0);
    if (text.empty()) {
        const char *name = sipral_status_name(static_cast<std::int32_t>(status));
        text = name != nullptr ? name : "unknown status";
    }
    return text;
}

inline void check(sipral_status_t status, const char *call)
{
    if (status != SIPRAL_STATUS_OK) {
        throw Error(status, std::string(call) + ": " + last_error(status));
    }
}

/** Milliseconds on a clock that never goes back, as every `now_ms` in the C ABI wants. */
inline std::uint64_t now_ms()
{
    using namespace std::chrono;
    return static_cast<std::uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

/** 32 bytes from the platform's source of randomness, for a stack's seeds. */
inline std::array<std::uint8_t, 32> entropy()
{
    std::random_device device;
    std::array<std::uint8_t, 32> out{};
    for (auto &byte : out) {
        byte = static_cast<std::uint8_t>(device());
    }
    return out;
}

} // namespace detail

using detail::now_ms;

/** One event, valid inside the handler it is given to. */
class Event {
public:
    explicit Event(const sipral_event_t &raw) : raw_(raw) {}

    sipral_event_kind_t kind() const noexcept { return raw_.kind; }
    /** The account it is about, or SIPRAL_HANDLE_NONE. */
    Handle account() const noexcept { return raw_.account; }
    /** The call it is about, or SIPRAL_HANDLE_NONE. */
    Handle call() const noexcept { return raw_.call; }
    /** The SIP message behind it, when there was one. */
    std::string_view message() const noexcept
    {
        return raw_.message != nullptr
                   ? std::string_view(reinterpret_cast<const char *>(raw_.message), raw_.message_len)
                   : std::string_view();
    }
    /** The whole C event, payload included. */
    const sipral_event_t &raw() const noexcept { return raw_; }

private:
    const sipral_event_t &raw_;
};

/** One SIP message as a message hook sees it, valid inside the hook. */
struct Hooked {
    /** True on its way out, false just arrived. */
    bool outgoing;
    /** What it travels over; zero for one the ABI has no name for. */
    sipral_transport_t transport;
    /** The far end, as `host:port`; this end's address for a message that came in on the stack's own TCP, TLS or
     * WebSocket transport, whose far end the library is not told. */
    std::string_view remote;
    /** The message, from its start line to the end of its body. */
    std::string_view message;
};

/** What a message hook decided. */
class Verdict {
public:
    /** The message goes on as it is. */
    static Verdict keep() { return Verdict(SIPRAL_HOOK_KEEP, {}); }
    /** The message goes no further. */
    static Verdict drop() { return Verdict(SIPRAL_HOOK_DROP, {}); }
    /** The message goes on as `message` instead; its Content-Length must match its body. */
    static Verdict replace(std::string message) { return Verdict(SIPRAL_HOOK_REPLACE, std::move(message)); }

    std::uint32_t answer() const noexcept { return answer_; }
    const std::string &replacement() const noexcept { return replacement_; }

private:
    Verdict(std::uint32_t answer, std::string replacement) : answer_(answer), replacement_(std::move(replacement)) {}

    std::uint32_t answer_;
    std::string replacement_;
};

/** How the networking component trusts a server and finds names (sipral_network_config_t). */
struct NetworkOptions {
    sipral_network_trust_t trust = SIPRAL_NETWORK_TRUST_PLATFORM;
    /** PEM authorities, for SIPRAL_NETWORK_TRUST_PLATFORM_AND_AUTHORITY and _ONLY_AUTHORITY. */
    std::string authority_pem;
    /** A certificate's SHA-256, for SIPRAL_NETWORK_TRUST_PINNED. */
    std::string pin_sha256;
    /** A client certificate and its key, both PEM, for a server that asks for one. */
    std::string client_certificate_pem;
    std::string client_key_pem;
    /** Name servers to ask instead of the system's, comma-separated `host:port`. */
    std::string name_servers;
    /** The name every SIP server's certificate is checked against; empty for the domain of the account's server_uri. */
    std::string tls_server_name;
    /** How a SIP server's certificate is read for its name (22-tls.md). */
    sipral_domain_rules_t domain_rules = SIPRAL_DOMAIN_RULES_PLATFORM;
    /** What a TURN server reached over TLS is trusted by, as `trust` is for the SIP servers. */
    sipral_network_trust_t turn_trust = SIPRAL_NETWORK_TRUST_PLATFORM;
    std::string turn_authority_pem;
    std::string turn_pin_sha256;
    /** The name its certificate is checked against; empty for the address in StackOptions::turn_server. */
    std::string turn_server_name;
    /** A client certificate and its key, both PEM, for a TURN server that asks for one. */
    std::string turn_client_certificate_pem;
    std::string turn_client_key_pem;
};

namespace detail {

/** `options` as the C struct, borrowing its strings. */
inline sipral_network_config_t network_config(const NetworkOptions &options)
{
    auto text = [](const std::string &value) { return value.empty() ? nullptr : value.data(); };
    sipral_network_config_t config{};
    config.size = sizeof config;
    config.trust = options.trust;
    config.authority_pem = text(options.authority_pem);
    config.authority_pem_len = options.authority_pem.size();
    config.pin_sha256 = text(options.pin_sha256);
    config.pin_sha256_len = options.pin_sha256.size();
    config.client_certificate_pem = text(options.client_certificate_pem);
    config.client_certificate_pem_len = options.client_certificate_pem.size();
    config.client_key_pem = text(options.client_key_pem);
    config.client_key_pem_len = options.client_key_pem.size();
    config.name_servers = text(options.name_servers);
    config.name_servers_len = options.name_servers.size();
    config.tls_server_name = text(options.tls_server_name);
    config.tls_server_name_len = options.tls_server_name.size();
    config.domain_rules = options.domain_rules;
    config.turn_trust = options.turn_trust;
    config.turn_authority_pem = text(options.turn_authority_pem);
    config.turn_authority_pem_len = options.turn_authority_pem.size();
    config.turn_pin_sha256 = text(options.turn_pin_sha256);
    config.turn_pin_sha256_len = options.turn_pin_sha256.size();
    config.turn_server_name = text(options.turn_server_name);
    config.turn_server_name_len = options.turn_server_name.size();
    config.turn_client_certificate_pem = text(options.turn_client_certificate_pem);
    config.turn_client_certificate_pem_len = options.turn_client_certificate_pem.size();
    config.turn_client_key_pem = text(options.turn_client_key_pem);
    config.turn_client_key_pem_len = options.turn_client_key_pem.size();
    return config;
}

/** The text a `(buffer, capacity, out_needed)` entry point writes, at whatever length it needs. */
template <typename Write> std::string text_from(Write write, const char *call)
{
    std::string out(SIPRAL_ADDRESS_BYTES, '\0');
    std::size_t needed = 0;
    sipral_status_t status = write(out.data(), out.size(), &needed);
    if (status == SIPRAL_STATUS_BUFFER_TOO_SMALL) {
        out.assign(needed, '\0');
        status = write(out.data(), out.size(), &needed);
    }
    check(status, call);
    out.resize(needed > 0 ? needed - 1 : 0);
    return out;
}

} // namespace detail

/** Whether this library carries the networking component (sipral-ffi's `network` feature). */
inline bool has_network()
{
    sipral_capabilities_t capabilities{};
    capabilities.size = sizeof capabilities;
    return sipral_capabilities(&capabilities) == SIPRAL_STATUS_OK &&
           (capabilities.features & SIPRAL_FEATURE_NETWORK) != 0;
}

/** Where RFC 3263 finds `server_uri` over `protocol`, as `host:port` targets, comma-separated. */
inline std::string locate(const NetworkOptions &options, std::string_view server_uri, sipral_transport_t protocol)
{
    sipral_network_config_t config = detail::network_config(options);
    return detail::text_from(
        [&](char *buffer, std::size_t capacity, std::size_t *needed) {
            return sipral_network_locate(&config, server_uri.data(), server_uri.size(), protocol, buffer, capacity,
                                         needed);
        },
        "sipral_network_locate");
}

/** The address a socket bound at `bound` is reached at by `peer`: the interface toward it. */
inline std::string advertised_address(std::string_view bound, std::string_view peer)
{
    return detail::text_from(
        [&](char *buffer, std::size_t capacity, std::size_t *needed) {
            return sipral_advertised_address(bound.data(), bound.size(), peer.data(), peer.size(), buffer, capacity,
                                             needed);
        },
        "sipral_advertised_address");
}

/** How many samples one frame of a call's media holds. */
inline std::size_t frame_samples(Handle media)
{
    sipral_media_info_t info{};
    info.size = sizeof info;
    detail::check(sipral_media_info(media, &info), "sipral_media_info");
    return info.frame_samples;
}

/** The next frame to play, into `samples`; true when it came from the far end's packets. */
inline bool playback(Handle media, std::int16_t *samples, std::size_t count)
{
    std::size_t written = 0;
    sipral_playback_t source{};
    detail::check(sipral_media_playback(media, samples, count, &written, &source), "sipral_media_playback");
    return source == SIPRAL_PLAYBACK_PACKET;
}

/** How this end's audio arrives at the far end, as its last RTCP report has it (RFC 3550 §6.4.1): the
 * direction only the far end can measure. */
struct FarEnd {
    /** The share of packets lost on the way there over the interval of that report, from 0 to 1. */
    double loss_rate;
    /** Packets lost on the way there since the call's media began. */
    std::uint64_t packets_lost;
    /** The interarrival jitter there, in microseconds. */
    std::uint64_t jitter_us;
    /** How long ago the report arrived, in milliseconds; one comes about every five seconds. */
    std::uint64_t age_ms;
};

/** What the far end last reported of this end's audio, out of what sipral_media_statistics filled in or
 * SIPRAL_EVENT_KIND_MEDIA_STATISTICS carries; nothing until its first report,
 * and none on a call whose RTCP has a port of its own that the application does not read (RFC 5761). */
inline std::optional<FarEnd> far_end(const sipral_stream_stats_t &stats) noexcept
{
    if (stats.has_far_report == 0) {
        return std::nullopt;
    }
    return FarEnd{stats.far_loss_rate_256 / 256.0, stats.far_packets_lost, stats.far_jitter_us,
                  stats.far_report_age_ms};
}

/** The video of a call: what sipral_video_config_t takes. Zero and empty leave each to the library. */
struct VideoOptions {
    /** The video socket, `host:port`: one of its own beside the audio's, which the application opens and
     * serves, and whose next port takes RTCP unless the ends agree to share one. */
    std::string address;
    /** The codecs, most preferred first: `H264,VP8`. */
    std::string codecs;
    /** The H.264 `profile-level-id` as a number, 0x42e01f by default. */
    std::uint32_t h264_profile_level_id = 0;
    /** How the encoder writes a frame: Annex B, or each unit behind its length. */
    sipral_h264_input_t h264_input = SIPRAL_H264_INPUT_DEFAULT;
    /** SIPRAL_DIRECTION_RECV_ONLY has this end's camera off. */
    sipral_direction_t direction = static_cast<sipral_direction_t>(0);
};

/** One encoded frame of the far end's, whole. */
struct Picture {
    /** H.264 as an Annex B stream, or a VP8 frame. */
    std::vector<std::uint8_t> data;
    sipral_video_codec_t codec;
    /** Whether it decodes on its own. */
    bool keyframe;
    /** Whether something was lost since the frame before it. */
    bool after_loss;
    /** Its RTP timestamp, on the 90 kHz clock. */
    std::uint32_t timestamp;
    /** When its last packet came, on now_ms()'s clock. */
    std::uint64_t arrived_ms;
    /** When to show it for the picture to match the sound, on the same clock. */
    std::uint64_t show_at_ms;
};

/** One packet to send, valid inside the function it is given to. */
struct VideoPacket {
    const std::uint8_t *data;
    std::size_t len;
    std::string_view destination;
    /** Which socket it leaves from, by its port: the video's, or the one after it for RTCP. */
    std::uint32_t from_port;
    /** UDP, or TCP or TLS for bytes to write on that socket's connection to the TURN server. */
    sipral_transport_t protocol;
};

/** What became of a frame given to Video::send_frame. */
enum class VideoSent {
    /** On its way, paced. */
    queued,
    /** Dropped: more waits already than leaves at the encoder's bit rate. A keyframe is asked for next. */
    too_fast,
    /** Dropped: the direction does not send, the video has no keys or no path yet, or it is over. */
    not_sending,
};

/** What Video::serve hands out, on the thread that called it. A picture whose function is empty is
 * dropped. */
struct VideoHandlers {
    /** Send this on its socket. */
    std::function<void(const VideoPacket &)> send;
    /** A frame of the far end's, for the decoder. */
    std::function<void(Picture &&)> picture;
    /** The far end needs a keyframe: the encoder's next frame should be one. Said when frames can go too. */
    std::function<void()> keyframe_wanted;
    /** What the encoder is to aim for, in bits a second, once Video::adapt_bit_rate was called. */
    std::function<void(std::uint32_t)> bit_rate;
};

/** What Video::serve left. */
struct VideoDue {
    /** Whether the video is over: it is not to be served again. */
    bool ended = false;
    /** Whether the stack is to be polled at once: the far end is asked for a keyframe by SIP. */
    bool poll_stack = false;
    /** How long until something may be due, in milliseconds; empty when only a datagram or a frame makes it so. */
    std::optional<std::uint64_t> wait_ms;
};

namespace detail {

inline sipral_video_config_t video_config(const VideoOptions &options)
{
    sipral_video_config_t config{};
    config.size = sizeof config;
    config.address = options.address.data();
    config.address_len = options.address.size();
    config.codecs = options.codecs.empty() ? nullptr : options.codecs.data();
    config.codecs_len = options.codecs.size();
    config.h264_profile_level_id = options.h264_profile_level_id;
    config.h264_input = options.h264_input;
    config.direction = options.direction;
    return config;
}

/** A sipral_video_packet_t and the room it writes into. */
class PacketRoom {
public:
    PacketRoom() : data_(SIPRAL_MEDIA_PACKET_BYTES), destination_(SIPRAL_ADDRESS_BYTES) {}

    sipral_video_packet_t *fresh()
    {
        packet_ = sipral_video_packet_t{};
        packet_.size = sizeof packet_;
        packet_.data = data_.data();
        packet_.capacity = data_.size();
        packet_.destination = destination_.data();
        packet_.destination_capacity = destination_.size();
        return &packet_;
    }
    const sipral_video_packet_t &raw() const noexcept { return packet_; }
    VideoPacket packet() const
    {
        return {packet_.data, packet_.len, std::string_view(packet_.destination, packet_.destination_len),
                packet_.from_port, packet_.protocol};
    }

private:
    std::vector<std::uint8_t> data_;
    std::vector<char> destination_;
    sipral_video_packet_t packet_{};
};

} // namespace detail

/** A call's running video, from SIPRAL_VIDEO_CHANGE_STARTED until it ends; Call::video() gives it, and the
 * handle is released with the object. The application moves its datagrams: what arrives on the video socket
 * or the port after it goes to receive(), and serve() hands out what is to be sent, the far end's pictures
 * and what the encoder is asked. Or the networking component moves them (Stack::attach_video()), and next()
 * hands out the rest. serve() and next() go to one thread at a time; the rest is safe from any. */
class Video {
public:
    explicit Video(Handle video) : video_(video), room_(1 << 16) {}
    Video(const Video &) = delete;
    Video &operator=(const Video &) = delete;
    Video(Video &&other) noexcept
        : video_(std::exchange(other.video_, SIPRAL_HANDLE_NONE)), packet_(std::move(other.packet_)),
          room_(std::move(other.room_)) {}
    Video &operator=(Video &&other) noexcept
    {
        std::swap(video_, other.video_);
        std::swap(packet_, other.packet_);
        std::swap(room_, other.room_);
        return *this;
    }
    ~Video()
    {
        if (video_ != SIPRAL_HANDLE_NONE) {
            sipral_video_release(video_);
        }
    }

    Handle handle() const noexcept { return video_; }

    /** What it runs with now: codec, direction, whether it sends and is encrypted, what the far end decodes. */
    sipral_video_info_t info() const
    {
        sipral_video_info_t info{};
        info.size = sizeof info;
        detail::check(sipral_video_info(video_, &info), "sipral_video_info");
        return info;
    }

    /** What it has counted since it started; once it is over, what it had counted by then. */
    sipral_video_stats_t statistics() const
    {
        sipral_video_stats_t stats{};
        stats.size = sizeof stats;
        detail::check(sipral_video_statistics(video_, &stats), "sipral_video_statistics");
        return stats;
    }

    /** The H.264 parameter sets out of the far end's description, as Annex B; empty when it gave none. */
    std::vector<std::uint8_t> parameter_sets() const
    {
        std::vector<std::uint8_t> sets;
        std::size_t needed = 0;
        sipral_status_t status = sipral_video_parameter_sets(video_, nullptr, 0, &needed);
        while (status == SIPRAL_STATUS_BUFFER_TOO_SMALL) {
            sets.resize(needed);
            status = sipral_video_parameter_sets(video_, sets.data(), sets.size(), &needed);
        }
        detail::check(status, "sipral_video_parameter_sets");
        sets.resize(needed);
        return sets;
    }

    /** One encoded frame, captured at `captured_ms` on now_ms()'s clock; serve() then has its packets. The
     * first H.264 keyframe carries its parameter sets: one with none before it is INVALID_ARGUMENT. */
    VideoSent send_frame(const std::uint8_t *data, std::size_t len, std::uint64_t captured_ms = now_ms())
    {
        sipral_status_t status = sipral_video_send_frame(video_, data, len, captured_ms, nullptr);
        if (status == SIPRAL_STATUS_WRONG_STATE || status == SIPRAL_STATUS_STALE_HANDLE) {
            return VideoSent::not_sending;
        }
        if (status == SIPRAL_STATUS_EXHAUSTED) {
            return VideoSent::too_fast;
        }
        detail::check(status, "sipral_video_send_frame");
        return VideoSent::queued;
    }

    /** Have the far end's reports settle the encoder's bit rate, up to `most`: VideoHandlers::bit_rate. */
    void adapt_bit_rate(std::uint32_t most)
    {
        detail::check(sipral_video_adapt_bit_rate(video_, most, now_ms()), "sipral_video_adapt_bit_rate");
    }
    /** What an encoder that does not follow adapt_bit_rate() is set to, so that its frames are paced to match. */
    void set_bit_rate(std::uint32_t bits_per_second)
    {
        detail::check(sipral_video_set_bit_rate(video_, bits_per_second, now_ms()), "sipral_video_set_bit_rate");
    }
    /** Ask the far end for a keyframe, after a decoder failed or was made anew. */
    void request_keyframe()
    {
        detail::check(sipral_video_request_keyframe(video_, now_ms()), "sipral_video_request_keyframe");
    }

    /** A datagram that arrived on the video socket or the port after it, from `from`, whatever it is; true
     * when it was this video's. serve() next. */
    bool receive(const std::uint8_t *data, std::size_t len, std::string_view from)
    {
        std::uint32_t taken = 0;
        return sipral_video_receive(video_, data, len, from.data(), from.size(), now_ms(), &taken) ==
                   SIPRAL_STATUS_OK &&
               taken != 0;
    }

    /** Hand out what arrived and what is due. Call once there is a video, after each receive(), send_frame()
     * and request, after each change told of it, and when the wait it returned has passed. */
    VideoDue serve(const VideoHandlers &handlers)
    {
        VideoDue due;
        for (;;) {
            if (!next(handlers)) {
                due.ended = true;
                return due;
            }
            for (;;) {
                sipral_status_t status = sipral_video_poll_transmit(video_, now_ms(), packet_.fresh());
                if (status == SIPRAL_STATUS_WRONG_STATE || status == SIPRAL_STATUS_STALE_HANDLE) {
                    due.ended = true;
                    return due;
                }
                detail::check(status, "sipral_video_poll_transmit");
                due.poll_stack = due.poll_stack || packet_.raw().poll_stack != 0;
                if (packet_.raw().len == 0) {
                    break;
                }
                if (handlers.send) {
                    handlers.send(packet_.packet());
                }
            }
            if (packet_.raw().has_news == 0) {
                if (packet_.raw().has_deadline != 0) {
                    due.wait_ms = packet_.raw().next_poll_in_ms;
                }
                return due;
            }
        }
    }

    /** The part of serve() that sends nothing, for a video Stack::attach_video() gave to the networking
     * component: hand out what arrived and what the encoder is asked, after every Stack::run(). Whether the
     * video goes on. */
    bool next(const VideoHandlers &handlers)
    {
        for (;;) {
            sipral_video_frame_t frame{};
            frame.size = sizeof frame;
            frame.data = room_.data();
            frame.capacity = room_.size();
            sipral_status_t status = sipral_video_next(video_, &frame);
            if (status == SIPRAL_STATUS_BUFFER_TOO_SMALL) {
                room_.resize(frame.len + frame.len / 2);
                continue;
            }
            if (status == SIPRAL_STATUS_WRONG_STATE || status == SIPRAL_STATUS_STALE_HANDLE) {
                return false;
            }
            detail::check(status, "sipral_video_next");
            if (frame.kind == SIPRAL_VIDEO_NEWS_NONE) {
                return true;
            }
            if (frame.kind == SIPRAL_VIDEO_NEWS_FRAME && handlers.picture) {
                handlers.picture(Picture{std::vector<std::uint8_t>(frame.data, frame.data + frame.len), frame.codec,
                                         frame.keyframe != 0, frame.after_loss != 0, frame.timestamp,
                                         frame.arrived_ms, frame.show_at_ms});
            } else if (frame.kind == SIPRAL_VIDEO_NEWS_KEYFRAME_REQUESTED && handlers.keyframe_wanted) {
                handlers.keyframe_wanted();
            } else if (frame.kind == SIPRAL_VIDEO_NEWS_BIT_RATE && handlers.bit_rate) {
                handlers.bit_rate(frame.bit_rate);
            }
        }
    }

private:
    Handle video_;
    detail::PacketRoom packet_;
    std::vector<std::uint8_t> room_;
};

/** What a stack is made with (sipral_stack_config_t, the members most programs set). */
struct StackOptions {
    /** Where its main transport listens, `host:port`. */
    std::string bind_address = "0.0.0.0:0";
    sipral_transport_t transport = SIPRAL_TRANSPORT_UDP;
    /** Called for every event, on the thread inside poll() or run(). */
    std::function<void(const Event &)> on_event;
    /** Called for what becomes of each call's video, on the same thread, after the events: its call, a
     * change such as SIPRAL_VIDEO_CHANGE_STARTED, and why for SIPRAL_VIDEO_CHANGE_FAILED. */
    std::function<void(const sipral_video_event_t &)> on_video;
    /** ICE for every call (SIPRAL_ICE_OFFERED or _REQUIRED); zero for none. */
    sipral_ice_t ice = static_cast<sipral_ice_t>(0);
    /** SIPRAL_NAT_STUN asks stun_server, `host:port`, where each socket appears from (06-nat.md). */
    sipral_nat_t nat = static_cast<sipral_nat_t>(0);
    std::string stun_server;
    /** A TURN server, `host:port`, relaying every media socket, its credential, and how it is reached. */
    std::string turn_server;
    std::string turn_username;
    std::string turn_password;
    sipral_transport_t turn_transport = static_cast<sipral_transport_t>(0);
};

/** What an account is made with (sipral_account_config_t, the members most programs set). */
struct AccountOptions {
    std::string aor;
    std::string registrar;
    std::string contact;
    /** Where to send, `host:port`, when it is known; otherwise server_uri. */
    std::string registrar_address;
    /** Where to send, when RFC 3263 should find it: `sip:` or `sips:` and a domain. */
    std::string server_uri;
    bool server_naptr = false;
    /** The transport to open toward the server; zero leaves the stack's own. */
    sipral_transport_t stream_protocol = static_cast<sipral_transport_t>(0);
    sipral_srtp_t srtp = static_cast<sipral_srtp_t>(0);
    /** A PBX WebRTC line: DTLS-SRTP on UDP/TLS/RTP/SAVPF, ICE and BUNDLE, whatever srtp says. */
    bool webrtc = false;
    /** Take the mailbox state the server sends with no subscription (SIPRAL_EVENT_KIND_MESSAGES_WAITING with
     * this account and no subscription) rather than refusing it 481; for a PBX that ties the mailbox to the
     * extension. */
    bool unsolicited_mwi = false;
    /** The longest, in seconds, a failed subscription of this account waits before trying again: the wait
     * starts under 30 and doubles per failure up to this. Zero keeps RFC 5626's 1800; under 30 is taken as
     * 30, and the notifier's Retry-After is still honoured above it. */
    std::uint32_t subscription_retry_max_seconds = 0;
    std::string auth_user;
    std::string auth_password;
    /** The same for this account's registration, so that a phone is reachable again soon after a long outage of
     * its registrar; the lower it is, the more a registrar that has just come back is asked at once. */
    std::uint32_t registration_retry_max_seconds = 0;
};

class Stack;

/** A call this program placed or was offered. Ending it is hangup(); the library forgets it after
 * SIPRAL_EVENT_KIND_CALL_ENDED, and the object holds nothing to free. */
class Call {
public:
    Call(Handle stack, Handle call) : stack_(stack), call_(call) {}

    Handle handle() const noexcept { return call_; }

    void answer() { detail::check(sipral_call_answer(stack_, call_, nullptr, 0, now_ms()), "sipral_call_answer"); }
    /** 180 Ringing, for a call that came in and is shown to the person it is for (RFC 3261 §13.3.1.1). */
    void ring() { detail::check(sipral_call_ring(stack_, call_, nullptr, 0, now_ms()), "sipral_call_ring"); }
    void reject(std::uint32_t code = 486)
    {
        detail::check(sipral_call_reject(stack_, call_, code, now_ms()), "sipral_call_reject");
    }
    void hangup() { detail::check(sipral_call_hangup(stack_, call_, now_ms()), "sipral_call_hangup"); }
    void hold() { detail::check(sipral_call_hold(stack_, call_, now_ms()), "sipral_call_hold"); }
    void resume() { detail::check(sipral_call_resume(stack_, call_, now_ms()), "sipral_call_resume"); }
    void send_dtmf(std::string_view digits, sipral_dtmf_t via = SIPRAL_DTMF_RTP, std::uint32_t duration_ms = 100)
    {
        detail::check(sipral_call_send_dtmf(stack_, call_, digits.data(), digits.size(), via, duration_ms, now_ms()),
                      "sipral_call_send_dtmf");
    }
    /** The call's media handle, for the sipral_media_* functions, once media has started. */
    Handle media() const
    {
        Handle out = SIPRAL_HANDLE_NONE;
        detail::check(sipral_call_media(stack_, call_, &out), "sipral_call_media");
        return out;
    }

    /** Whether the far end's last description has video: for a call that came in, whether to answer with
     * some; for a running one without, whether the far end wants it. */
    bool offers_video() const
    {
        std::uint32_t offers = 0;
        detail::check(sipral_call_offers_video(stack_, call_, &offers), "sipral_call_offers_video");
        return offers != 0;
    }
    /** Answer with the audio at `media_address` and the video the call offers, if it offers any. */
    void answer(std::string_view media_address, const VideoOptions &video)
    {
        sipral_call_config_t config = media_at(media_address);
        sipral_video_config_t filmed = detail::video_config(video);
        detail::check(sipral_call_answer_with_video(stack_, call_, &config, &filmed, now_ms()),
                      "sipral_call_answer_with_video");
    }
    /** Ring with the audio and the video already up, for an answer() with both afterwards. */
    void ring(std::string_view media_address, const VideoOptions &video)
    {
        sipral_call_config_t config = media_at(media_address);
        sipral_video_config_t filmed = detail::video_config(video);
        detail::check(sipral_call_ring_media_with_video(stack_, call_, &config, &filmed, now_ms()),
                      "sipral_call_ring_media_with_video");
    }
    /** Offer video in a running call that has none, or take what the far end added
     * (SIPRAL_VIDEO_CHANGE_OFFERED); StackOptions::on_video says what came of it. */
    void add_video(const VideoOptions &video)
    {
        sipral_video_config_t filmed = detail::video_config(video);
        detail::check(sipral_call_add_video(stack_, call_, &filmed, now_ms()), "sipral_call_add_video");
    }
    /** Take the video out and leave the audio. Its socket is still needed for Stack::video_farewells(). */
    void remove_video() { detail::check(sipral_call_remove_video(stack_, call_, now_ms()), "sipral_call_remove_video"); }
    /** Which way pictures may flow: SIPRAL_DIRECTION_RECV_ONLY turns this end's camera off. */
    void direct_video(sipral_direction_t direction)
    {
        detail::check(sipral_call_direct_video(stack_, call_, direction, now_ms()), "sipral_call_direct_video");
    }
    /** Move the video to the socket at `address`, before the sipral_call_media_readdress that moves the audio
     * and tells the far end of both; `public_address` is that socket seen from outside, when known. */
    void move_video(std::string_view address, std::string_view public_address = {})
    {
        detail::check(sipral_call_move_video(stack_, call_, address.data(), address.size(), public_address.data(),
                                             public_address.size()),
                      "sipral_call_move_video");
    }
    /** The call's running video, once SIPRAL_VIDEO_CHANGE_STARTED was told. */
    Video video() const
    {
        Handle out = SIPRAL_HANDLE_NONE;
        detail::check(sipral_call_video(stack_, call_, &out), "sipral_call_video");
        return Video(out);
    }

private:
    static sipral_call_config_t media_at(std::string_view address) noexcept
    {
        sipral_call_config_t config{};
        config.size = sizeof config;
        config.media_address = address.data();
        config.media_address_len = address.size();
        return config;
    }

    Handle stack_;
    Handle call_;
};

/** An account on a stack, removed from it when the object goes. */
class Account {
public:
    Account(const Account &) = delete;
    Account &operator=(const Account &) = delete;
    Account(Account &&other) noexcept
        : stack_(other.stack_), account_(std::exchange(other.account_, SIPRAL_HANDLE_NONE)) {}
    Account &operator=(Account &&other) noexcept
    {
        if (this != &other) {
            release();
            stack_ = other.stack_;
            account_ = std::exchange(other.account_, SIPRAL_HANDLE_NONE);
        }
        return *this;
    }
    ~Account() { release(); }

    Handle handle() const noexcept { return account_; }

    /** Send the REGISTER; SIPRAL_EVENT_KIND_REGISTRATION_CHANGED says how it went. */
    void start_registration()
    {
        detail::check(sipral_account_register(stack_, account_, now_ms()), "sipral_account_register");
    }
    /** Take the binding away at the registrar. */
    void stop_registration()
    {
        detail::check(sipral_account_unregister(stack_, account_, now_ms()), "sipral_account_unregister");
    }
    /** Place a call to `target`, its media described by this stack at `media_address` (`host:port`; with
     * the networking component, what Stack::open_media() gave). */
    Call place_call(std::string_view target, std::string_view media_address)
    {
        sipral_call_config_t config{};
        config.size = sizeof config;
        config.target = target.data();
        config.target_len = target.size();
        config.media_address = media_address.data();
        config.media_address_len = media_address.size();
        Handle call = SIPRAL_HANDLE_NONE;
        detail::check(sipral_call_place(stack_, account_, &config, &call, now_ms()), "sipral_call_place");
        return Call(stack_, call);
    }
    /** The same with video offered beside the audio. SIPRAL_STATUS_NOT_SENT for a request too large for a
     * datagram, as one with ICE may be: place it again once the connection
     * SIPRAL_EVENT_KIND_TRANSPORT_WANTED asks for is open or refused. */
    Call place_call(std::string_view target, std::string_view media_address, const VideoOptions &video)
    {
        sipral_call_config_t config{};
        config.size = sizeof config;
        config.target = target.data();
        config.target_len = target.size();
        config.media_address = media_address.data();
        config.media_address_len = media_address.size();
        sipral_video_config_t filmed = detail::video_config(video);
        Handle call = SIPRAL_HANDLE_NONE;
        detail::check(sipral_call_place_with_video(stack_, account_, &config, &filmed, &call, now_ms()),
                      "sipral_call_place_with_video");
        return Call(stack_, call);
    }

private:
    friend class Stack;
    Account(Handle stack, Handle account) : stack_(stack), account_(account) {}

    void release() noexcept
    {
        if (account_ != SIPRAL_HANDLE_NONE) {
            sipral_account_remove(stack_, account_);
            account_ = SIPRAL_HANDLE_NONE;
        }
    }

    Handle stack_;
    Handle account_;
};

/** A stack, destroyed with the object; its networking component, when started, stopped first. */
class Stack {
public:
    explicit Stack(StackOptions options) : state_(std::make_unique<State>())
    {
        state_->on_event = std::move(options.on_event);
        state_->on_video = std::move(options.on_video);
        state_->bind_address = std::move(options.bind_address);
        auto seed = detail::entropy();
        auto media_seed = detail::entropy();
        sipral_stack_config_t config{};
        config.size = sizeof config;
        config.event_callback = &Stack::deliver;
        config.event_user_data = state_.get();
        config.transport = options.transport;
        config.bind_address = state_->bind_address.data();
        config.bind_address_len = state_->bind_address.size();
        config.entropy = seed.data();
        config.entropy_len = seed.size();
        config.media_seed = media_seed.data();
        config.media_seed_len = media_seed.size();
        auto text = [](const std::string &value) { return value.empty() ? nullptr : value.data(); };
        config.ice = options.ice;
        config.nat = options.nat;
        config.stun_server = text(options.stun_server);
        config.stun_server_len = options.stun_server.size();
        config.turn_server = text(options.turn_server);
        config.turn_server_len = options.turn_server.size();
        config.turn_username = text(options.turn_username);
        config.turn_username_len = options.turn_username.size();
        config.turn_password = text(options.turn_password);
        config.turn_password_len = options.turn_password.size();
        config.turn_transport = options.turn_transport;
        detail::check(sipral_stack_create(&config, &state_->stack), "sipral_stack_create");
    }
    Stack(const Stack &) = delete;
    Stack &operator=(const Stack &) = delete;
    Stack(Stack &&) noexcept = default;
    Stack &operator=(Stack &&other) noexcept
    {
        if (this != &other) {
            release();
            state_ = std::move(other.state_);
        }
        return *this;
    }
    ~Stack() { release(); }

    /** The C handle; SIPRAL_HANDLE_NONE once the object was moved from. */
    Handle handle() const noexcept { return state_ ? state_->stack : SIPRAL_HANDLE_NONE; }

    /** Let the stack do what is due and deliver its events. */
    void poll()
    {
        sipral_poll_result_t result{};
        result.size = sizeof result;
        state_->settle(sipral_stack_poll(state_->stack, now_ms(), &result), "sipral_stack_poll");
    }

    /** The last packets of videos that ended, each from the socket its video had: call after every poll(),
     * and before closing that socket. */
    void video_farewells(const std::function<void(const VideoPacket &)> &send)
    {
        detail::PacketRoom room;
        for (;;) {
            Handle call = SIPRAL_HANDLE_NONE;
            detail::check(sipral_stack_poll_video_farewell(state_->stack, &call, room.fresh()),
                          "sipral_stack_poll_video_farewell");
            if (room.raw().len == 0) {
                return;
            }
            send(room.packet());
        }
    }

    /** Hand this stack's sockets, TLS and lookups to the library (sipral_network_*). */
    void start_network(const NetworkOptions &options)
    {
        sipral_network_config_t config = detail::network_config(options);
        detail::check(sipral_network_start(state_->stack, &config, now_ms()), "sipral_network_start");
        state_->network = true;
    }

    /** With the networking component: a socket for a call's media, its address to place the call with. */
    std::string open_media()
    {
        return detail::text_from(
            [&](char *buffer, std::size_t capacity, std::size_t *needed) {
                return sipral_network_media_open(state_->stack, buffer, capacity, needed);
            },
            "sipral_network_media_open");
    }

    /** Join the socket open_media() gave to `call`'s media, once it has started; its media handle. */
    Handle attach_media(std::string_view address, const Call &call)
    {
        Handle media = call.media();
        detail::check(sipral_network_media_attach(state_->stack, address.data(), address.size(), call.handle(), media),
                      "sipral_network_media_attach");
        return media;
    }

    /** Join a socket open_media() gave, another than the audio's, to `call`'s video, once it has started: run()
     * sends and receives its packets, Video::next() after each has the rest, and Video::serve() is not called.
     * It closes with the call, its video, or after Call::move_video() took that to another. */
    void attach_video(std::string_view address, const Call &call, const Video &video)
    {
        detail::check(sipral_network_video_attach(state_->stack, address.data(), address.size(), call.handle(),
                                                  video.handle()),
                      "sipral_network_video_attach");
    }

    /** One frame of this end's audio for `media`, sent by the networking component. */
    void capture(Handle media, const std::int16_t *samples, std::size_t count)
    {
        detail::check(sipral_network_media_capture(state_->stack, media, now_ms(), samples, count),
                      "sipral_network_media_capture");
    }

    /** Close the socket open_media() gave. */
    void close_media(std::string_view address)
    {
        detail::check(sipral_network_media_close(state_->stack, address.data(), address.size()),
                      "sipral_network_media_close");
    }

    /** One turn of the networking component's loop, waiting at most `wait_ms` for something to arrive. */
    void run(std::uint32_t wait_ms)
    {
        state_->settle(sipral_network_run(state_->stack, now_ms(), wait_ms), "sipral_network_run");
    }

    /** See, change or drop every SIP message on its way out and in; an empty function removes the hook.
     * It runs inside the stack's lock: it must not call into this stack. Safe from any thread, a hook
     * running meanwhile included; while another thread stays inside the stack it is asked again, and
     * what it throws leaves the hook that was there. */
    void set_message_hook(std::function<Verdict(const Hooked &)> hook)
    {
        auto next = hook ? std::make_shared<const std::function<Verdict(const Hooked &)>>(std::move(hook)) : nullptr;
        sipral_status_t status = SIPRAL_STATUS_BUSY;
        for (int tries = 0; tries < 500; ++tries) {
            status = sipral_stack_message_hook(state_->stack, next ? &Stack::ask : nullptr,
                                               next ? state_.get() : nullptr);
            if (status != SIPRAL_STATUS_BUSY) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        detail::check(status, "sipral_stack_message_hook");
        // swapped once the library took the change, never while a running hook reads it
        std::lock_guard<std::mutex> held(state_->hook_lock);
        state_->hook = std::move(next);
    }

    Account add_account(const AccountOptions &options)
    {
        sipral_account_config_t config{};
        config.size = sizeof config;
        auto text = [](const std::string &value) { return value.empty() ? nullptr : value.data(); };
        config.aor = text(options.aor);
        config.aor_len = options.aor.size();
        config.registrar = text(options.registrar);
        config.registrar_len = options.registrar.size();
        config.contact = text(options.contact);
        config.contact_len = options.contact.size();
        config.registrar_address = text(options.registrar_address);
        config.registrar_address_len = options.registrar_address.size();
        config.server_uri = text(options.server_uri);
        config.server_uri_len = options.server_uri.size();
        config.server_naptr = options.server_naptr ? SIPRAL_TOGGLE_ON : SIPRAL_TOGGLE_DEFAULT;
        config.stream_protocol = options.stream_protocol;
        config.srtp = options.srtp;
        config.webrtc = options.webrtc ? SIPRAL_TOGGLE_ON : SIPRAL_TOGGLE_DEFAULT;
        config.unsolicited_mwi = options.unsolicited_mwi ? SIPRAL_TOGGLE_ON : SIPRAL_TOGGLE_DEFAULT;
        config.subscription_retry_max_seconds = options.subscription_retry_max_seconds;
        config.registration_retry_max_seconds = options.registration_retry_max_seconds;
        config.auth_user = text(options.auth_user);
        config.auth_user_len = options.auth_user.size();
        config.auth_password = text(options.auth_password);
        config.auth_password_len = options.auth_password.size();
        Handle account = SIPRAL_HANDLE_NONE;
        detail::check(sipral_account_add(state_->stack, &config, &account), "sipral_account_add");
        return Account(state_->stack, account);
    }

    /** A call an event named, offered or placed. */
    Call call(Handle call) const noexcept { return Call(state_->stack, call); }

private:
    struct State {
        Handle stack = SIPRAL_HANDLE_NONE;
        bool network = false;
        std::string bind_address;
        std::function<void(const Event &)> on_event;
        std::function<void(const sipral_video_event_t &)> on_video;
        /** The hook, read by whichever thread the stack runs on and replaced by any. */
        std::shared_ptr<const std::function<Verdict(const Hooked &)>> hook;
        std::mutex hook_lock;
        /** The first exception a handler threw, rethrown once the library has returned; the
         * events after it are delivered all the same. */
        std::exception_ptr thrown;

        void settle(sipral_status_t status, const char *call)
        {
            tell_videos();
            if (thrown) {
                std::rethrow_exception(std::exchange(thrown, nullptr));
            }
            detail::check(status, call);
        }

        /** Without a handler they stay for sipral_stack_poll_video_event. */
        void tell_videos()
        {
            while (on_video) {
                sipral_video_event_t event{};
                event.size = sizeof event;
                if (sipral_stack_poll_video_event(stack, &event) != SIPRAL_STATUS_OK ||
                    event.change == SIPRAL_VIDEO_CHANGE_NONE) {
                    return;
                }
                try {
                    on_video(event);
                } catch (...) {
                    if (!thrown) {
                        thrown = std::current_exception();
                    }
                }
            }
        }
    };

    static void deliver(const sipral_event_t *event, void *user_data)
    {
        auto *state = static_cast<State *>(user_data);
        if (event == nullptr || !state->on_event) {
            return;
        }
        // the library hands each event over once: one after a throw is still the application's
        try {
            state->on_event(Event(*event));
        } catch (...) {
            if (!state->thrown) {
                state->thrown = std::current_exception();
            }
        }
    }

    static std::uint32_t ask(const sipral_hooked_message_t *hooked, void *user_data)
    {
        auto *state = static_cast<State *>(user_data);
        std::shared_ptr<const std::function<Verdict(const Hooked &)>> hook;
        {
            std::lock_guard<std::mutex> held(state->hook_lock);
            hook = state->hook;
        }
        if (hooked == nullptr || !hook) {
            return SIPRAL_HOOK_KEEP;
        }
        try {
            Hooked message{hooked->direction == SIPRAL_HOOK_OUTGOING, static_cast<sipral_transport_t>(hooked->transport),
                           std::string_view(hooked->remote, hooked->remote_len),
                           std::string_view(reinterpret_cast<const char *>(hooked->message), hooked->message_len)};
            Verdict verdict = (*hook)(message);
            if (verdict.answer() == SIPRAL_HOOK_REPLACE) {
                const std::string &bytes = verdict.replacement();
                if (sipral_hooked_message_replace(reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()) !=
                    SIPRAL_STATUS_OK) {
                    return SIPRAL_HOOK_KEEP;
                }
            }
            return verdict.answer();
        } catch (...) {
            if (!state->thrown) {
                state->thrown = std::current_exception();
            }
            return SIPRAL_HOOK_KEEP;
        }
    }

    void release() noexcept
    {
        if (state_ && state_->stack != SIPRAL_HANDLE_NONE) {
            if (state_->network) {
                sipral_network_stop(state_->stack);
            }
            if (state_->hook) {
                sipral_stack_message_hook(state_->stack, nullptr, nullptr);
            }
            sipral_stack_destroy(state_->stack);
            state_->stack = SIPRAL_HANDLE_NONE;
        }
    }

    std::unique_ptr<State> state_;
};

} // namespace sipral

#endif

/* SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
 * Copyright (c) 2026 Sipral
 *
 * Video through the C++ layer, over POSIX sockets on loopback: a call
 * between two stacks, with pictures both ways, the camera off and on,
 * the video taken out and added again, moved to another socket, and one
 * offered to an end that takes none; a call whose sockets are the
 * library's own, where it was built with its networking component; then one
 * to the harness's picture echo, named by SIPRAL_VIDEO_ECHO, whose pictures
 * come back as they left.
 * The pictures only look like H.264.
 *
 * Exits 0 when every check holds; prints each one that did not.
 */
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "include/sipral.hpp"

namespace {

using Bytes = std::vector<std::uint8_t>;

int failures = 0;

void expect(bool holds, const char *what)
{
    if (!holds) {
        std::fprintf(stderr, "video.cpp: %s\n", what);
        ++failures;
    }
}

/** A UDP socket on loopback, closed with the object. */
class Socket {
public:
    explicit Socket(std::uint16_t port = 0) : fd_(::socket(AF_INET, SOCK_DGRAM, 0))
    {
        sockaddr_in at = loopback(port);
        socklen_t len = sizeof at;
        if (fd_ < 0 || ::bind(fd_, reinterpret_cast<sockaddr *>(&at), len) != 0 ||
            ::getsockname(fd_, reinterpret_cast<sockaddr *>(&at), &len) != 0) {
            return;
        }
        // room for a large picture's packets
        const int room = 1 << 20;
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
        ::fcntl(fd_, F_SETFL, O_NONBLOCK);
        port_ = ntohs(at.sin_port);
    }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
    ~Socket()
    {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    int fd() const { return fd_; }
    std::uint16_t port() const { return port_; }
    std::string address() const { return "127.0.0.1:" + std::to_string(port_); }

    void send(const std::uint8_t *data, std::size_t len, std::string_view to) const
    {
        sockaddr_in at = loopback(static_cast<std::uint16_t>(std::stoi(std::string(to.substr(to.rfind(':') + 1)))));
        ::sendto(fd_, data, len, 0, reinterpret_cast<const sockaddr *>(&at), sizeof at);
    }

    /** Each datagram waiting, with where it came from. */
    void drain(const std::function<void(const std::uint8_t *, std::size_t, const std::string &)> &take) const
    {
        std::uint8_t data[2048];
        sockaddr_in from{};
        socklen_t len = sizeof from;
        ssize_t got;
        while ((got = ::recvfrom(fd_, data, sizeof data, 0, reinterpret_cast<sockaddr *>(&from), &len)) >= 0) {
            take(data, static_cast<std::size_t>(got), "127.0.0.1:" + std::to_string(ntohs(from.sin_port)));
            len = sizeof from;
        }
    }

private:
    static sockaddr_in loopback(std::uint16_t port)
    {
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_port = htons(port);
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return at;
    }

    int fd_;
    std::uint16_t port_ = 0;
};

/** A video's socket and the one after it. */
struct Pair {
    std::unique_ptr<Socket> rtp;
    std::unique_ptr<Socket> rtcp;

    Pair()
    {
        do {
            rtp = std::make_unique<Socket>();
            rtcp = std::make_unique<Socket>(static_cast<std::uint16_t>(rtp->port() + 1));
        } while (rtp->port() % 2 != 0 || rtcp->port() == 0);
    }
};

/** One end: a stack, its sockets, one call and its video, served on one thread. */
struct Phone {
    Socket sip;
    Socket audio;
    std::vector<Pair> pairs;
    std::vector<sipral_video_event_t> told;
    sipral::Handle arrived = SIPRAL_HANDLE_NONE;
    bool confirmed = false;
    bool changed = false;
    std::optional<sipral::Video> video;
    std::vector<sipral::Picture> pictures;
    int wanted = 0;
    std::vector<std::uint32_t> rates;
    std::uint64_t due = 0;
    sipral::Stack stack;
    sipral::Account account;
    std::optional<sipral::Call> call;
    sipral::VideoHandlers handlers;

    explicit Phone(const std::string &server) : stack(options()), account(stack.add_account(line(server)))
    {
        handlers.send = [this](const sipral::VideoPacket &packet) { send(packet); };
        handlers.picture = [this](sipral::Picture &&picture) { pictures.push_back(std::move(picture)); };
        handlers.keyframe_wanted = [this] { ++wanted; };
        handlers.bit_rate = [this](std::uint32_t rate) { rates.push_back(rate); };
    }

    sipral::StackOptions options()
    {
        sipral::StackOptions made;
        made.bind_address = sip.address();
        made.on_event = [this](const sipral::Event &event) {
            if (event.kind() == SIPRAL_EVENT_KIND_INCOMING_CALL) {
                arrived = event.call();
            } else if (event.kind() == SIPRAL_EVENT_KIND_CALL_CONFIRMED) {
                confirmed = true;
            } else if (event.kind() == SIPRAL_EVENT_KIND_SESSION_CHANGED) {
                changed = true;
            }
        };
        made.on_video = [this](const sipral_video_event_t &event) { told.push_back(event); };
        return made;
    }

    sipral::AccountOptions line(const std::string &server)
    {
        sipral::AccountOptions made;
        made.aor = "sip:phone@127.0.0.1";
        made.contact = "sip:phone@" + sip.address();
        made.registrar_address = server;
        return made;
    }

    /** A fresh pair, described. */
    sipral::VideoOptions filmed()
    {
        pairs.emplace_back();
        sipral::VideoOptions made;
        made.address = pairs.back().rtp->address();
        return made;
    }

    void send(const sipral::VideoPacket &packet)
    {
        for (const auto &pair : pairs) {
            for (const auto *socket : {pair.rtp.get(), pair.rtcp.get()}) {
                if (socket->port() == packet.from_port) {
                    socket->send(packet.data, packet.len, packet.destination);
                    return;
                }
            }
        }
        expect(false, "a packet leaves from a port of no socket");
    }

    int count(sipral_video_change_t change) const
    {
        return static_cast<int>(std::count_if(told.begin(), told.end(), [&](const auto &one) { return one.change == change; }));
    }

    void serve()
    {
        sip.drain([this](const std::uint8_t *data, std::size_t len, const std::string &from) {
            const std::string to = sip.address();
            sipral_stack_receive_datagram(stack.handle(), SIPRAL_TRANSPORT_MAIN, data, len, from.data(), from.size(),
                                          to.data(), to.size(), sipral::now_ms());
        });
        const std::size_t before = told.size();
        stack.poll();
        for (std::size_t at = before; at < told.size(); ++at) {
            if (told[at].change == SIPRAL_VIDEO_CHANGE_STARTED) {
                video.emplace(call->video());
            } else if (told[at].change == SIPRAL_VIDEO_CHANGE_ENDED) {
                video.reset();
            }
        }
        std::vector<std::uint8_t> data(65536);
        std::vector<char> destination(SIPRAL_ADDRESS_BYTES);
        for (;;) {
            sipral_transmit_t transmit{};
            transmit.size = sizeof transmit;
            transmit.data = data.data();
            transmit.capacity = data.size();
            transmit.destination = destination.data();
            transmit.destination_capacity = destination.size();
            if (sipral_stack_poll_transmit(stack.handle(), &transmit) != SIPRAL_STATUS_OK || transmit.len == 0) {
                break;
            }
            sip.send(data.data(), transmit.len, std::string_view(destination.data(), transmit.destination_len));
        }
        stack.video_farewells(handlers.send);
        if (video) {
            for (const auto &pair : pairs) {
                for (const auto *socket : {pair.rtp.get(), pair.rtcp.get()}) {
                    socket->drain([this](const std::uint8_t *in, std::size_t len, const std::string &from) {
                        video->receive(in, len, from);
                    });
                }
            }
            sipral::VideoDue left = video->serve(handlers);
            due = left.wait_ms ? sipral::now_ms() + *left.wait_ms : UINT64_MAX;
        }
    }
};

/** Serve both ends until `held`, waiting on their sockets. */
bool until(std::vector<Phone *> phones, const std::function<bool()> &held, std::uint64_t patience_ms = 15000)
{
    const std::uint64_t deadline = sipral::now_ms() + patience_ms;
    while (sipral::now_ms() < deadline) {
        std::vector<pollfd> sockets;
        std::uint64_t wait = 10;
        for (Phone *phone : phones) {
            phone->serve();
            sockets.push_back({phone->sip.fd(), POLLIN, 0});
            if (phone->video) {
                const std::uint64_t now = sipral::now_ms();
                wait = std::min(wait, phone->due > now ? phone->due - now : 0);
                for (const auto &pair : phone->pairs) {
                    sockets.push_back({pair.rtp->fd(), POLLIN, 0});
                    sockets.push_back({pair.rtcp->fd(), POLLIN, 0});
                }
            }
        }
        if (held()) {
            return true;
        }
        ::poll(sockets.data(), static_cast<nfds_t>(sockets.size()), static_cast<int>(wait));
    }
    return false;
}

/** A keyframe. One of 3000 bytes takes more than a packet: a source is believed after two in a row (RFC 3550
 * A.1). */
Bytes keyframe(std::uint8_t fill, std::size_t size = 3000)
{
    Bytes out = {0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2, 0, 0, 0, 1, 0x65};
    out.insert(out.end(), size, fill | 0x80);
    return out;
}

sipral::VideoSent send(Phone &phone, const Bytes &frame)
{
    return phone.video->send_frame(frame.data(), frame.size());
}

/** Whether a keyframe arrives on the other side as it was sent. */
bool crosses(Phone &from, Phone &to, std::uint8_t fill, std::size_t size = 3000)
{
    const Bytes frame = keyframe(fill, size);
    return send(from, frame) == sipral::VideoSent::queued && until({&from, &to}, [&] {
               return !to.pictures.empty() && to.pictures.back().data == frame && to.pictures.back().keyframe;
           });
}

/** Alice calls Bob, who answers with `video` or none, both confirmed. */
bool connect(Phone &alice, Phone &bob, bool takes)
{
    alice.call = alice.account.place_call("sip:phone@" + bob.sip.address(), alice.audio.address(), alice.filmed());
    if (!until({&alice, &bob}, [&] { return bob.arrived != SIPRAL_HANDLE_NONE; })) {
        return false;
    }
    bob.call = bob.stack.call(bob.arrived);
    expect(bob.call->offers_video(), "the offer of video was not seen");
    if (takes) {
        bob.call->ring(bob.audio.address(), bob.filmed());
        bob.call->answer(bob.audio.address(), [&] {
            sipral::VideoOptions rung;
            rung.address = bob.pairs.back().rtp->address();
            return rung;
        }());
    } else {
        const std::string audio = bob.audio.address();
        sipral::detail::check(
            sipral_call_answer_media(bob.stack.handle(), bob.arrived, audio.data(), audio.size(), sipral::now_ms()),
            "sipral_call_answer_media");
    }
    return until({&alice, &bob}, [&] { return alice.confirmed && bob.confirmed; });
}

void between_two_stacks()
{
    Phone bob("127.0.0.1:9");
    Phone alice(bob.sip.address());
    std::vector<Phone *> both = {&alice, &bob};
    if (!connect(alice, bob, true) || !until(both, [&] { return alice.video && bob.video; })) {
        expect(false, "the video of a call between two stacks never started");
        return;
    }
    const sipral_video_info_t info = alice.video->info();
    expect(info.codec == SIPRAL_VIDEO_CODEC_H264 && info.sending == 1 && info.h264_send_level == 31,
           "the video does not run as agreed");
    expect(alice.video->parameter_sets().empty(), "parameter sets nobody described");
    expect(until(both, [&] { return alice.wanted > 0; }), "the first keyframe was never asked for");
    alice.video->set_bit_rate(4000000);
    expect(crosses(alice, bob, 1), "a picture did not cross");
    // larger than the room a picture is first read into
    expect(crosses(alice, bob, 2, 90000), "a large picture did not cross");
    expect(crosses(bob, alice, 3), "a picture did not cross back");
    const sipral::Picture &last = alice.pictures.back();
    expect(last.codec == SIPRAL_VIDEO_CODEC_H264 && last.show_at_ms >= last.arrived_ms &&
               last.arrived_ms <= sipral::now_ms(),
           "a picture's times are not on this clock");

    const int wanted = alice.wanted;
    bob.video->request_keyframe();
    expect(until(both, [&] { return alice.wanted > wanted; }), "the keyframe asked for was never heard of");
    alice.video->adapt_bit_rate(900000);
    expect(until(both, [&] { return !alice.rates.empty(); }) && alice.rates.front() == 300000,
           "no bit rate was said");
    try {
        const Bytes bare = {0, 0, 0, 1, 0x65, 0x80};
        bob.video->send_frame(bare.data(), 0);
        expect(false, "bytes that are no frame were taken");
    } catch (const sipral::Error &refused) {
        expect(refused.status() == SIPRAL_STATUS_INVALID_ARGUMENT, "no frame is not INVALID_ARGUMENT");
    }
    bool refused = false;
    for (int at = 0; at < 40; ++at) {
        refused = refused || send(alice, keyframe(1, 30000)) == sipral::VideoSent::too_fast;
    }
    expect(refused, "forty frames at once were all taken");

    // the camera off, and on again
    alice.call->direct_video(SIPRAL_DIRECTION_RECV_ONLY);
    expect(until(both, [&] { return alice.count(SIPRAL_VIDEO_CHANGE_CHANGED) == 1; }), "the camera never went off");
    expect(send(alice, keyframe(1)) == sipral::VideoSent::not_sending, "a frame was taken with the camera off");
    alice.call->direct_video(SIPRAL_DIRECTION_SEND_RECV);
    expect(until(both, [&] { return alice.count(SIPRAL_VIDEO_CHANGE_CHANGED) == 2; }), "the camera never came back");

    // to other sockets, the audio's with it
    Socket audio;
    const std::string moved = audio.address();
    alice.call->move_video(alice.filmed().address);
    alice.changed = false;
    sipral::detail::check(sipral_call_media_readdress(alice.stack.handle(), alice.call->handle(), moved.data(),
                                                      moved.size(), nullptr, 0, sipral::now_ms()),
                          "sipral_call_media_readdress");
    expect(until(both, [&] { return alice.changed; }), "the move was never agreed");
    alice.pairs.erase(alice.pairs.begin());
    expect(crosses(bob, alice, 4), "no picture came to the new socket");

    // out of the call, and back in at the other end's word
    std::optional<sipral::Video> gone = std::move(alice.video);
    alice.video.reset();
    alice.call->remove_video();
    expect(until(both, [&] {
               return alice.count(SIPRAL_VIDEO_CHANGE_ENDED) == 1 && bob.count(SIPRAL_VIDEO_CHANGE_ENDED) == 1;
           }),
           "the video never left the call");
    expect(gone->statistics().frames_sent >= 2 && gone->serve({}).ended &&
               gone->send_frame(keyframe(1).data(), 3021) == sipral::VideoSent::not_sending,
           "a video that is over does not say so");
    bob.call->add_video(bob.filmed());
    expect(until(both, [&] { return alice.count(SIPRAL_VIDEO_CHANGE_OFFERED) == 1; }), "the video was never offered");
    for (bool taken = false; !taken;) {
        try {
            alice.call->add_video(alice.filmed());
            taken = true;
        } catch (const sipral::Error &busy) {
            // the far end's change is still being answered
            alice.pairs.pop_back();
            if (busy.status() != SIPRAL_STATUS_WRONG_STATE || !until(both, [once = 0]() mutable { return ++once > 1; })) {
                throw;
            }
        }
    }
    expect(until(both, [&] { return alice.video && bob.video; }) && crosses(alice, bob, 5),
           "no picture crossed once the video was back");
}

void refused()
{
    Phone bob("127.0.0.1:9");
    Phone alice(bob.sip.address());
    expect(connect(alice, bob, false) &&
               until({&alice, &bob}, [&] { return alice.count(SIPRAL_VIDEO_CHANGE_REFUSED) == 1; }),
           "an end that takes no video did not refuse it");
    expect(!alice.video, "refused video runs");
    alice.call->remove_video();
}

/** One end with no socket of its own: the networking component's loop, one call and its video. */
struct Carried {
    std::string sip = Socket().address();
    std::vector<sipral_video_event_t> told;
    sipral::Handle arrived = SIPRAL_HANDLE_NONE;
    std::vector<sipral::Picture> pictures;
    int wanted = 0;
    bool over = false;
    std::string audio;
    std::string film;
    sipral::VideoHandlers handlers;
    sipral::Stack stack;
    sipral::Account account;
    std::optional<sipral::Call> call;
    std::optional<sipral::Video> video;
    sipral::Handle media = SIPRAL_HANDLE_NONE;

    explicit Carried(const std::string &server) : stack(options()), account(stack.add_account(line(server)))
    {
        handlers.picture = [this](sipral::Picture &&picture) { pictures.push_back(std::move(picture)); };
        handlers.keyframe_wanted = [this] { ++wanted; };
        stack.start_network(sipral::NetworkOptions());
        audio = stack.open_media();
        film = stack.open_media();
    }
    ~Carried()
    {
        if (media != SIPRAL_HANDLE_NONE) {
            sipral_media_release(media);
        }
    }

    sipral::StackOptions options()
    {
        sipral::StackOptions made;
        made.bind_address = sip;
        made.on_event = [this](const sipral::Event &event) {
            if (event.kind() == SIPRAL_EVENT_KIND_INCOMING_CALL) {
                arrived = event.call();
            } else if (event.kind() == SIPRAL_EVENT_KIND_CALL_ENDED) {
                over = true;
            }
        };
        made.on_video = [this](const sipral_video_event_t &event) { told.push_back(event); };
        return made;
    }

    sipral::AccountOptions line(const std::string &server)
    {
        sipral::AccountOptions made;
        made.aor = "sip:phone@127.0.0.1";
        made.contact = "sip:phone@" + sip;
        made.registrar_address = server;
        return made;
    }

    sipral::VideoOptions filmed() const
    {
        sipral::VideoOptions made;
        made.address = film;
        return made;
    }

    void serve()
    {
        const std::size_t before = told.size();
        stack.run(2);
        for (std::size_t at = before; at < told.size(); ++at) {
            if (told[at].change == SIPRAL_VIDEO_CHANGE_STARTED) {
                if (media == SIPRAL_HANDLE_NONE) {
                    media = stack.attach_media(audio, *call);
                }
                video.emplace(call->video());
                stack.attach_video(film, *call, *video);
            } else if (told[at].change == SIPRAL_VIDEO_CHANGE_ENDED) {
                video.reset();
            }
        }
        if (video) {
            video->next(handlers);
        }
    }
};

/** Whether a socket could be bound at `address`: the component's there is closed. */
bool closed(const std::string &address)
{
    const auto port = static_cast<std::uint16_t>(std::stoi(address.substr(address.rfind(':') + 1)));
    return Socket(port).port() == port && Socket(static_cast<std::uint16_t>(port + 1)).port() == port + 1;
}

void over_the_component()
{
    if (!sipral::has_network()) {
        try {
            Carried lone("127.0.0.1:9");
            expect(false, "a build without the networking component started it");
        } catch (const sipral::Error &refused) {
            expect(refused.status() == SIPRAL_STATUS_NOT_SUPPORTED, "no networking component is not NOT_SUPPORTED");
        }
        return;
    }
    Carried bob("127.0.0.1:9");
    Carried alice(bob.sip);
    const auto until = [&](const std::function<bool()> &held) {
        const std::uint64_t deadline = sipral::now_ms() + 15000;
        while (!held() && sipral::now_ms() < deadline) {
            alice.serve();
            bob.serve();
        }
        return held();
    };
    const auto crosses = [&](Carried &from, Carried &to, std::uint8_t fill, std::size_t size) {
        const Bytes frame = keyframe(fill, size);
        return from.video->send_frame(frame.data(), frame.size()) == sipral::VideoSent::queued &&
               until([&] { return !to.pictures.empty() && to.pictures.back().data == frame; });
    };
    alice.call = alice.account.place_call("sip:phone@" + bob.sip, alice.audio, alice.filmed());
    if (!until([&] { return bob.arrived != SIPRAL_HANDLE_NONE; })) {
        expect(false, "the component carried no call");
        return;
    }
    bob.call = bob.stack.call(bob.arrived);
    bob.call->answer(bob.audio, bob.filmed());
    if (!until([&] { return alice.video && bob.video && alice.wanted > 0 && bob.wanted > 0; })) {
        expect(false, "the video the component carries never started");
        return;
    }
    alice.video->set_bit_rate(4000000);
    expect(crosses(alice, bob, 1, 90000) && crosses(bob, alice, 2, 3000), "the component lost a picture");
    const int wanted = alice.wanted;
    bob.video->request_keyframe();
    expect(until([&] { return alice.wanted > wanted; }), "the component carried no request for a keyframe");
    alice.call->hangup();
    expect(until([&] { return bob.over && closed(alice.film) && closed(bob.film); }),
           "the component left a video's sockets open");
}

void echoed()
{
    const char *tool = std::getenv("SIPRAL_VIDEO_ECHO");
    if (tool == nullptr) {
        expect(false, "SIPRAL_VIDEO_ECHO names the harness: cargo build -p sipral-interop --features video");
        return;
    }
    const std::string there = Socket().address();
    int out[2];
    if (::pipe(out) != 0) {
        expect(false, "no pipe");
        return;
    }
    const pid_t echo = ::fork();
    if (echo == 0) {
        ::dup2(out[1], STDOUT_FILENO);
        ::close(out[0]);
        ::close(out[1]);
        ::execl(tool, tool, "--video-echo", there.c_str(), static_cast<char *>(nullptr));
        ::_exit(127);
    }
    ::close(out[1]);
    char ready[256];
    pollfd line = {out[0], POLLIN, 0};
    const bool up = echo > 0 && ::poll(&line, 1, 15000) == 1 && ::read(out[0], ready, sizeof ready) > 0;
    expect(up, "the echo never came up");
    if (up) {
        Phone phone(there);
        phone.call = phone.account.place_call("sip:echo@" + there, phone.audio.address(), phone.filmed());
        expect(until({&phone}, [&] { return phone.video.has_value(); }), "the echo's video never started");
        for (std::uint8_t at = 1; phone.video && at <= 10; ++at) {
            const Bytes frame = keyframe(at);
            const auto back = [&] { return !phone.pictures.empty() && phone.pictures.back().data == frame; };
            // like an encoder, which goes on: the echo drops what comes before the ACK that brings its call up
            const std::uint64_t patience = sipral::now_ms() + 15000;
            while (!back() && sipral::now_ms() < patience) {
                send(phone, frame);
                until({&phone}, back, 500);
            }
            expect(back(), "a picture did not come back from the echo as it left");
        }
    }
    if (echo > 0) {
        ::kill(echo, SIGKILL);
        ::waitpid(echo, nullptr, 0);
    }
    ::close(out[0]);
}

} // namespace

int main()
{
    try {
        between_two_stacks();
        refused();
        over_the_component();
        echoed();
    } catch (const std::exception &thrown) {
        std::fprintf(stderr, "video.cpp: %s\n", thrown.what());
        ++failures;
    }
    if (failures == 0) {
        std::printf("video.cpp: every check held\n");
    }
    return failures == 0 ? 0 : 1;
}

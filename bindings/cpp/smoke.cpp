/* SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
 * Copyright (c) 2026 Sipral
 *
 * The C++ layer, compiled the way an integrator compiles it (C++17, warnings
 * fatal) and run against the shared library: a refused stack is an Error
 * with its status, an account goes with its object, a call's INVITE passes a
 * message hook that adds a header, a hook that throws keeps the message
 * and has its exception come out of the next poll(), a handler that throws
 * on one call still hears the next, an account that is a
 * WebRTC line offers DTLS-SRTP on UDP/TLS/RTP/SAVPF, one that takes a
 * PBX's unasked mailbox state reads it, one that limits its registration's
 * retries waits no longer, the far end's report is read out of its own
 * members, and a call that came in is rung with 180 Ringing.
 *
 * Exits 0 when every check holds; prints each one that did not.
 */
#include <cstdint>
#include <cstdio>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "include/sipral.hpp"

namespace {

int failures = 0;

void expect(bool holds, const char *what)
{
    if (!holds) {
        std::fprintf(stderr, "smoke.cpp: %s\n", what);
        ++failures;
    }
}

/** Every message the stack wants written, drained. */
std::vector<std::string> sent(sipral::Handle stack)
{
    std::vector<std::string> out;
    std::vector<std::uint8_t> data(65536);
    std::vector<char> destination(SIPRAL_ADDRESS_BYTES);
    for (;;) {
        sipral_transmit_t transmit{};
        transmit.size = sizeof transmit;
        transmit.data = data.data();
        transmit.capacity = data.size();
        transmit.destination = destination.data();
        transmit.destination_capacity = destination.size();
        if (sipral_stack_poll_transmit(stack, &transmit) != SIPRAL_STATUS_OK || transmit.len == 0) {
            return out;
        }
        out.emplace_back(reinterpret_cast<const char *>(data.data()), transmit.len);
    }
}

sipral::AccountOptions alice()
{
    sipral::AccountOptions options;
    options.aor = "sip:alice@127.0.0.1";
    options.registrar = "sip:127.0.0.1:5999";
    options.contact = "sip:alice@127.0.0.1";
    options.registrar_address = "127.0.0.1:5999";
    return options;
}

std::string with_header(std::string_view message, std::string_view line)
{
    std::string out(message);
    auto end = out.find("\r\n\r\n");
    if (end != std::string::npos) {
        out.insert(end + 2, std::string(line) + "\r\n");
    }
    return out;
}

/** A 503 to `request`, its dialog's fields copied. */
std::string refused_503(const std::string &request)
{
    std::string out = "SIP/2.0 503 Service Unavailable\r\n";
    for (std::size_t at = 0, end; (end = request.find("\r\n", at)) != std::string::npos; at = end + 2) {
        const std::string line = request.substr(at, end - at);
        for (const char *name : {"Via: ", "From: ", "To: ", "Call-ID: ", "CSeq: "}) {
            if (line.rfind(name, 0) == 0) {
                out += line + "\r\n";
            }
        }
    }
    return out + "Content-Length: 0\r\n\r\n";
}

} // namespace

int main()
{
    sipral::StackOptions refused;
    refused.bind_address = "not an address";
    try {
        sipral::Stack stack(std::move(refused));
        expect(false, "a stack bound to no address was made");
    } catch (const sipral::Error &error) {
        expect(error.status() == SIPRAL_STATUS_INVALID_ARGUMENT, "a bad address is not INVALID_ARGUMENT");
        expect(std::string(error.what()).find("sipral_stack_create") == 0, "the error does not name the call");
    }

    sipral::StackOptions options;
    options.bind_address = "127.0.0.1:5998";
    sipral::Stack stack(std::move(options));
    expect(stack.handle() != SIPRAL_HANDLE_NONE, "the stack has no handle");

    sipral::Handle gone = SIPRAL_HANDLE_NONE;
    {
        sipral::Account account = stack.add_account(alice());
        gone = account.handle();
        sipral::Account moved = std::move(account);
        expect(account.handle() == SIPRAL_HANDLE_NONE, "a moved-from account still holds its handle");
        expect(moved.handle() == gone, "the moved-to account lost the handle");
    }
    expect(sipral_account_register(stack.handle(), gone, sipral::now_ms()) != SIPRAL_STATUS_OK,
           "an account outlived its object");

    std::vector<std::string> seen;
    stack.set_message_hook([&seen](const sipral::Hooked &message) {
        seen.emplace_back(message.message);
        if (message.outgoing && message.message.rfind("INVITE ", 0) == 0) {
            return sipral::Verdict::replace(with_header(message.message, "X-Tenant: blue"));
        }
        return sipral::Verdict::keep();
    });
    sipral::Account account = stack.add_account(alice());
    sipral::Call call = account.place_call("sip:bob@127.0.0.1:5999", "127.0.0.1:40000");
    expect(call.handle() != SIPRAL_HANDLE_NONE, "the call has no handle");
    bool tagged = false;
    for (const auto &message : sent(stack.handle())) {
        if (message.rfind("INVITE ", 0) == 0) {
            tagged = message.find("\r\nX-Tenant: blue\r\n") != std::string::npos;
        }
    }
    expect(tagged, "the INVITE did not carry the header the hook added");
    expect(!seen.empty(), "the hook saw nothing");

    stack.set_message_hook([](const sipral::Hooked &) -> sipral::Verdict {
        throw std::runtime_error("a mistake in the application's hook");
    });
    sipral::Call second = account.place_call("sip:carol@127.0.0.1:5999", "127.0.0.1:40002");
    expect(second.handle() != call.handle(), "two calls share a handle");
    bool kept = false;
    for (const auto &message : sent(stack.handle())) {
        kept = kept || (message.rfind("INVITE sip:carol@", 0) == 0 &&
                        message.find("X-Tenant") == std::string::npos);
    }
    expect(kept, "a hook that threw stopped the INVITE, or changed it");
    try {
        stack.poll();
        expect(false, "the hook's exception never came out of poll()");
    } catch (const std::runtime_error &error) {
        expect(std::string(error.what()) == "a mistake in the application's hook",
               "poll() threw something other than the hook's exception");
    }
    stack.set_message_hook({});
    stack.poll();

    sipral::AccountOptions line = alice();
    line.aor = "sip:dave@127.0.0.1";
    line.webrtc = true;
    sipral::Account webrtc = stack.add_account(line);
    // the line offers ICE, which keeps loopback out of its candidates (RFC 8445
    // §5.1.1.1): the media address is a documentation one (RFC 5737), and
    // nothing here is sent anywhere
    webrtc.place_call("sip:erin@127.0.0.1:5999", "192.0.2.10:40004");
    bool offered = false;
    for (const auto &message : sent(stack.handle())) {
        offered = offered || (message.rfind("INVITE sip:erin@", 0) == 0 &&
                              message.find("UDP/TLS/RTP/SAVPF") != std::string::npos &&
                              message.find("a=fingerprint:") != std::string::npos);
    }
    expect(offered, "a WebRTC line's INVITE did not offer DTLS-SRTP on UDP/TLS/RTP/SAVPF");

    // the mailbox state a PBX sends unasked, taken by an account that says so
    std::vector<std::pair<sipral::Handle, std::uint32_t>> waiting;
    sipral::StackOptions told;
    told.bind_address = "127.0.0.1:5997";
    told.on_event = [&waiting](const sipral::Event &event) {
        if (event.kind() == SIPRAL_EVENT_KIND_MESSAGES_WAITING &&
            event.raw().payload.message.subscription == SIPRAL_HANDLE_NONE) {
            waiting.emplace_back(event.account(), event.raw().payload.message.new_messages);
        }
    };
    sipral::Stack mailbox(std::move(told));
    sipral::AccountOptions extension = alice();
    extension.unsolicited_mwi = true;
    sipral::Account lamp = mailbox.add_account(extension);
    const std::string body = "Messages-Waiting: yes\r\nVoice-Message: 4/1 (0/0)\r\n";
    const std::string notify = "NOTIFY sip:alice@127.0.0.1 SIP/2.0\r\n"
                               "Via: SIP/2.0/UDP 127.0.0.1:5999;branch=z9hG4bK-smoke-mwi\r\n"
                               "Max-Forwards: 70\r\n"
                               "From: <sip:alice@127.0.0.1>;tag=pbx\r\n"
                               "To: <sip:alice@127.0.0.1>\r\n"
                               "Call-ID: smoke-mwi\r\n"
                               "CSeq: 1 NOTIFY\r\n"
                               "Event: message-summary\r\n"
                               "Subscription-State: active\r\n"
                               "Content-Type: application/simple-message-summary\r\n"
                               "Content-Length: " +
                               std::to_string(body.size()) + "\r\n\r\n" + body;
    const std::string pbx = "127.0.0.1:5999";
    const std::string self = "127.0.0.1:5997";
    expect(sipral_stack_receive_datagram(mailbox.handle(), SIPRAL_TRANSPORT_MAIN,
                                         reinterpret_cast<const std::uint8_t *>(notify.data()), notify.size(),
                                         pbx.data(), pbx.size(), self.data(), self.size(),
                                         sipral::now_ms()) == SIPRAL_STATUS_OK,
           "the unasked NOTIFY was not taken in");
    mailbox.poll();
    bool answered = false;
    for (const auto &message : sent(mailbox.handle())) {
        answered = answered || message.rfind("SIP/2.0 200 ", 0) == 0;
    }
    expect(answered, "an account with unsolicited_mwi did not answer the unasked NOTIFY 200");
    expect(waiting.size() == 1 && waiting[0].first == lamp.handle() && waiting[0].second == 4,
           "the unasked mailbox state did not reach the account with its four new messages");

    // a registrar that refuses twice: the second wait, 60 to 120 seconds by RFC 5626 §4.5, stays within the 30
    // the account asked for
    std::vector<std::uint64_t> waits;
    sipral::StackOptions refusing;
    refusing.bind_address = "127.0.0.1:5994";
    refusing.on_event = [&waits](const sipral::Event &event) {
        if (event.kind() == SIPRAL_EVENT_KIND_REGISTRATION_CHANGED &&
            event.raw().payload.registration.retry_in_ms > 0) {
            waits.push_back(event.raw().payload.registration.retry_in_ms);
        }
    };
    sipral::Stack limited(std::move(refusing));
    sipral::AccountOptions patient = alice();
    patient.registration_retry_max_seconds = 30;
    sipral::Account registering = limited.add_account(patient);
    const std::string to_limited = "127.0.0.1:5994";
    for (int refusal = 0; refusal < 2; ++refusal) {
        registering.start_registration();
        for (const auto &message : sent(limited.handle())) {
            const std::string answer = refused_503(message);
            expect(sipral_stack_receive_datagram(limited.handle(), SIPRAL_TRANSPORT_MAIN,
                                                 reinterpret_cast<const std::uint8_t *>(answer.data()), answer.size(),
                                                 pbx.data(), pbx.size(), to_limited.data(), to_limited.size(),
                                                 sipral::now_ms()) == SIPRAL_STATUS_OK,
                   "the 503 was not taken in");
        }
        limited.poll();
    }
    expect(waits.size() == 2 && waits.back() >= 15000 && waits.back() <= 30000,
           "registration_retry_max_seconds did not cap the wait after a second refusal");

    // the far end's report: nothing until there is one, then its own members
    sipral_stream_stats_t heard_there{};
    heard_there.feedback_suppressed = 3;
    heard_there.far_loss_rate_256 = 64;
    heard_there.far_packets_lost = 7;
    heard_there.far_jitter_us = 1500;
    heard_there.far_report_age_ms = 900;
    expect(!sipral::far_end(heard_there), "a report was read before there was one");
    heard_there.has_far_report = 1;
    const std::optional<sipral::FarEnd> there = sipral::far_end(heard_there);
    expect(there && there->loss_rate == 0.25 && there->packets_lost == 7 && there->jitter_us == 1500 &&
               there->age_ms == 900,
           "the far end's report was not read out of its own members");

    // a call that came in, rung: 180 Ringing goes back to the caller
    sipral::Handle arrived = SIPRAL_HANDLE_NONE;
    sipral::StackOptions called;
    called.bind_address = "127.0.0.1:5996";
    called.on_event = [&arrived](const sipral::Event &event) {
        if (event.kind() == SIPRAL_EVENT_KIND_INCOMING_CALL) {
            arrived = event.call();
        }
    };
    sipral::Stack callee(std::move(called));
    sipral::Account line_in = callee.add_account(alice());
    const std::string invite = "INVITE sip:alice@127.0.0.1:5996 SIP/2.0\r\n"
                               "Via: SIP/2.0/UDP 127.0.0.1:5999;branch=z9hG4bK-smoke-ring\r\n"
                               "Max-Forwards: 70\r\n"
                               "From: <sip:carol@127.0.0.1>;tag=caller\r\n"
                               "To: <sip:alice@127.0.0.1>\r\n"
                               "Call-ID: smoke-ring\r\n"
                               "CSeq: 1 INVITE\r\n"
                               "Contact: <sip:carol@127.0.0.1:5999>\r\n"
                               "Content-Length: 0\r\n\r\n";
    const std::string to_callee = "127.0.0.1:5996";
    expect(sipral_stack_receive_datagram(callee.handle(), SIPRAL_TRANSPORT_MAIN,
                                         reinterpret_cast<const std::uint8_t *>(invite.data()), invite.size(),
                                         pbx.data(), pbx.size(), to_callee.data(), to_callee.size(),
                                         sipral::now_ms()) == SIPRAL_STATUS_OK,
           "the INVITE was not taken in");
    callee.poll();
    expect(arrived != SIPRAL_HANDLE_NONE, "the INVITE raised no incoming call");
    if (arrived != SIPRAL_HANDLE_NONE) {
        sent(callee.handle());
        sipral::Call incoming(callee.handle(), arrived);
        incoming.ring();
        bool rang = false;
        for (const auto &message : sent(callee.handle())) {
            rang = rang || message.rfind("SIP/2.0 180 ", 0) == 0;
        }
        expect(rang, "Call::ring() sent no 180 Ringing");
        incoming.reject(603);
    }

    // a handler that throws on the first of two calls still hears the second, and poll() throws once
    int heard = 0;
    sipral::StackOptions throwing;
    throwing.bind_address = "127.0.0.1:5995";
    throwing.on_event = [&heard](const sipral::Event &event) {
        if (event.kind() == SIPRAL_EVENT_KIND_INCOMING_CALL && ++heard == 1) {
            throw std::runtime_error("a mistake in the application's handler");
        }
    };
    sipral::Stack busy(std::move(throwing));
    sipral::Account line_busy = busy.add_account(alice());
    const std::string to_busy = "127.0.0.1:5995";
    for (const char *tag : {"first", "second"}) {
        // its own branch and Call-ID: another call, not a retransmission
        std::string arriving = invite;
        const std::string ring = "smoke-ring";
        for (auto at = arriving.find(ring); at != std::string::npos; at = arriving.find(ring)) {
            arriving.replace(at, ring.size(), std::string("smoke-") + tag);
        }
        expect(sipral_stack_receive_datagram(busy.handle(), SIPRAL_TRANSPORT_MAIN,
                                             reinterpret_cast<const std::uint8_t *>(arriving.data()), arriving.size(),
                                             pbx.data(), pbx.size(), to_busy.data(), to_busy.size(),
                                             sipral::now_ms()) == SIPRAL_STATUS_OK,
               "an INVITE was not taken in");
    }
    try {
        busy.poll();
        expect(false, "the handler's exception never came out of poll()");
    } catch (const std::runtime_error &) {
    }
    expect(heard == 2, "an event after one a handler threw on was never delivered");
    busy.poll();

    expect(sipral::advertised_address("0.0.0.0:0", "127.0.0.1:5999").rfind("127.0.0.1:", 0) == 0,
           "the way toward loopback is not loopback");
    if (!sipral::has_network()) {
        try {
            stack.start_network(sipral::NetworkOptions{});
            expect(false, "a library without the networking component started it");
        } catch (const sipral::Error &error) {
            expect(error.status() == SIPRAL_STATUS_NOT_SUPPORTED, "no networking component is not NOT_SUPPORTED");
        }
    }

    if (failures == 0) {
        std::printf("smoke.cpp: every check held\n");
    }
    return failures == 0 ? 0 : 1;
}

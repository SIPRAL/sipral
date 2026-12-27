/* SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
 * Copyright (c) 2026 Sipral
 *
 * The lab, driven through the C ABI.
 *
 * `interop/harness` runs the same flows against the same servers in Rust and
 * proves the stack. This one proves the header: every byte it sends leaves
 * through `sipral.h`, every byte it receives goes back in through it, and
 * everything it knows about a call it learned from a `sipral_event_t`. A
 * defect that lives in the boundary rather than in the stack -- a struct whose
 * length the two sides disagree about, a handle that goes stale, an entry
 * point that wants a clock nobody passes it -- is invisible to the Rust
 * harness by construction, and is what this one is for.
 *
 * It is written the way an integrator writes one, which is the other half of
 * the point: C99, warnings fatal, nothing linked but libc and this library,
 * and a socket loop somebody could have written on a first afternoon. If this
 * file is awkward to write, the ABI is awkward to use, and that is a finding
 * rather than a matter of taste.
 *
 * Same command line, same output lines and same exit code as the Rust
 * harness, so `scripts/lab.sh` reads both with one parser:
 *
 *     harness-c <server> [port] [extension] [other]
 *
 * and one mode that waits instead of calling, for the lab steps where the
 * stack under test is the one called or asked:
 *
 *     harness-c listen <server> [port]
 *
 * which binds port 5060, answers the first call that arrives by echoing it,
 * and takes the first REFER from outside any dialog by calling where it says
 * through `<server>` -- see `run_listen` for the variables that shape it --
 * and one that proves what needs a bad network rather than a server:
 *
 *     harness-c robust <peer> [port]
 *
 * which the comment above `ROBUST_MARKER` describes, and one that sleeps
 * until a push wakes it:
 *
 *     harness-c push <gateway> [port]
 *
 * which the comment above `run_push` describes, and one that is the line a
 * carrier gateway serves, its calls carrying ISUP:
 *
 *     harness-c isup <gateway> [port]
 *
 * which the comment above `ISUP_MARKER` describes.
 *
 * The lab passes no credentials in the environment -- it calls the harness
 * with three arguments and nothing else -- so the account names below are the
 * same built-in defaults `interop/harness/src/main.rs` carries, and for the
 * same reason: a real server is reached with real credentials, and those do
 * not belong in a repository that becomes public.
 */

/* Asked for before any header is included, and load-bearing on glibc: with
 * `-std=c99` and nothing else, glibc defines `__STRICT_ANSI__` and hides every
 * declaration that is POSIX rather than ISO C -- `clock_gettime`, `nanosleep`,
 * `getaddrinfo`, `struct timespec`, `struct addrinfo`. macOS's libc exposes
 * them regardless, so a file that compiles cleanly there fails on Linux with a
 * page of "storage size isn't known", which is what happened the first time
 * this one was built for the lab. 200809 is the edition all four are in.
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "sipral.h"

/* A write to a connection the far end has closed is an error to read, not a
 * signal that ends the process: MSG_NOSIGNAL where the system has it, and
 * SO_NOSIGPIPE on the socket where it has that instead. */
#ifdef MSG_NOSIGNAL
#define NO_SIGNAL MSG_NOSIGNAL
#else
#define NO_SIGNAL 0
#endif

/* How long a flow may take before it is a failure. Generous, because a
 * registrar that challenges, a proxy that forks and a media server that takes
 * its time are all ordinary, and a harness that gives up early reports the
 * stack for the network's patience. */
#define FLOW_PATIENCE_MS 25000u

/* How long a call that is up carries audio before it is judged. */
#define DWELL_MS 2500u

/* How long a hold this end asked for is watched, and how many frames of
 * the kind asked for -- the application's tone, or silence -- have to leave
 * in that time: more than a whole spurt and pause of the tone, and a fifth
 * of the frames sent in it. */
#define HELD_WATCH_MS 2000u
#define HELD_FRAMES 20u

/* interop/kamailio/kamailio.cfg's user whose INVITEs the proxy challenges
 * under SECOND_REALM, and the lab's own realm its REGISTERs meet. */
#define SECOND_REALM_EXTENSION "realm-elsewhere"
#define SECOND_REALM "elsewhere.test"
#define LAB_REALMS "sipral.test\n" SECOND_REALM

/* The buffer one frame of playback goes into. The real number is
 * `sipral_media_info_t::frame_samples`, asked of the library per call; this is
 * only the ceiling. */
#define MAX_FRAME_SAMPLES 1024u

/* A datagram buffer: the ordinary 64 KiB, so that a message which outgrew its
 * path is reported by the stack rather than truncated here. */
#define DATAGRAM 65535u

/* What the tone is. Square rather than sine, and judged on mean absolute
 * sample value, both copied deliberately from `interop/harness/src/audio.rs`:
 * two harnesses that measured audio differently would disagree about a call
 * for a reason that had nothing to do with the call. */
#define TONE_HZ 440u
#define TONE_AMPLITUDE 8000
#define AUDIBLE 500

/* 1200 ms of tone then 600 ms of silence, repeating. A continuous tone never
 * lets a de-jitter buffer give back the delay it grew, because that only
 * happens in a pause. */
#define SPURT_MS 1200u
#define PAUSE_MS 600u

/* Audible frames `FLOW_G729` has to hear back from the echo: half a second
 * of twenty-millisecond frames, of the call's dwell, a third of which is the
 * tone's own pauses -- the Rust harness's own `G729_ECHOED`. */
#define G729_ECHOED 25u

/* `FLOW_ICE_NAT`: how long a path is waited for once the call is answered,
 * how long the tone then runs on it, and how many frames of the far end's
 * tone have to be heard -- interop/harness/src/ice_lite.rs's own `PATIENCE`,
 * `DWELL` and `AUDIBLE_FRAMES`, so the two drivers judge one call alike. */
#define ICE_PATIENCE_MS 30000u
#define ICE_DWELL_MS 3000u
#define ICE_AUDIBLE 10u

/* A whole number of milliseconds from the environment variable `name`, or
 * `fallback` when it is unset or not a number. */
static unsigned env_ms(const char *name, unsigned fallback)
{
    const char *text = getenv(name);
    char *stop = NULL;
    unsigned long value;
    if (text == NULL || text[0] == '\0') {
        return fallback;
    }
    value = strtoul(text, &stop, 10);
    return stop != NULL && *stop == '\0' && value <= 0xffffffffUL ? (unsigned)value : fallback;
}

/* The digit this harness presses, and how long it holds it. */
#define TEST_DIGIT "5"
#define DIGIT_MS 200u

/* `FLOW_MESSAGE`'s own body. Not read back for a match -- the lab's own
 * dialplan is free to prefix it on the way back (`interop/asterisk`'s own
 * extension 9006 does) -- only that a MESSAGE came back at all. Copied from
 * `interop/harness/src/main.rs`'s own `MESSAGE_BODY`, so a capture shows the
 * same bytes from either driver. */
#define MESSAGE_BODY "sipral interop lab"

/* What the hold-with-a-codec-change flow moves the call onto: the other G.711
 * law, which every server in the lab takes and which the call cannot already
 * be on, since the catalogue offers PCMU first. */
#define CHANGED_CODECS "PCMA"

/* `FLOW_NAT`'s two sockets are bound at these ports rather than at ephemeral
 * ones, because interop/nat/route.sh translates exactly these two to other
 * ports on the way out. A NAT that kept every port would let a Contact or an
 * `m=` that took the host from the STUN answer and the port from the socket
 * pass for right; with the ports moved, only the port the server reported
 * reaches this end. The two files have to agree on the numbers. */
#define NAT_SIP_PORT 5062u
#define NAT_RTP_PORT 40062u

/* -- the clock ------------------------------------------------------------ */

/* Milliseconds since some point before this process started.
 *
 * Monotonic, because every entry point that takes `now_ms` refuses a clock
 * that went backwards, and a wall clock stepped by NTP in the middle of a lab
 * run is exactly that. */
static uint64_t now_ms(void)
{
    struct timespec at;
    if (clock_gettime(CLOCK_MONOTONIC, &at) != 0) {
        return 0;
    }
    return (uint64_t)at.tv_sec * 1000u + (uint64_t)(at.tv_nsec / 1000000L);
}

static void sleep_ms(unsigned millis)
{
    struct timespec how_long;
    how_long.tv_sec = (time_t)(millis / 1000u);
    how_long.tv_nsec = (long)(millis % 1000u) * 1000000L;
    (void)nanosleep(&how_long, NULL);
}

/* -- addresses ------------------------------------------------------------ */

/* The address a datagram to `remote` would leave this host from.
 *
 * A connected UDP socket that never sends anything: the kernel picks the
 * source for the route and `getsockname` reports it. What this answers is what
 * goes in `Contact` and in `c=` -- inside a container, the container's address
 * on the lab network rather than the wildcard a bind to 0.0.0.0 reports. */
static int route_to(const struct sockaddr_in *remote, char *out, size_t room)
{
    struct sockaddr_in mine;
    socklen_t length = sizeof mine;
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    if (probe < 0) {
        return -1;
    }
    if (connect(probe, (const struct sockaddr *)remote, sizeof *remote) != 0
        || getsockname(probe, (struct sockaddr *)&mine, &length) != 0) {
        (void)close(probe);
        return -1;
    }
    (void)close(probe);
    return inet_ntop(AF_INET, &mine.sin_addr, out, (socklen_t)room) == NULL ? -1 : 0;
}

/* `host:port`, as every address in this ABI is spelled. */
static int address_text(const struct sockaddr_in *address, char *out, size_t room)
{
    char host[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &address->sin_addr, host, sizeof host) == NULL) {
        return -1;
    }
    return snprintf(out, room, "%s:%u", host, (unsigned)ntohs(address->sin_port))
                   >= (int)room
               ? -1
               : 0;
}

/* The other way: the ABI hands an address back as text and a socket wants a
 * sockaddr. */
static int address_of(const char *text, struct sockaddr_in *out)
{
    char host[INET_ADDRSTRLEN + 8];
    const char *colon = strrchr(text, ':');
    size_t length;
    if (colon == NULL) {
        return -1;
    }
    length = (size_t)(colon - text);
    if (length >= sizeof host) {
        return -1;
    }
    memcpy(host, text, length);
    host[length] = '\0';
    memset(out, 0, sizeof *out);
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)atoi(colon + 1));
    return inet_pton(AF_INET, host, &out->sin_addr) == 1 ? 0 : -1;
}

/* The lab's servers are named, not numbered. */
static int resolve(const char *host, uint16_t port, struct sockaddr_in *out)
{
    struct addrinfo hints;
    struct addrinfo *found = NULL;
    char service[8];
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    (void)snprintf(service, sizeof service, "%u", (unsigned)port);
    if (getaddrinfo(host, service, &hints, &found) != 0 || found == NULL) {
        return -1;
    }
    memcpy(out, found->ai_addr, sizeof *out);
    freeaddrinfo(found);
    return 0;
}

/* A non-blocking UDP socket on `port`, or on an ephemeral one for zero, and
 * where it landed. */
static int bind_udp_at(struct sockaddr_in *out, uint16_t port)
{
    struct sockaddr_in any;
    struct timeval instant;
    socklen_t length = sizeof *out;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&any, 0, sizeof any);
    any.sin_family = AF_INET;
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    any.sin_port = htons(port);
    if (bind(fd, (const struct sockaddr *)&any, sizeof any) != 0
        || getsockname(fd, (struct sockaddr *)out, &length) != 0) {
        (void)close(fd);
        return -1;
    }
    /* a read that waits forever is a harness that hangs instead of failing */
    instant.tv_sec = 0;
    instant.tv_usec = 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &instant, sizeof instant);
    return fd;
}

/* The same on an ephemeral port, which is what every flow but one wants. */
static int bind_udp(struct sockaddr_in *out)
{
    return bind_udp_at(out, 0u);
}

/* -- the tone, and hearing it back ---------------------------------------- */

/* What this end sends: a square wave, so nothing about the signal itself can
 * be blamed for what comes back. */
static void tone(int16_t *samples, size_t count, uint32_t rate, uint32_t *phase)
{
    uint32_t period = rate / TONE_HZ;
    size_t index;
    if (period < 2u) {
        period = 2u;
    }
    for (index = 0; index < count; index++) {
        samples[index] = (*phase % period) < (period / 2u) ? (int16_t)TONE_AMPLITUDE
                                                           : (int16_t)-TONE_AMPLITUDE;
        *phase += 1u;
    }
}

/* Mean absolute sample value. G.711 and G.722 silence sits within a handful of
 * units of zero; a tone at a quarter of full scale is thousands. */
static int loudness(const int16_t *samples, size_t count)
{
    long total = 0;
    size_t index;
    if (count == 0) {
        return 0;
    }
    for (index = 0; index < count; index++) {
        int value = samples[index];
        total += value < 0 ? -(long)value : (long)value;
    }
    return (int)(total / (long)count);
}

/* Whether the tone is sounding at this point in the call. */
static int in_spurt(uint64_t elapsed_ms)
{
    return (elapsed_ms % (SPURT_MS + PAUSE_MS)) < SPURT_MS;
}

/* -- what the callback saw ------------------------------------------------ */

/* Everything this harness learns about a flow in progress.
 *
 * Filled by the event callback and read by the script. A struct behind
 * `sipral_stack_config_t::event_user_data` rather than a global, because that
 * member is how the ABI hands an application its own state back and a harness
 * that used a global would not be exercising it.
 */
struct seen {
    unsigned marker;
    uint32_t registration;
    uint32_t registration_failure;
    int confirmed;
    int ended;
    /* why, as `sipral_call_end_reason_t` */
    uint32_t end_reason;
    int media_started;
    int media_secured;
    /* the transform `SIPRAL_EVENT_KIND_MEDIA_SECURED` said the DTLS-SRTP
     * handshake chose, as `sipral_srtp_suite_t` */
    uint32_t secured_suite;
    int media_failed;
    int transfer_done;
    int transfer_failed;
    int digit_named_back;
    int dtmf_sent;
    uint32_t dtmf_sent_status;
    int held_here;
    int held_once;
    /* every session change agreed, so a flow can tell one from the next */
    int session_changes;
    /* a change this end offered and the far end refused for good -- a 491
     * goes out again by itself and is not counted */
    int change_refused;
    uint32_t change_status;
    /* the codec the call came up on, and the one it is on now */
    uint32_t codec_started;
    uint32_t codec_now;
    /* `FLOW_MESSAGE`: this end's own send was answered, and with what
     * status; the lab's own echo dialplan sent a MESSAGE back */
    int message_sent;
    uint32_t message_sent_status;
    int message_received;
    /* `FLOW_MWI`: the message-summary subscription was granted, or it ended
     * (refused, or given up on) before the flow had what it came for */
    int subscribed;
    int subscription_ended;
    /* a message-summary NOTIFY arrived, and the mailbox's own `new` count on
     * the latest one -- `flow_mwi` reads this once for its baseline and
     * again, after the voicemail call, for the claim that it climbed */
    int mailbox_notified;
    uint32_t mailbox_new_count;
    /* `FLOW_NAT_MOVE`: every subscription granted, every one no longer live,
     * and every notification of either package, counted so the flow can
     * tell what happened after the move from what happened before it */
    unsigned granted;
    unsigned lost;
    unsigned mailbox_notifications;
    /* and the busy lamp's own: notifications for `lamp` alone */
    sipral_handle_t lamp;
    unsigned lamp_notifications;
    /* `FLOW_NAT`: what the STUN server said about the signalling socket and
     * about the media one, as `SIPRAL_EVENT_KIND_NAT_MAPPING` carried it */
    int sip_mapped;
    uint32_t sip_mapping;
    uint32_t sip_accounts_moved;
    char sip_public[SIPRAL_ADDRESS_BYTES];
    int media_mapped;
    uint32_t media_mapping;
    char media_public[SIPRAL_ADDRESS_BYTES];
    /* `FLOW_NAT_LOSE`: the stack asked for a new address for the call */
    int address_wanted;
    /* SIPRAL_STUN_FALLBACKS: the server in use moved, as the last
     * `SIPRAL_EVENT_KIND_STUN_SERVER` said, from `stun_before` to
     * `stun_now`; `stun_all_failed` when one said every server had */
    int stun_changed;
    int stun_all_failed;
    char stun_before[SIPRAL_ADDRESS_BYTES];
    char stun_now[SIPRAL_ADDRESS_BYTES];
    /* `FLOW_ICE_NAT`: what the TURN server said about the media socket, as
     * `SIPRAL_EVENT_KIND_NAT_RELAY` carried it, and when */
    int relay_seen;
    uint32_t relay_outcome;
    uint32_t relay_code;
    uint64_t relay_at_ms;
    char relayed[SIPRAL_ADDRESS_BYTES];
    char relay_reason[128];
    /* `FLOW_ICE_NAT` over a TURN server reached by TCP: what the last
     * `SIPRAL_EVENT_KIND_TURN_STREAM` asked for, not yet acted on, and the
     * server it named */
    uint32_t turn_asked;
    char turn_server[SIPRAL_ADDRESS_BYTES];
    /* `FLOW_ICE_NAT`: when the call was answered, and when ICE chose the
     * path its media takes -- the event carries no addresses, so which path
     * it was is read off the packets the library addresses afterwards */
    uint64_t confirmed_at_ms;
    int path_chosen;
    uint64_t path_chosen_at_ms;
    /* the registrar's own 200 to the REGISTER, which lists the bindings it
     * now holds -- the registrar's word for which Contact it took -- and the
     * description this end sent last, as the latest session change reported
     * it: the one place this ABI hands an application its own SDP back */
    char registered_with[2048];
    char local_sdp[2048];
    /* the call that came in: `FLOW_NAT_INCOMING`'s, and `harness-c listen`'s */
    sipral_handle_t incoming;
    /* `FLOW_NAT_INCOMING`: the account the library found its INVITE
     * addressed to -- SIPRAL_HANDLE_NONE when it found none, and then the
     * call answers from the address it arrived on -- and the INVITE itself */
    sipral_handle_t incoming_account;
    char invited[2048];
    /* `harness-c listen`: the REFER from outside any dialog that asked this
     * end to place a call -- its handle and target while it waits, and the
     * status the stack answered it with if nobody took it in time */
    sipral_handle_t referral;
    char referral_target[192];
    uint32_t referral_lapsed;
    /* 8.10: the encryption report the last media event that carries one
     * said -- how the keys were exchanged (`sipral_key_exchange_t`), whether
     * the stream is encrypted, whether the exchange authenticated the far
     * end, and the suite */
    uint32_t key_exchange;
    uint32_t report_encrypted;
    uint32_t report_authenticated;
    uint32_t report_suite;
    /* 8.10, `harness-c stir`: the verification service at work on an
     * incoming call -- the certificate it wants, for which call, and the
     * verdict it reached */
    int certificate_wanted;
    sipral_handle_t verifying_call;
    char certificate_url[256];
    int verified;
    uint32_t verification_outcome;
    uint32_t verification_failure;
    uint32_t verification_attestation;
    uint32_t verification_refused;
    uint32_t verification_code;
    char verified_orig[32];
    /* and the verdict the incoming call's own event carried */
    uint32_t incoming_verification;
    /* ABI 0.36: a challenge the account's password did not answer -- why,
     * and the realms it named, one per line */
    int challenge_declined;
    uint32_t declined_refusal;
    char declined_realms[256];
    /* `harness-c push`: the announcement a call was matched to, and the
     * event count when it was and when the call itself was reported, which
     * says which came first; and an announcement that ran out instead */
    sipral_handle_t announced;
    int announced_at;
    int incoming_at;
    int announce_missing;
    uint64_t announce_waited_ms;
    int events;
    char fault[192];
};

/* Copy `len` bytes the library lent for the length of a callback into `out`,
 * NUL-terminated, cut short where `room` ends. */
static void keep(char *out, size_t room, const void *bytes, size_t len)
{
    if (room == 0) {
        return;
    }
    if (bytes == NULL) {
        len = 0;
    }
    if (len >= room) {
        len = room - 1u;
    }
    if (len > 0) {
        memcpy(out, bytes, len);
    }
    out[len] = '\0';
}

#define MARKER 0x5A1AB5u

/* 8.10: what a media event that starts, changes or secures a call's media
 * says about how it is protected -- the same facts the encryption report
 * gives at any other moment. */
static void note_report(struct seen *seen, const sipral_media_event_t *media)
{
    seen->key_exchange = media->key_exchange;
    seen->report_encrypted = media->encrypted;
    seen->report_authenticated = media->authenticated;
    seen->report_suite = media->suite;
}

static void on_event(const sipral_event_t *event, void *user_data)
{
    struct seen *seen = (struct seen *)user_data;
    if (seen == NULL || seen->marker != MARKER || event == NULL) {
        return;
    }
    seen->events++;
    switch (event->kind) {
    case SIPRAL_EVENT_KIND_REGISTRATION_CHANGED:
        seen->registration = event->payload.registration.state;
        seen->registration_failure = event->payload.registration.failure;
        if (event->payload.registration.state == SIPRAL_REGISTRATION_STATE_REGISTERED) {
            keep(seen->registered_with, sizeof seen->registered_with, event->message,
                 event->message_len);
        }
        break;
    case SIPRAL_EVENT_KIND_INCOMING_CALL:
        /* the first call only: a flow that takes one keeps taking that one */
        if (seen->incoming == SIPRAL_HANDLE_NONE) {
            seen->incoming = event->call;
            seen->incoming_account = event->account;
            seen->incoming_verification = event->payload.call.verification;
            seen->incoming_at = seen->events;
            keep(seen->invited, sizeof seen->invited, event->message, event->message_len);
        }
        break;
    case SIPRAL_EVENT_KIND_CALLER_VERIFICATION:
        if (event->payload.verification.stage == SIPRAL_VERIFICATION_STAGE_CERTIFICATE_WANTED) {
            seen->certificate_wanted = 1;
            seen->verifying_call = event->call;
            keep(seen->certificate_url, sizeof seen->certificate_url,
                 event->payload.verification.certificate_url,
                 event->payload.verification.certificate_url_len);
        } else {
            seen->verified = 1;
            seen->verification_outcome = event->payload.verification.outcome;
            seen->verification_failure = event->payload.verification.failure;
            seen->verification_attestation = event->payload.verification.attestation;
            seen->verification_refused = event->payload.verification.refused;
            seen->verification_code = event->payload.verification.response_code;
            keep(seen->verified_orig, sizeof seen->verified_orig,
                 event->payload.verification.orig, event->payload.verification.orig_len);
        }
        break;
    case SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED:
        seen->address_wanted = 1;
        break;
    case SIPRAL_EVENT_KIND_CALL_CONFIRMED:
        seen->confirmed = 1;
        if (seen->confirmed_at_ms == 0) {
            seen->confirmed_at_ms = now_ms();
        }
        break;
    case SIPRAL_EVENT_KIND_NAT_RELAY:
        seen->relay_seen = 1;
        seen->relay_outcome = event->payload.relay.outcome;
        seen->relay_code = event->payload.relay.code;
        seen->relay_at_ms = now_ms();
        keep(seen->relayed, sizeof seen->relayed, event->payload.relay.relayed,
             event->payload.relay.relayed_len);
        keep(seen->relay_reason, sizeof seen->relay_reason, event->payload.relay.reason,
             event->payload.relay.reason_len);
        break;
    case SIPRAL_EVENT_KIND_TURN_STREAM:
        seen->turn_asked = event->payload.turn_stream.state;
        keep(seen->turn_server, sizeof seen->turn_server, event->payload.turn_stream.server,
             event->payload.turn_stream.server_len);
        break;
    case SIPRAL_EVENT_KIND_MEDIA_PATH_CHOSEN:
        /* the first nomination is the one timed; a later one of higher
         * priority replacing it changes where packets go, which is read
         * off the packets rather than off this */
        if (!seen->path_chosen) {
            seen->path_chosen = 1;
            seen->path_chosen_at_ms = now_ms();
        }
        break;
    case SIPRAL_EVENT_KIND_STUN_SERVER:
        if (event->payload.stun_server.state == SIPRAL_STUN_SERVER_STATE_CHANGED) {
            seen->stun_changed = 1;
            keep(seen->stun_before, sizeof seen->stun_before, event->payload.stun_server.previous,
                 event->payload.stun_server.previous_len);
            keep(seen->stun_now, sizeof seen->stun_now, event->payload.stun_server.server,
                 event->payload.stun_server.server_len);
        } else {
            seen->stun_all_failed = 1;
        }
        break;
    case SIPRAL_EVENT_KIND_NAT_MAPPING:
        if (event->payload.nat.signalling != 0) {
            seen->sip_mapped = 1;
            seen->sip_mapping = event->payload.nat.mapping;
            seen->sip_accounts_moved = event->payload.nat.accounts;
            keep(seen->sip_public, sizeof seen->sip_public, event->payload.nat.mapped,
                 event->payload.nat.mapped_len);
        } else {
            seen->media_mapped = 1;
            seen->media_mapping = event->payload.nat.mapping;
            keep(seen->media_public, sizeof seen->media_public, event->payload.nat.mapped,
                 event->payload.nat.mapped_len);
        }
        break;
    case SIPRAL_EVENT_KIND_CHALLENGE_DECLINED:
        seen->challenge_declined = 1;
        seen->declined_refusal = event->payload.challenge.refusal;
        keep(seen->declined_realms, sizeof seen->declined_realms,
             event->payload.challenge.realms, event->payload.challenge.realms_len);
        break;
    case SIPRAL_EVENT_KIND_SESSION_CHANGED:
        /* hold and resume are this one event with the flag turned over, and
         * the flag is `held_here` -- "whether this end has asked the far end
         * to stop sending". `held_there` is the far end holding us, which is
         * a different thing and not what these flows ask for */
        seen->held_here = (int)event->payload.call.held_here;
        if (seen->held_here) {
            seen->held_once = 1;
        }
        seen->session_changes++;
        keep(seen->local_sdp, sizeof seen->local_sdp, event->payload.call.local_sdp,
             event->payload.call.local_sdp_len);
        break;
    case SIPRAL_EVENT_KIND_SESSION_CHANGE_FAILED:
        if (event->payload.call.retry_in_ms == 0) {
            seen->change_refused = 1;
            seen->change_status = event->payload.call.status_code;
        }
        break;
    case SIPRAL_EVENT_KIND_CALL_ENDED:
        seen->ended = 1;
        seen->end_reason = event->payload.call.end_reason;
        break;
    case SIPRAL_EVENT_KIND_MEDIA_STARTED:
        seen->media_started = 1;
        seen->codec_started = event->payload.media.codec;
        seen->codec_now = event->payload.media.codec;
        note_report(seen, &event->payload.media);
        break;
    case SIPRAL_EVENT_KIND_MEDIA_CHANGED:
        seen->codec_now = event->payload.media.codec;
        note_report(seen, &event->payload.media);
        break;
    case SIPRAL_EVENT_KIND_MEDIA_SECURED:
        seen->media_secured = 1;
        seen->secured_suite = event->payload.media.suite;
        note_report(seen, &event->payload.media);
        break;
    case SIPRAL_EVENT_KIND_MEDIA_FAILED:
        seen->media_failed = 1;
        if (event->payload.media.reason != NULL
            && event->payload.media.reason_len < sizeof seen->fault) {
            memcpy(seen->fault, event->payload.media.reason,
                   event->payload.media.reason_len);
            seen->fault[event->payload.media.reason_len] = '\0';
        }
        break;
    case SIPRAL_EVENT_KIND_DIGIT_RECEIVED:
        /* the digit this end pressed, and not merely a digit: a dialplan that
         * named back something else has not heard this one */
        if (event->payload.media.digit == (uint32_t)(unsigned char)TEST_DIGIT[0]) {
            seen->digit_named_back = 1;
        }
        break;
    case SIPRAL_EVENT_KIND_DTMF_SENT:
        seen->dtmf_sent = 1;
        seen->dtmf_sent_status = event->payload.call.status_code;
        break;
    case SIPRAL_EVENT_KIND_TRANSFER_DONE:
        /* both outcomes arrive here; the status code says which */
        if (event->payload.transfer.status_code >= 200u
            && event->payload.transfer.status_code < 300u) {
            seen->transfer_done = 1;
        } else {
            seen->transfer_failed = 1;
        }
        break;
    case SIPRAL_EVENT_KIND_CALL_ANNOUNCED:
        seen->announced = event->payload.announce.announcement;
        seen->announced_at = seen->events;
        break;
    case SIPRAL_EVENT_KIND_ANNOUNCED_CALL_MISSING:
        seen->announce_missing = 1;
        seen->announce_waited_ms = event->payload.announce.waited_ms;
        break;
    case SIPRAL_EVENT_KIND_MESSAGE_RECEIVED:
        seen->message_received = 1;
        break;
    case SIPRAL_EVENT_KIND_MESSAGE_SENT:
        seen->message_sent = 1;
        seen->message_sent_status = event->payload.message.status_code;
        break;
    case SIPRAL_EVENT_KIND_SUBSCRIPTION_CHANGED:
        /* one kind carries both a subscription granted and one that is no
         * longer live -- `state` says which, not the kind. Requesting is
         * neither: nothing has answered the SUBSCRIBE yet */
        if (event->payload.subscription.state == SIPRAL_SUBSCRIPTION_STATE_ACTIVE
            || event->payload.subscription.state == SIPRAL_SUBSCRIPTION_STATE_PENDING) {
            seen->subscribed = 1;
            seen->granted++;
        } else if (event->payload.subscription.state == SIPRAL_SUBSCRIPTION_STATE_RETRYING
                   || event->payload.subscription.state == SIPRAL_SUBSCRIPTION_STATE_ENDED) {
            seen->subscription_ended = 1;
            seen->lost++;
        }
        break;
    case SIPRAL_EVENT_KIND_NOTIFIED:
        if (seen->lamp != SIPRAL_HANDLE_NONE
            && event->payload.subscription.subscription == seen->lamp) {
            seen->lamp_notifications++;
        }
        break;
    case SIPRAL_EVENT_KIND_MESSAGES_WAITING:
        seen->mailbox_notified = 1;
        seen->mailbox_new_count = event->payload.message.new_messages;
        seen->mailbox_notifications++;
        break;
    case SIPRAL_EVENT_KIND_REFERRAL:
        /* one kind for both: asked, with the status zero, and lapsed, with
         * the status the stack answered it with and nothing else */
        if (event->payload.referral.status_code == 0u) {
            if (seen->referral == SIPRAL_HANDLE_NONE) {
                seen->referral = event->call;
                keep(seen->referral_target, sizeof seen->referral_target,
                     event->payload.referral.target, event->payload.referral.target_len);
            }
        } else {
            seen->referral_lapsed = event->payload.referral.status_code;
        }
        break;
    default:
        break;
    }
}

/* -- one end of the lab --------------------------------------------------- */

/* The stack, its two sockets, and what has crossed them.
 *
 * Two sockets and not one: signalling and media are separate ports on every
 * SIP endpoint there has ever been, and the ABI keeps them separate too --
 * `sipral_stack_receive_datagram` for one, `sipral_media_receive` for the
 * other, and neither knows about the other's.
 */
struct endpoint {
    sipral_handle_t stack;
    sipral_handle_t account;
    sipral_handle_t call;
    sipral_handle_t consulted;
    sipral_handle_t media;
    /* `flow_mwi`'s own subscription to `message-summary`. SIPRAL_HANDLE_NONE
     * on every other flow, and `finish`'s own signal that there is one to
     * give up. */
    sipral_handle_t subscription;

    int sip_fd;
    int rtp_fd;
    /* `harness-c stir`: a TCP connection the stack's signalling also runs
     * on, bound as transport STIR_TCP_TRANSPORT -- a signed INVITE is too
     * large for a datagram (RFC 3261 §18.1.1) -- or -1 */
    int sip_tcp_fd;
    /* `FLOW_ICE_NAT` over TCP: the RTP socket's connection to the TURN
     * server, opened when the stack asks and read on every turn of the loop
     * from then on, media handle or not */
    int turn_fd;
    char sip_address[SIPRAL_ADDRESS_BYTES];
    char rtp_address[SIPRAL_ADDRESS_BYTES];
    /* this account's own AOR, as `open_endpoint` built it to add the
     * account -- kept so `flow_mwi` can subscribe to the same address of
     * record rather than build it again from parts it was never handed */
    char aor[128];
    struct sockaddr_in server;

    uint64_t next_frame_ms;
    uint64_t media_since_ms;
    /* how many session changes had been agreed when this end asked for the
     * one it is now waiting on */
    int changes_before;
    uint32_t phase;
    size_t frame_samples;
    uint32_t sample_rate;
    /* `flow_mwi`'s own mailbox `new` count, read from the first
     * notification -- before the voicemail call, whatever an earlier run
     * already left behind. The claim is that a later one reads higher than
     * this, not that it starts at zero. */
    uint32_t mailbox_baseline;
    /* `FLOW_NAT`: whether the RTP socket is being asked about, so that what
     * arrives on it before the call has media goes to the STUN client rather
     * than nowhere */
    int mapping_media;
    /* `FLOW_NAT`: while this is set, the STUN server's answers on the
     * signalling socket are held back, the newest kept, so that the account
     * registers its private address first -- the REGISTER a phone sends
     * before a slow STUN server has answered -- and the flow can prove that
     * the REGISTER after the answer takes that binding back */
    int withhold_stun;
    uint8_t withheld[1024];
    size_t withheld_len;
    char withheld_from[SIPRAL_ADDRESS_BYTES];
    /* where the last frame of this end's own audio was addressed: after ICE
     * has chosen, the one statement of which path it chose that reaches an
     * application, since every packet names its own destination */
    char media_to[SIPRAL_ADDRESS_BYTES];
    /* and what it was sent over: a datagram, or the connection to the TURN
     * server (`sipral_media_packet_t::protocol`) */
    uint32_t media_over;
    /* `FLOW_ICE_NAT`: the Refreshes with a lifetime of zero this end sent,
     * whichever queue handed them out, where the last went, and over what */
    unsigned relays_given_back;
    char given_back_to[SIPRAL_ADDRESS_BYTES];
    uint32_t given_back_over;
    /* `FLOW_ICE_NAT` over TCP: the bytes the connection to the TURN server
     * carried each way */
    size_t turn_bytes_out;
    size_t turn_bytes_in;
    /* the last 2xx to an INVITE this end sent, as it left the signalling
     * socket: `FLOW_NAT_INCOMING` reads its `Contact`, which is where the far
     * end's ACK and every request it sends in the dialog go */
    char answered_with[2048];

    /* the same four numbers the Rust harness prints, counted the same way:
     * from outside the session, watching what each call returns */
    unsigned sent;
    unsigned received;
    unsigned audible;
    unsigned refused;
    /* `FLOW_ICE_NAT`: what arrived on the media socket after the call was
     * placed and before its media handle existed -- all of it handed to
     * `sipral_stack_receive_stun`, as docs/08-ffi.md asks -- and how much of
     * that the library refused */
    unsigned early;
    unsigned early_refused;
    /* `harness-c listen` answering a call: what this end hears is what it
     * says back, frame for frame, instead of the tone -- the echo the
     * caller judges the path by */
    int echoing;
    /* while a hold this end asked for is in force: the G.711 frames this end
     * sent with sound in them, and the ones that were silence -- one byte
     * repeated, which is what either law makes of a silent frame */
    int watching_hold;
    unsigned held_loud;
    unsigned held_quiet;

    struct seen seen;
};

/* Why a flow stopped, when it stopped badly. One buffer, because a flow
 * reports the first thing that went wrong and nothing after it. */
static char trouble[256];

/* The STUN server the flow being opened asks, as `host:port`, or NULL for a
 * stack that asks nobody -- every flow but `FLOW_NAT`, which `main` sets this
 * for from SIPRAL_STUN_SERVER. */
static const char *stun_for_this_flow;

/* The TURN server the flow being opened allocates its media socket's relay
 * on, as `host:port`, with the credential it knows this end by, or NULL for
 * a stack with no TURN server -- every flow but `FLOW_ICE_NAT` run with
 * SIPRAL_TURN_SERVER set, which is scripts/lab.sh's own relay step. */
static const char *turn_for_this_flow;
static const char *turn_user_for_this_flow;
static const char *turn_password_for_this_flow;

/* How the flow being opened reaches its TURN server: zero for UDP, or
 * SIPRAL_TRANSPORT_TCP when SIPRAL_TURN_TRANSPORT says `tcp` -- the relay
 * step's network that drops every datagram to or from coturn. TLS is not
 * this harness's: it carries no TLS stack of its own, and the relay over TLS
 * is proved through the Python agent, which brings the platform's. */
static uint32_t turn_transport_for_this_flow;

/* The codec order the call a flow places is offered with, as
 * `sipral_call_config_t::codecs` takes it, or NULL for the stack's own --
 * every flow but `FLOW_G729`. */
static const char *codecs_for_this_flow;

/* Whether the flow being opened is `FLOW_ICE_NAT`: an account that never
 * registers, calling the other stack straight at its NAT's address, from
 * sockets on ephemeral ports whose STUN answers go straight in. `FLOW_NAT`
 * asks the same STUN server and is none of those things. */
static int calling_a_peer;

/* `harness-c listen`: the signalling socket on the one port a caller or a
 * referrer is told to reach it at, `sipral_stack_config_t::ice` and
 * `::referrals` as SIPRAL_ICE and SIPRAL_REFERRALS name them. Zero on every
 * other flow, which is the stack's own default for both. */
static int listening;
static uint32_t ice_for_this_flow;
static uint32_t referrals_for_this_flow;

/* The server this run's flows are placed against, as the command line named
 * it: what `extension_for` needs to tell Asterisk's SDES extension from
 * FreeSWITCH's. */
static const char *server_for_this_run;

/* 8.10: the SRTP policy the account a flow opens holds its calls to, a
 * `SIPRAL_SRTP_*` in `sipral_account_config_t::srtp`, or zero for the
 * stack's own -- every flow but the three that prove the policy per
 * account. */
static uint32_t account_srtp_for_this_flow;

/* 8.10, `harness-c stir`: what the account being opened signs with and how
 * it verifies. A key and its certificate's URL, both or neither, and a
 * `SIPRAL_STIR_VERIFICATION_*`. */
static const uint8_t *stir_key_for_this_flow;
static size_t stir_key_len_for_this_flow;
static const char *stir_url_for_this_flow;
static uint32_t stir_verification_for_this_flow;

/* ABI 0.36: what a party the flow being opened holds is sent, a
 * `SIPRAL_HELD_AUDIO_*` (zero, silence, on every flow but
 * `FLOW_HOLD_APPLICATION`), and the realms its account's password answers,
 * one per line (NULL, the ones its REGISTERs meet, on every flow but
 * `FLOW_TWO_REALMS`). */
static uint32_t held_audio_for_this_flow;

/* `harness-c push`: the RFC 8599 parameters the account being opened puts on
 * its REGISTER -- the service, the token the lab's notification service
 * handed out, and the service's own parameter -- or NULL for an account
 * that asks for no push, which is every other one. */
static const char *push_provider_for_this_flow;
static const char *push_prid_for_this_flow;
static const char *push_param_for_this_flow;
static const char *realms_for_this_flow;

/* Whether SIPRAL_REGISTRAR_KEEPALIVE says `off`. */
static int keepalive_off(void)
{
    const char *said = getenv("SIPRAL_REGISTRAR_KEEPALIVE");
    return said != NULL && strcmp(said, "off") == 0;
}

static void wrong(const char *what, sipral_status_t status)
{
    if (trouble[0] == '\0') {
        (void)snprintf(trouble, sizeof trouble, "%s: %s", what,
                       sipral_status_name(status));
    }
}

static void wrong_text(const char *what)
{
    if (trouble[0] == '\0') {
        (void)snprintf(trouble, sizeof trouble, "%s", what);
    }
}

/* Everything waiting to go out on the signalling socket. */
static void flush_signalling(struct endpoint *end)
{
    static uint8_t out[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    for (;;) {
        sipral_transmit_t message;
        struct sockaddr_in to;
        memset(&message, 0, sizeof message);
        message.size = sizeof message;
        message.data = out;
        message.capacity = sizeof out;
        message.destination = destination;
        message.destination_capacity = sizeof destination;
        if (sipral_stack_poll_transmit(end->stack, &message) != SIPRAL_STATUS_OK) {
            return;
        }
        /* nothing left to send, which is how the draining loop ends */
        if (message.len == 0) {
            return;
        }
        if (message.transport != SIPRAL_TRANSPORT_MAIN && end->sip_tcp_fd >= 0) {
            size_t written = 0;
            while (written < message.len) {
                ssize_t put = send(end->sip_tcp_fd, out + written, message.len - written,
                                   NO_SIGNAL);
                if (put <= 0) {
                    break;
                }
                written += (size_t)put;
            }
        } else if (address_of(destination, &to) == 0) {
            (void)sendto(end->sip_fd, out, message.len, 0,
                         (const struct sockaddr *)&to, sizeof to);
        }
        if (message.len > 12u && memcmp(out, "SIP/2.0 2", 9) == 0) {
            char head[sizeof end->answered_with];
            keep(head, sizeof head, out, message.len);
            if (strstr(head, " INVITE\r\n") != NULL) {
                keep(end->answered_with, sizeof end->answered_with, head, strlen(head));
            }
        }
    }
}

/* The transport number `harness-c stir` binds its TCP connections as. */
#define STIR_TCP_TRANSPORT 1u

/* Everything that has arrived on the signalling socket, and on the TCP
 * connection beside it when there is one. */
static void read_signalling(struct endpoint *end, uint64_t now)
{
    static uint8_t in[DATAGRAM];
    if (end->sip_tcp_fd >= 0) {
        ssize_t got = recv(end->sip_tcp_fd, in, sizeof in, 0);
        if (got > 0) {
            (void)sipral_stack_receive_stream(end->stack, STIR_TCP_TRANSPORT, in, (size_t)got,
                                              now);
        }
    }
    for (;;) {
        struct sockaddr_in from;
        socklen_t length = sizeof from;
        char from_text[SIPRAL_ADDRESS_BYTES];
        ssize_t got = recvfrom(end->sip_fd, in, sizeof in, 0,
                               (struct sockaddr *)&from, &length);
        if (got <= 0) {
            return;
        }
        if (address_text(&from, from_text, sizeof from_text) != 0) {
            continue;
        }
        if (end->withhold_stun && stun_for_this_flow != NULL
            && strcmp(from_text, stun_for_this_flow) == 0) {
            if ((size_t)got <= sizeof end->withheld) {
                memcpy(end->withheld, in, (size_t)got);
                end->withheld_len = (size_t)got;
                keep(end->withheld_from, sizeof end->withheld_from, from_text,
                     strlen(from_text));
            }
            continue;
        }
        /* a refusal here is one packet's worth of trouble and no more: an
         * ordinary morning on a public SIP port is a stream of bytes that are
         * not messages, and the ABI's own documentation says to log it and
         * carry on */
        (void)sipral_stack_receive_datagram(
            end->stack, SIPRAL_TRANSPORT_MAIN, in, (size_t)got, from_text,
            strlen(from_text), end->sip_address, strlen(end->sip_address), now);
    }
}

/* One media packet the library handed back, put on the wire. */
static void send_media(struct endpoint *end, const uint8_t *data, size_t len,
                       const char *destination)
{
    struct sockaddr_in to;
    if (len == 0 || address_of(destination, &to) != 0) {
        return;
    }
    (void)sendto(end->rtp_fd, data, len, 0, (const struct sockaddr *)&to, sizeof to);
}

/* Bytes for the RTP socket's connection to the TURN server, written whole
 * and in order: what the library marked TCP. Anything that cannot be
 * written is a connection lost, said so, and closed. */
static void send_on_turn(struct endpoint *end, const uint8_t *data, size_t len, uint64_t now)
{
    size_t done = 0;
    if (end->turn_fd < 0) {
        return;
    }
    while (done < len) {
        ssize_t wrote = send(end->turn_fd, data + done, len - done, NO_SIGNAL);
        if (wrote < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            continue;
        }
        if (wrote <= 0) {
            (void)close(end->turn_fd);
            end->turn_fd = -1;
            (void)sipral_stack_turn_closed(end->stack, end->rtp_address, strlen(end->rtp_address),
                                           now);
            return;
        }
        done += (size_t)wrote;
    }
    end->turn_bytes_out += len;
}

/* One packet the library handed back, sent the way it is marked: a datagram
 * from the RTP socket, or bytes on that socket's connection to the TURN
 * server. */
static void send_marked(struct endpoint *end, const uint8_t *data, size_t len,
                        const char *destination, uint32_t protocol, uint64_t now)
{
    if (protocol == SIPRAL_TRANSPORT_TCP) {
        send_on_turn(end, data, len, now);
    } else {
        send_media(end, data, len, destination);
    }
}

/* The RTP socket's connection to the TURN server, as the stack asks for it
 * (`SIPRAL_EVENT_KIND_TURN_STREAM`): opened and said to be, and read on
 * every turn from then on, everything it carried handed in; its closing, by
 * either side, said or done. */
static void run_turn(struct endpoint *end, uint64_t now)
{
    static uint8_t in[DATAGRAM];
    if (end->seen.turn_asked == SIPRAL_TURN_STREAM_OPEN && end->turn_fd < 0) {
        struct sockaddr_in to;
        int on = 1;
        int fd = -1;
        end->seen.turn_asked = 0;
        if (address_of(end->seen.turn_server, &to) == 0) {
            fd = socket(AF_INET, SOCK_STREAM, 0);
        }
        if (fd >= 0 && connect(fd, (const struct sockaddr *)&to, sizeof to) != 0) {
            (void)close(fd);
            fd = -1;
        }
        if (fd < 0) {
            (void)sipral_stack_turn_closed(end->stack, end->rtp_address, strlen(end->rtp_address),
                                           now);
            return;
        }
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
#ifdef SO_NOSIGPIPE
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
        (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        end->turn_fd = fd;
        if (sipral_stack_turn_connected(end->stack, end->rtp_address, strlen(end->rtp_address),
                                        now)
            != SIPRAL_STATUS_OK) {
            wrong_text("the stack refused the connection it asked for");
        }
    }
    while (end->turn_fd >= 0) {
        ssize_t got = recv(end->turn_fd, in, sizeof in, 0);
        sipral_status_t taken;
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            break;
        }
        if (got <= 0) {
            (void)close(end->turn_fd);
            end->turn_fd = -1;
            (void)sipral_stack_turn_closed(end->stack, end->rtp_address, strlen(end->rtp_address),
                                           now);
            break;
        }
        end->turn_bytes_in += (size_t)got;
        taken = sipral_stack_turn_receive(end->stack, end->rtp_address, strlen(end->rtp_address),
                                          in, (size_t)got, now);
        if (taken == SIPRAL_STATUS_STREAM_BROKEN) {
            wrong_text("the connection to the TURN server stopped carrying TURN messages");
            (void)close(end->turn_fd);
            end->turn_fd = -1;
        }
    }
}

/* The connection closed when the stack says nothing more will be written
 * on it: after this turn's queues, the Refresh that gives the relay back
 * among them, went out. */
static void close_turn_when_done(struct endpoint *end)
{
    if (end->seen.turn_asked == SIPRAL_TURN_STREAM_CLOSE) {
        end->seen.turn_asked = 0;
        if (end->turn_fd >= 0) {
            (void)close(end->turn_fd);
            end->turn_fd = -1;
        }
    }
}

/* Whether `data` is a TURN Refresh request (RFC 8656 §7.2) whose LIFETIME is
 * zero: the one that deletes an allocation. Read off the wire format itself --
 * a 20-byte header with the magic cookie, then type-length-value attributes
 * padded to four bytes -- rather than taken on trust from where it was sent,
 * because an RTCP goodbye leaves through the same queue to the same server
 * when the call's media ran over the relay. */
static int releases_a_relay(const uint8_t *data, size_t len)
{
    size_t at = 20u;
    size_t body;
    if (len < 20u || data[0] != 0x00u || data[1] != 0x04u || data[4] != 0x21u
        || data[5] != 0x12u || data[6] != 0xA4u || data[7] != 0x42u) {
        return 0;
    }
    body = ((size_t)data[2] << 8) | (size_t)data[3];
    if (20u + body > len) {
        return 0;
    }
    while (at + 4u <= 20u + body) {
        unsigned kind = ((unsigned)data[at] << 8) | (unsigned)data[at + 1u];
        size_t size = ((size_t)data[at + 2u] << 8) | (size_t)data[at + 3u];
        if (at + 4u + size > 20u + body) {
            return 0;
        }
        if (kind == 0x000Du && size == 4u) {
            return data[at + 4u] == 0u && data[at + 5u] == 0u && data[at + 6u] == 0u
                   && data[at + 7u] == 0u;
        }
        at += 4u + ((size + 3u) & ~(size_t)3u);
    }
    return 0;
}

/* Count `data`, just sent to `destination`, if it gave a relay back: three
 * seconds after ICE settles on a pair that does not use this end's relay it
 * leaves through `sipral_media_poll_transmit`, and when the call ends through
 * `sipral_stack_poll_farewell`, so both are watched. */
static void note_given_back(struct endpoint *end, const uint8_t *data, size_t len,
                            const char *destination, uint32_t protocol)
{
    if (releases_a_relay(data, len)) {
        end->relays_given_back++;
        end->given_back_over = protocol;
        keep(end->given_back_to, sizeof end->given_back_to, destination, strlen(destination));
    }
}

/* Everything the media side owes, and everything it is owed.
 *
 * The three-part shape every driver of this ABI needs and `docs/08-ffi.md`
 * spells out: hand in what arrived, take the frame that is due, and drain what
 * is waiting. A driver that skips the last is a call that is up with no audio
 * and no error.
 */
/* One frame this end sent while it held the call: counted loud or quiet if
 * it is a G.711 frame in the clear (payload type 0 or 8, RFC 3551 section 6),
 * left alone otherwise. A silent frame is one byte repeated; the tone, or the
 * pause between its spurts, is told apart by the payload alone. */
static void note_held_frame(struct endpoint *end, const uint8_t *rtp, size_t len)
{
    size_t header;
    size_t at;
    uint8_t type;
    int varied = 0;
    if (len <= 12u || (rtp[0] & 0xC0u) != 0x80u) {
        return;
    }
    type = (uint8_t)(rtp[1] & 0x7Fu);
    if (type != 0u && type != 8u) {
        return;
    }
    header = 12u + 4u * (size_t)(rtp[0] & 0x0Fu);
    if ((rtp[0] & 0x10u) != 0u) {
        if (len < header + 4u) {
            return;
        }
        header += 4u + 4u * (((size_t)rtp[header + 2u] << 8) | rtp[header + 3u]);
    }
    if (len <= header + 1u) {
        return;
    }
    for (at = header + 1u; at < len; at++) {
        if (rtp[at] != rtp[header]) {
            varied = 1;
            break;
        }
    }
    if (varied) {
        end->held_loud++;
    } else {
        end->held_quiet++;
    }
}

static void run_media(struct endpoint *end, uint64_t now)
{
    static uint8_t in[DATAGRAM];
    static uint8_t out[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    static int16_t samples[MAX_FRAME_SAMPLES];
    static int16_t heard[MAX_FRAME_SAMPLES];
    sipral_media_packet_t packet;
    sipral_status_t status;

    if (end->media == SIPRAL_HANDLE_NONE) {
        return;
    }

    for (;;) {
        struct sockaddr_in from;
        socklen_t length = sizeof from;
        char from_text[SIPRAL_ADDRESS_BYTES];
        uint32_t arrival = 0;
        ssize_t got = recvfrom(end->rtp_fd, in, sizeof in, 0,
                               (struct sockaddr *)&from, &length);
        if (got <= 0) {
            break;
        }
        if (address_text(&from, from_text, sizeof from_text) != 0) {
            continue;
        }
        status = sipral_media_receive(end->media, in, (size_t)got, from_text,
                                      strlen(from_text), now, &arrival);
        if (status == SIPRAL_STATUS_WRONG_STATE && end->mapping_media) {
            /* the call has ended, and what still arrives is the TURN
             * server's answer to the Refresh that gave its relay back,
             * which the stack follows while sipral_stack_nat_held says so */
            (void)sipral_stack_receive_stun(end->stack, in, (size_t)got, from_text,
                                            strlen(from_text), end->rtp_address,
                                            strlen(end->rtp_address), now);
            continue;
        }
        if (status != SIPRAL_STATUS_OK) {
            continue;
        }
        if (arrival == SIPRAL_ARRIVAL_QUEUED) {
            end->received++;
        } else if (arrival == SIPRAL_ARRIVAL_DROPPED) {
            end->refused++;
        }
    }

    /* whatever the handshake or the connectivity checks owe the far end,
     * ungated by the frame clock: a record that never leaves is a call that
     * never keys, and a check that never leaves is a call that never chooses
     * a path */
    for (;;) {
        memset(&packet, 0, sizeof packet);
        packet.size = sizeof packet;
        packet.data = out;
        packet.capacity = sizeof out;
        packet.destination = destination;
        packet.destination_capacity = sizeof destination;
        if (sipral_media_poll_transmit(end->media, now, &packet) != SIPRAL_STATUS_OK
            || packet.len == 0) {
            break;
        }
        send_marked(end, out, packet.len, destination, packet.protocol, now);
        note_given_back(end, out, packet.len, destination, packet.protocol);
    }

    if (now < end->next_frame_ms) {
        return;
    }
    end->next_frame_ms = now + 20u;

    /* the earpiece, first: a frame taken is a frame the buffer may move on */
    {
        size_t written = 0;
        uint32_t source = 0;
        size_t room = end->frame_samples;
        if (room > MAX_FRAME_SAMPLES) {
            room = MAX_FRAME_SAMPLES;
        }
        memset(heard, 0, room * sizeof heard[0]);
        if (sipral_media_playback(end->media, samples, room, &written, &source)
                == SIPRAL_STATUS_OK
            && source == SIPRAL_PLAYBACK_PACKET) {
            if (loudness(samples, written) >= AUDIBLE) {
                end->audible++;
            }
            memcpy(heard, samples, written * sizeof samples[0]);
        }
    }

    /* and the microphone: the tone, or what was just heard when this end
     * is the echo */
    {
        size_t room = end->frame_samples;
        if (room > MAX_FRAME_SAMPLES) {
            room = MAX_FRAME_SAMPLES;
        }
        if (end->echoing) {
            memcpy(samples, heard, room * sizeof samples[0]);
        } else if (in_spurt(now - end->media_since_ms)) {
            tone(samples, room, end->sample_rate, &end->phase);
        } else {
            memset(samples, 0, room * sizeof samples[0]);
        }
        memset(&packet, 0, sizeof packet);
        packet.size = sizeof packet;
        packet.data = out;
        packet.capacity = sizeof out;
        packet.destination = destination;
        packet.destination_capacity = sizeof destination;
        if (sipral_media_capture(end->media, now, samples, room, &packet)
                == SIPRAL_STATUS_OK
            && packet.len > 0) {
            if (end->watching_hold) {
                note_held_frame(end, out, packet.len);
            }
            send_marked(end, out, packet.len, destination, packet.protocol, now);
            end->sent++;
            end->media_over = packet.protocol;
            keep(end->media_to, sizeof end->media_to, destination, strlen(destination));
        }
    }

    /* the control traffic RFC 3550 §6.3 schedules, after every frame, as the
     * header says to */
    memset(&packet, 0, sizeof packet);
    packet.size = sizeof packet;
    packet.data = out;
    packet.capacity = sizeof out;
    packet.destination = destination;
    packet.destination_capacity = sizeof destination;
    if (sipral_media_poll_rtcp(end->media, now, &packet) == SIPRAL_STATUS_OK) {
        send_marked(end, out, packet.len, destination, packet.protocol, now);
    }
}

/* The RTP socket's own STUN exchange, before the call it is for has media:
 * send what the stack asks from the socket it names, and hand back whatever
 * arrives on it -- the servers' answers, and once the call is placed, what
 * the far end sends before this end holds the call's media handle, its first
 * connectivity checks among them, which the library keeps for the call.
 * `FLOW_NAT` and `FLOW_ICE_NAT` only; on every other flow nothing is asked,
 * and nothing is read from the socket until the media handle exists. */
static void run_stun(struct endpoint *end, uint64_t now)
{
    static uint8_t in[DATAGRAM];
    static uint8_t out[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    static char source[SIPRAL_ADDRESS_BYTES];
    sipral_status_t taken;

    /* before the media handle, and again once the call has ended: then the
     * Refresh that gives its relay back goes again here after a 438 (RFC 8656
     * section 8.3). While the call runs the queue is whoever asked it, like
     * `move_media` for the socket it moves the call to */
    if (!end->mapping_media || (end->media != SIPRAL_HANDLE_NONE && !end->seen.ended)) {
        return;
    }
    for (;;) {
        sipral_transmit_t request;
        memset(&request, 0, sizeof request);
        request.size = sizeof request;
        request.data = out;
        request.capacity = sizeof out;
        request.destination = destination;
        request.destination_capacity = sizeof destination;
        request.source = source;
        request.source_capacity = sizeof source;
        if (sipral_stack_poll_stun(end->stack, &request) != SIPRAL_STATUS_OK
            || request.len == 0) {
            break;
        }
        /* the library names the socket, and this harness has one RTP socket:
         * one that named another would be a request asking the wrong
         * question, and is not sent */
        if (strcmp(source, end->rtp_address) != 0) {
            wrong_text("a STUN request named a socket this end never asked about");
            continue;
        }
        send_marked(end, out, request.len, destination, request.protocol, now);
        note_given_back(end, out, request.len, destination, request.protocol);
    }
    /* with a media handle, `run_media` reads the socket */
    if (end->media != SIPRAL_HANDLE_NONE) {
        return;
    }
    for (;;) {
        struct sockaddr_in from;
        socklen_t length = sizeof from;
        char from_text[SIPRAL_ADDRESS_BYTES];
        ssize_t got = recvfrom(end->rtp_fd, in, sizeof in, 0,
                               (struct sockaddr *)&from, &length);
        if (got <= 0) {
            break;
        }
        if (address_text(&from, from_text, sizeof from_text) != 0) {
            continue;
        }
        /* anything that is neither a server's answer nor the call's is
         * refused, one datagram's worth */
        taken = sipral_stack_receive_stun(end->stack, in, (size_t)got, from_text,
                                          strlen(from_text), end->rtp_address,
                                          strlen(end->rtp_address), now);
        if (end->call != SIPRAL_HANDLE_NONE) {
            end->early++;
            if (taken != SIPRAL_STATUS_OK) {
                end->early_refused++;
            }
        }
    }
}

/* What a call that has ended still owes: its RTCP goodbye, and the Refresh
 * that gives its relay back, both sent from the call's own socket. Drained
 * after every poll rather than only the ones that ended a call, as the header
 * asks, since a call that turns out not to use its relay queues the Refresh
 * earlier -- then, while its media runs, through `sipral_media_poll_transmit`
 * instead, which `run_media` counts the same way. */
static void run_farewells(struct endpoint *end, uint64_t now)
{
    static uint8_t out[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    for (;;) {
        sipral_handle_t call = SIPRAL_HANDLE_NONE;
        sipral_media_packet_t packet;
        memset(&packet, 0, sizeof packet);
        packet.size = sizeof packet;
        packet.data = out;
        packet.capacity = sizeof out;
        packet.destination = destination;
        packet.destination_capacity = sizeof destination;
        if (sipral_stack_poll_farewell(end->stack, &call, &packet) != SIPRAL_STATUS_OK
            || packet.len == 0) {
            return;
        }
        send_marked(end, out, packet.len, destination, packet.protocol, now);
        note_given_back(end, out, packet.len, destination, packet.protocol);
    }
}

/* One turn of everything. */
static void pump(struct endpoint *end, uint64_t now)
{
    sipral_poll_result_t result;
    memset(&result, 0, sizeof result);
    result.size = sizeof result;
    (void)sipral_stack_poll(end->stack, now, &result);
    flush_signalling(end);
    read_signalling(end, now);
    run_turn(end, now);
    run_stun(end, now);
    run_media(end, now);
    run_farewells(end, now);
    close_turn_when_done(end);
    flush_signalling(end);
}

/* Turn the loop until `wanted` says the flow may move on, or until patience
 * runs out. Answers whether it was `wanted` that stopped it. */
static int wait_until(struct endpoint *end, int (*wanted)(const struct endpoint *),
                      unsigned patience_ms)
{
    uint64_t deadline = now_ms() + patience_ms;
    for (;;) {
        uint64_t now = now_ms();
        pump(end, now);
        if (wanted != NULL && wanted(end)) {
            return 1;
        }
        if (now >= deadline) {
            return 0;
        }
        sleep_ms(5);
    }
}

/* -- the conditions a flow waits on --------------------------------------- */

static int registered(const struct endpoint *end)
{
    return end->seen.registration == SIPRAL_REGISTRATION_STATE_REGISTERED
           || end->seen.registration == SIPRAL_REGISTRATION_STATE_FAILED;
}

static int unregistered(const struct endpoint *end)
{
    return end->seen.registration == SIPRAL_REGISTRATION_STATE_UNREGISTERED
           || end->seen.registration == SIPRAL_REGISTRATION_STATE_FAILED;
}

static int answered(const struct endpoint *end)
{
    return end->seen.confirmed || end->seen.ended;
}

static int hung_up(const struct endpoint *end)
{
    return end->seen.ended;
}

/* Whether the stack is done with the media socket's relay: the server has
 * answered the Refresh that gave it back, or there was none to give back. */
static int relay_let_go(const struct endpoint *end)
{
    uint32_t still = 1u;
    if (sipral_stack_nat_held(end->stack, end->rtp_address, strlen(end->rtp_address), &still)
        != SIPRAL_STATUS_OK) {
        return 1;
    }
    return still == 0u;
}

static int held(const struct endpoint *end)
{
    return end->seen.held_here || end->seen.ended;
}

static int resumed(const struct endpoint *end)
{
    /* the hold has to have been agreed before its undoing means anything:
     * `held_here` is false before the hold as well as after the resume */
    return (end->seen.held_once && !end->seen.held_here) || end->seen.ended;
}

/* `held`, given up on early if the handshake that keys this call has
 * already failed -- waiting out the rest of the flow's patience for a hold
 * that has nothing left to say would only hide the reason with a timeout. */
static int held_or_unkeyable(const struct endpoint *end)
{
    return held(end) || end->seen.media_failed;
}

/* `resumed`, the same way. */
static int resumed_or_unkeyable(const struct endpoint *end)
{
    return resumed(end) || end->seen.media_failed;
}

/* Real media has arrived -- as opposed to the handshake's own records, which
 * `sipral_media_receive` reports as `SIPRAL_ARRIVAL_HANDSHAKE` and this
 * driver never counts in `received` -- or the handshake has already failed,
 * so there is nothing left this wait could be for. */
static int keyed_media_arrived(const struct endpoint *end)
{
    return end->received > 0 || end->seen.media_failed;
}

static int handed_over(const struct endpoint *end)
{
    return end->seen.transfer_done || end->seen.transfer_failed || end->seen.ended;
}

static int named_back(const struct endpoint *end)
{
    return end->seen.digit_named_back || end->seen.ended;
}

static int info_answered_and_named_back(const struct endpoint *end)
{
    return (end->seen.dtmf_sent && end->seen.digit_named_back) || end->seen.ended;
}

/* The change this end asked for, agreed or refused. */
static int change_settled(const struct endpoint *end)
{
    return end->seen.session_changes > end->changes_before || end->seen.change_refused
           || end->seen.ended;
}

/* `FLOW_NAT`: the STUN server has said where the signalling socket is. */
static int sip_mapped(const struct endpoint *end)
{
    return end->seen.sip_mapped;
}

/* And where the RTP socket is. */
static int media_mapped(const struct endpoint *end)
{
    return end->seen.media_mapped;
}

/* `FLOW_MESSAGE`'s own send reached a final answer, whatever it was. */
static int message_accepted(const struct endpoint *end)
{
    return end->seen.message_sent;
}

/* The lab's own echo dialplan sent a MESSAGE back. */
static int message_echoed(const struct endpoint *end)
{
    return end->seen.message_received;
}

/* `FLOW_MWI`'s own subscription reached a state worth reading: granted, or
 * gone before it was. */
static int subscribed_or_ended(const struct endpoint *end)
{
    return end->seen.subscribed || end->seen.subscription_ended;
}

/* A message-summary NOTIFY arrived -- the first one is the baseline, read
 * before the voicemail call is placed. */
static int mailbox_notified(const struct endpoint *end)
{
    return end->seen.mailbox_notified || end->seen.subscription_ended;
}

/* The mailbox's `new` count, on the latest notification, reads higher than
 * `flow_mwi`'s own baseline. */
static int mailbox_counted(const struct endpoint *end)
{
    return end->seen.mailbox_new_count > end->mailbox_baseline || end->seen.subscription_ended;
}

/* -- opening and closing an end ------------------------------------------- */

/* This run's own entropy, drawn once by `main` before the flow loop and read
 * by every `seeds_for` after that -- a run-scoped global rather than a
 * parameter threaded through `open_endpoint`, for the same reason
 * `trouble` above is one. All zero until `run_entropy` or a parsed
 * `SIPRAL_HARNESS_SEED` fills it. */
static uint8_t g_run_seed[32];

/* Thirty-two octets from the operating system, read straight off
 * `/dev/urandom` rather than through `getentropy`: that call is not POSIX,
 * glibc gates its declaration behind `_GNU_SOURCE`/`_DEFAULT_SOURCE`, and the
 * symbol itself is glibc 2.25 and newer only -- the live PBX lab host's
 * glibc predates both the header and the function. Every platform this file
 * targets has `/dev/urandom`, and this is the only thing it is used for.
 * Zero on success, -1 if it could not be opened or read in full, `out` left
 * alone. */
static int run_entropy(uint8_t out[32])
{
    FILE *urandom;
    size_t got;
    urandom = fopen("/dev/urandom", "rb");
    if (urandom == NULL) {
        return -1;
    }
    got = fread(out, 1, 32, urandom);
    (void)fclose(urandom);
    return got == 32 ? 0 : -1;
}

/* One hex digit, either case; -1 for anything else, so a caller can tell a
 * malformed pair from a genuine zero rather than have `sscanf`'s own
 * variable-width match silently accept one. */
static int hex_nibble(char digit, unsigned *out)
{
    if (digit >= '0' && digit <= '9') {
        *out = (unsigned)(digit - '0');
        return 0;
    }
    if (digit >= 'a' && digit <= 'f') {
        *out = (unsigned)(digit - 'a' + 10);
        return 0;
    }
    if (digit >= 'A' && digit <= 'F') {
        *out = (unsigned)(digit - 'A' + 10);
        return 0;
    }
    return -1;
}

/* `SIPRAL_HARNESS_SEED`: 64 hex digits, or nothing parsed and -1. */
static int parse_hex_seed(const char *text, uint8_t out[32])
{
    size_t index;
    if (text == NULL || strlen(text) != 64u) {
        return -1;
    }
    for (index = 0; index < 32u; index++) {
        unsigned high, low;
        if (hex_nibble(text[index * 2u], &high) != 0
            || hex_nibble(text[index * 2u + 1u], &low) != 0) {
            return -1;
        }
        out[index] = (uint8_t)((high << 4u) | low);
    }
    return 0;
}

static void seed_hex(const uint8_t seed[32], char out[65])
{
    size_t index;
    for (index = 0; index < 32u; index++) {
        (void)snprintf(out + index * 2u, 3, "%02x", seed[index]);
    }
}

/* The entropy a flow's stack is given: a fixed pattern per flow, folded by
 * XOR with this run's own entropy (`g_run_seed`, drawn once by `main`).
 *
 * The pattern alone -- fixed, no platform entropy -- is what it was before
 * `main` started drawing `g_run_seed`: reproducible within a run, but the
 * same on every run, so two runs of the same flow sent the same `Call-ID`,
 * the same `From` tag and the same first branch. RFC 3261 §8.1.1.4 wants a
 * `Call-ID` globally unique and §19.3 wants tags random; a proxy that still
 * held the previous run's transaction or dialog answered the new one 482
 * Request Merged, which is what happened running two of this harness's own
 * `call` flow at once against the lab's Kamailio. XOR cannot undo the
 * per-flow variation `which` already gives two flows of one run: `a != b`
 * implies `a ^ r != b ^ r` for the same `r`, so the two still differ, and the
 * ABI's requirement that the signalling and media seeds differ from each
 * other (`docs/20-security-model.md` says why) survives folding the same
 * way.
 *
 * `which` still varies them **per flow**, and that is not decoration. A
 * stack's `Call-ID` for its registration is drawn from the signalling seed
 * once per boot cycle (RFC 3261 §10.2), so six flows from one seed are six
 * registrations that call themselves the same dialogue with a CSeq that
 * starts again from one -- and a registrar that has seen the first refuses
 * the rest as out of order. What that looks like from here is every other
 * flow failing to register for no reason it can see, which is exactly what
 * happened the first time this was run against Asterisk.
 */
static void seeds_for(unsigned which, uint8_t signalling[32], uint8_t media[32])
{
    unsigned index;
    for (index = 0; index < 32u; index++) {
        signalling[index] =
            (uint8_t)((0x11u + index * 7u + which * 29u) ^ g_run_seed[index]);
        media[index] = (uint8_t)((0xF1u - index * 5u + which * 37u) ^ g_run_seed[index]);
    }
}

static void close_endpoint(struct endpoint *end)
{
    if (end->sip_tcp_fd >= 0) {
        (void)close(end->sip_tcp_fd);
        end->sip_tcp_fd = -1;
    }
    if (end->stack != SIPRAL_HANDLE_NONE) {
        (void)sipral_stack_destroy(end->stack);
        end->stack = SIPRAL_HANDLE_NONE;
    }
    if (end->sip_fd >= 0) {
        (void)close(end->sip_fd);
        end->sip_fd = -1;
    }
    if (end->rtp_fd >= 0) {
        (void)close(end->rtp_fd);
        end->rtp_fd = -1;
    }
    if (end->turn_fd >= 0) {
        (void)close(end->turn_fd);
        end->turn_fd = -1;
    }
}

/* Bind the sockets, build the stack, and add the account -- everything a flow
 * needs before it has anything to say. */
static int open_endpoint(struct endpoint *end, unsigned which, const char *server,
                         const struct sockaddr_in *remote, const char *user,
                         const char *pass)
{
    sipral_stack_config_t config;
    sipral_account_config_t account;
    struct sockaddr_in sip_local;
    struct sockaddr_in rtp_local;
    uint8_t signalling_seed[32];
    uint8_t media_seed[32];
    char routable[INET_ADDRSTRLEN];
    char registrar[128];
    char contact[192];
    char registrar_address[SIPRAL_ADDRESS_BYTES];
    sipral_status_t status;

    memset(end, 0, sizeof *end);
    end->sip_fd = -1;
    end->rtp_fd = -1;
    end->sip_tcp_fd = -1;
    end->turn_fd = -1;
    end->seen.marker = MARKER;
    end->server = *remote;
    /* from before the first poll, which is when the signalling socket's
     * first request goes out */
    end->withhold_stun = stun_for_this_flow != NULL && !calling_a_peer;

    if (route_to(remote, routable, sizeof routable) != 0) {
        wrong_text("no route to the lab network");
        return -1;
    }
    /* behind the lab's NAT, at the two ports it moves (NAT_SIP_PORT); a
     * listener at the port its caller is told to use */
    end->sip_fd = bind_udp_at(&sip_local, end->withhold_stun ? NAT_SIP_PORT
                                          : listening        ? 5060u
                                                             : 0u);
    end->rtp_fd = bind_udp_at(&rtp_local, end->withhold_stun ? NAT_RTP_PORT : 0u);
    if (end->sip_fd < 0 || end->rtp_fd < 0) {
        wrong_text("cannot bind a socket");
        close_endpoint(end);
        return -1;
    }
    /* the wildcard the sockets are bound on is not an address a peer can send
     * to, so what is advertised is the address the route picked */
    (void)snprintf(end->sip_address, sizeof end->sip_address, "%s:%u", routable,
                   (unsigned)ntohs(sip_local.sin_port));
    (void)snprintf(end->rtp_address, sizeof end->rtp_address, "%s:%u", routable,
                   (unsigned)ntohs(rtp_local.sin_port));

    memset(&config, 0, sizeof config);
    config.size = sizeof config;
    config.event_callback = on_event;
    config.event_user_data = &end->seen;
    config.transport = SIPRAL_TRANSPORT_UDP;
    config.bind_address = end->sip_address;
    config.bind_address_len = strlen(end->sip_address);
    seeds_for(which, signalling_seed, media_seed);
    config.entropy = signalling_seed;
    config.entropy_len = sizeof signalling_seed;
    config.media_seed = media_seed;
    config.media_seed_len = sizeof media_seed;
    /* the lab's own catalogue: the two G.711 laws, which is what every server
     * in it offers and what the Rust harness asks for too */
    config.codecs = "PCMU,PCMA";
    config.codecs_len = strlen("PCMU,PCMA");
    config.media_clock_unix_seconds = (uint64_t)time(NULL);
    config.ice = ice_for_this_flow;
    config.referrals = referrals_for_this_flow;
    config.held_audio = held_audio_for_this_flow;
    /* the registrar keep-alive behind a NAT is the stack's default; the lab's
     * `nat-idle` step turns it off once, with SIPRAL_REGISTRAR_KEEPALIVE=off,
     * to show the call it exists for is lost without it */
    config.registrar_keepalive = keepalive_off() ? SIPRAL_TOGGLE_OFF : 0u;
    if (stun_for_this_flow != NULL) {
        /* scripts/lab.sh's `robust` step names a first server that is dead
         * and the lab's coturn behind it, to show the stack moving on */
        const char *fallbacks = getenv("SIPRAL_STUN_FALLBACKS");
        config.nat = SIPRAL_NAT_STUN;
        config.stun_server = stun_for_this_flow;
        config.stun_server_len = strlen(stun_for_this_flow);
        if (fallbacks != NULL && fallbacks[0] != '\0') {
            config.stun_fallbacks = fallbacks;
            config.stun_fallbacks_len = strlen(fallbacks);
        }
    }
    /* the relay rides on the STUN path above: the same media socket named
     * with `sipral_stack_nat_map` is given a relay on this server too */
    if (turn_for_this_flow != NULL) {
        config.turn_server = turn_for_this_flow;
        config.turn_server_len = strlen(turn_for_this_flow);
        config.turn_username = turn_user_for_this_flow;
        config.turn_username_len = strlen(turn_user_for_this_flow);
        config.turn_password = turn_password_for_this_flow;
        config.turn_password_len = strlen(turn_password_for_this_flow);
        config.turn_transport = turn_transport_for_this_flow;
    }

    status = sipral_stack_create(&config, &end->stack);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_create", status);
        close_endpoint(end);
        return -1;
    }

    /* a peer is called as the address this end is at, and knows it by
     * nothing else: interop/harness/src/ice_nat.rs's own `sip:caller@` */
    if (calling_a_peer) {
        (void)snprintf(end->aor, sizeof end->aor, "sip:%s@%s", user, end->sip_address);
    } else {
        (void)snprintf(end->aor, sizeof end->aor, "sip:%s@%s", user, server);
    }
    (void)snprintf(registrar, sizeof registrar, "sip:%s", server);
    (void)snprintf(contact, sizeof contact, "sip:%s@%s", user, end->sip_address);
    if (address_text(remote, registrar_address, sizeof registrar_address) != 0) {
        wrong_text("the registrar has no address");
        close_endpoint(end);
        return -1;
    }

    memset(&account, 0, sizeof account);
    account.size = sizeof account;
    account.aor = end->aor;
    account.aor_len = strlen(end->aor);
    /* no registrar for a peer: a `registrar_len` of zero is an account that
     * never registers, and whose requests go to `registrar_address` all the
     * same -- here the other stack's NAT, which forwards its SIP port */
    if (!calling_a_peer) {
        account.registrar = registrar;
        account.registrar_len = strlen(registrar);
        account.auth_user = user;
        account.auth_user_len = strlen(user);
        account.auth_password = pass;
        account.auth_password_len = strlen(pass);
        account.expires_seconds = 300u;
    }
    account.contact = contact;
    account.contact_len = strlen(contact);
    account.registrar_address = registrar_address;
    account.registrar_address_len = strlen(registrar_address);
    account.srtp = account_srtp_for_this_flow;
    account.stir_verification = stir_verification_for_this_flow;
    if (push_provider_for_this_flow != NULL && push_prid_for_this_flow != NULL) {
        account.push_provider = push_provider_for_this_flow;
        account.push_provider_len = strlen(push_provider_for_this_flow);
        account.push_prid = push_prid_for_this_flow;
        account.push_prid_len = strlen(push_prid_for_this_flow);
        if (push_param_for_this_flow != NULL) {
            account.push_param = push_param_for_this_flow;
            account.push_param_len = strlen(push_param_for_this_flow);
        }
    }
    if (realms_for_this_flow != NULL) {
        account.realms = realms_for_this_flow;
        account.realms_len = strlen(realms_for_this_flow);
    }
    if (stir_key_for_this_flow != NULL && stir_url_for_this_flow != NULL) {
        /* a signing account needs the wall clock, paired with this
         * program's own `now_ms`: a stack that only signs gives it with no
         * anchors */
        sipral_stir_config_t clock;
        memset(&clock, 0, sizeof clock);
        clock.size = sizeof clock;
        clock.unix_seconds = (uint64_t)time(NULL);
        status = sipral_stack_stir(end->stack, &clock, now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_stack_stir", status);
            close_endpoint(end);
            return -1;
        }
        account.stir_key = stir_key_for_this_flow;
        account.stir_key_len = stir_key_len_for_this_flow;
        account.stir_certificate_url = stir_url_for_this_flow;
        account.stir_certificate_url_len = strlen(stir_url_for_this_flow);
    }

    status = sipral_account_add(end->stack, &account, &end->account);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_add", status);
        close_endpoint(end);
        return -1;
    }
    return 0;
}

/* The media handle of a call that has just been confirmed, and the two numbers
 * every frame after it needs. */
static int open_media(struct endpoint *end, sipral_handle_t call)
{
    sipral_media_info_t info;
    sipral_status_t status = sipral_call_media(end->stack, call, &end->media);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_media", status);
        return -1;
    }
    memset(&info, 0, sizeof info);
    info.size = sizeof info;
    status = sipral_media_info(end->media, &info);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_media_info", status);
        return -1;
    }
    /* asked, never assumed: G.722 samples at a rate its RTP clock does not
     * count in, and a harness that guessed would send half a frame */
    end->frame_samples = info.frame_samples;
    end->sample_rate = info.sample_rate;
    end->media_since_ms = now_ms();
    end->next_frame_ms = end->media_since_ms;
    return 0;
}

/* Place a call at an extension on this server, and give it the RTP socket the
 * endpoint bound. `srtp` is a `SIPRAL_SRTP_*`, or zero for the stack's own
 * policy. */
static int place(struct endpoint *end, const char *server, const char *extension,
                 uint32_t srtp, sipral_handle_t *out_call)
{
    sipral_call_config_t call;
    char target[192];
    sipral_status_t status;
    (void)snprintf(target, sizeof target, "sip:%s@%s", extension, server);
    memset(&call, 0, sizeof call);
    call.size = sizeof call;
    call.target = target;
    call.target_len = strlen(target);
    call.media_address = end->rtp_address;
    call.media_address_len = strlen(end->rtp_address);
    call.srtp = srtp;
    if (codecs_for_this_flow != NULL) {
        call.codecs = codecs_for_this_flow;
        call.codecs_len = strlen(codecs_for_this_flow);
    }
    status = sipral_call_place(end->stack, end->account, &call, out_call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_place", status);
        return -1;
    }
    return 0;
}

/* -- the flows ------------------------------------------------------------ */

enum flow {
    FLOW_REGISTER,
    FLOW_CALL,
    FLOW_HOLD,
    FLOW_BLIND,
    FLOW_ATTENDED,
    FLOW_DTMF,
    FLOW_DTMF_INFO,
    FLOW_SRTP,
    FLOW_HOLD_CODEC_CHANGE,
    FLOW_MESSAGE,
    FLOW_MWI,
    /* 8.6.15: G.729 alone, to Asterisk's echo, as the one endpoint there that
     * allows it -- interop/harness/src/main.rs's own Flow::G729, and in the
     * same place in the run, after message waiting and before DTLS-SRTP. */
    FLOW_G729,
    FLOW_DTLS,
    /* The phone-to-phone peer: interop/harness/src/main.rs's own
     * Flow::PeerSrtp and Flow::PeerDtls, run only when SIPRAL_PEER names
     * baresip -- see runs_against() below. */
    FLOW_PEER_SRTP,
    FLOW_PEER_DTLS,
    /* interop/harness/src/main.rs's own Flow::PeerHangup: a call to the
     * peer's dedicated `baresip-hangup` account, ended by the far end on its
     * own rather than by this end -- scripts/lab.sh's own
     * `flows_baresip_hangup`, which triggers it through a `ctrl_tcp` command
     * `baresip_ctrl_hangup` sends. Gated on SIPRAL_PEER naming that account,
     * never "baresip" -- see runs_against() below -- so a run of the three
     * ordinary phone-to-phone flows never shares the account this one's
     * hangup command is aimed at. */
    FLOW_PEER_HANGUP,
    /* 8.5.5: registered and calling from behind a NAT, with the stack asking
     * a STUN server where its two sockets appear from. Run only when
     * SIPRAL_STUN_SERVER names one -- scripts/lab.sh's own `nat` step, which
     * also puts this process behind interop/nat's NAT. */
    FLOW_NAT,
    /* 8.5.5: the same account behind the same NAT, called: registered at
     * the address STUN reported, waiting for scripts/lab.sh's `nat` step to
     * have Asterisk call it, and answering through `sipral_call_answer_media`
     * -- what a phone's own layer does. Run only when SIPRAL_FLOWS names it,
     * since nothing calls it otherwise. */
    FLOW_NAT_INCOMING,
    /* 8.5.5: the calling half of two stacks behind two NATs finding each
     * other with full ICE -- interop/harness/src/ice_nat.rs's own `call`,
     * through this ABI, with the Rust harness answering behind the second
     * NAT. With SIPRAL_TURN_SERVER set its media socket also gets a relay,
     * which is scripts/lab.sh's own `turn` step. Run only when SIPRAL_FLOWS
     * names it. */
    FLOW_ICE_NAT,
    /* 8.10: the SRTP policy per account, against each server -- SDES
     * required, DTLS-SRTP required, and off -- set on the account rather
     * than on the call, and the encryption report read back. Run only when
     * SIPRAL_FLOWS names them: scripts/lab.sh's own `security` step. */
    FLOW_ACCOUNT_SDES,
    FLOW_ACCOUNT_DTLS,
    FLOW_ACCOUNT_OFF,
    /* ABI 0.36: held with `SIPRAL_HELD_AUDIO_APPLICATION`, the tone this end
     * sends going on through the hold, where FLOW_HOLD's stack, told
     * nothing, sends silence. Every server, like FLOW_HOLD. */
    FLOW_HOLD_APPLICATION,
    /* ABI 0.36: interop/kamailio/kamailio.cfg's `realm-elsewhere`, which
     * the proxy challenges under a realm of its own while the registrar
     * challenges REGISTERs under the lab's: answered when the account names
     * both realms, declined -- and the decline said -- when it names none.
     * Through Kamailio alone. */
    FLOW_TWO_REALMS,
    FLOW_REALM_UNNAMED,
    /* 8.12.24: registered behind the NAT at an account Asterisk rewrites
     * the Contact for, then moved to another socket the way a laptop moves
     * from a cable to Wi-Fi behind the same NAT -- what the application does
     * on the platform's notification, through this ABI. Run only when
     * SIPRAL_FLOWS names it, with a STUN server: scripts/lab.sh's own
     * `natmove` step, which calls the account once the move is done. */
    FLOW_NAT_MOVE,
    /* 8.12.28: registered behind the NAT, and the NAT forgetting the mapping
     * or moving it to another port, between calls and in one. Run only when
     * SIPRAL_FLOWS names it, with a STUN server: scripts/lab.sh's own
     * `nat-lose` step, which does to the NAT what the flow asks for. */
    FLOW_NAT_LOSE,
    FLOW_COUNT
};

/* The suite a DTLS-SRTP handshake chose, by the name RFC 4568, RFC 6188 and
 * RFC 7714 give it, for the result line. */
static const char *suite_name(uint32_t suite)
{
    switch (suite) {
    case SIPRAL_SRTP_SUITE_AES_CM80:
        return "AES_CM_128_HMAC_SHA1_80";
    case SIPRAL_SRTP_SUITE_AES_CM32:
        return "AES_CM_128_HMAC_SHA1_32";
    case SIPRAL_SRTP_SUITE_AES_F8:
        return "F8_128_HMAC_SHA1_80";
    case SIPRAL_SRTP_SUITE_AES256_CM80:
        return "AES_256_CM_HMAC_SHA1_80";
    case SIPRAL_SRTP_SUITE_AES256_CM32:
        return "AES_256_CM_HMAC_SHA1_32";
    case SIPRAL_SRTP_SUITE_AEAD_AES128_GCM:
        return "AEAD_AES_128_GCM";
    case SIPRAL_SRTP_SUITE_AEAD_AES256_GCM:
        return "AEAD_AES_256_GCM";
    default:
        return "an unnamed suite";
    }
}

static const char *flow_name(enum flow which)
{
    switch (which) {
    case FLOW_REGISTER:
        return "register";
    case FLOW_CALL:
        return "call";
    case FLOW_HOLD:
        return "hold and resume";
    case FLOW_BLIND:
        return "blind transfer";
    case FLOW_ATTENDED:
        return "attended transfer";
    case FLOW_DTMF:
        return "DTMF, RFC 4733";
    case FLOW_DTMF_INFO:
        return "DTMF, SIP INFO";
    case FLOW_SRTP:
        return "SRTP";
    case FLOW_HOLD_CODEC_CHANGE:
        return "hold with a codec change";
    case FLOW_MESSAGE:
        return "MESSAGE, echoed";
    case FLOW_MWI:
        return "message waiting indication";
    case FLOW_G729:
        return "G.729, echoed";
    case FLOW_DTLS:
        return "DTLS-SRTP, held and resumed";
    case FLOW_PEER_SRTP:
        return "SRTP, phone to phone";
    case FLOW_PEER_DTLS:
        return "DTLS-SRTP, phone to phone";
    case FLOW_PEER_HANGUP:
        return "call, ended by the far end";
    case FLOW_NAT:
        return "behind a NAT, through STUN";
    case FLOW_NAT_INCOMING:
        return "called behind a NAT, through STUN";
    case FLOW_ICE_NAT:
        return "full ICE through two NATs, calling";
    case FLOW_ACCOUNT_SDES:
        return "SDES required by the account";
    case FLOW_ACCOUNT_DTLS:
        return "DTLS-SRTP required by the account";
    case FLOW_ACCOUNT_OFF:
        return "SRTP off on the account";
    case FLOW_HOLD_APPLICATION:
        return "held, the application's audio sent on";
    case FLOW_TWO_REALMS:
        return "a server under two realms, both named";
    case FLOW_REALM_UNNAMED:
        return "a server under two realms, one unnamed, declined";
    case FLOW_NAT_MOVE:
        return "moved behind a NAT, at a registrar that rewrites Contacts";
    case FLOW_NAT_LOSE:
        return "behind a NAT that forgets or moves the mapping";
    case FLOW_COUNT:
    default:
        return "?";
    }
}

/* The name `SIPRAL_FLOWS` selects this flow by, which is the Rust harness's
 * own key for the same flow. */
static const char *flow_key(enum flow which)
{
    switch (which) {
    case FLOW_REGISTER:
        return "register";
    case FLOW_CALL:
        return "call";
    case FLOW_HOLD:
        return "hold";
    case FLOW_BLIND:
        return "blind";
    case FLOW_ATTENDED:
        return "attended";
    case FLOW_DTMF:
        return "dtmf";
    case FLOW_DTMF_INFO:
        return "dtmfinfo";
    case FLOW_SRTP:
        return "srtp";
    case FLOW_HOLD_CODEC_CHANGE:
        return "holdcodec";
    case FLOW_MESSAGE:
        return "message";
    case FLOW_MWI:
        return "mwi";
    case FLOW_G729:
        return "g729";
    case FLOW_DTLS:
        return "dtls";
    case FLOW_PEER_SRTP:
        return "peersrtp";
    case FLOW_PEER_DTLS:
        return "peerdtls";
    case FLOW_PEER_HANGUP:
        return "peerhangup";
    case FLOW_NAT:
        return "nat";
    case FLOW_NAT_INCOMING:
        return "natin";
    case FLOW_ICE_NAT:
        return "icenat";
    case FLOW_ACCOUNT_SDES:
        return "acctsdes";
    case FLOW_ACCOUNT_DTLS:
        return "acctdtls";
    case FLOW_ACCOUNT_OFF:
        return "acctoff";
    case FLOW_HOLD_APPLICATION:
        return "holdapp";
    case FLOW_TWO_REALMS:
        return "tworealms";
    case FLOW_REALM_UNNAMED:
        return "realmunnamed";
    case FLOW_NAT_MOVE:
        return "natmove";
    case FLOW_NAT_LOSE:
        return "natlose";
    case FLOW_COUNT:
    default:
        return "?";
    }
}

/* Whether `SIPRAL_FLOWS` names this flow: a comma-separated list of keys,
 * compared whole. A substring match would have `hold` select `holdcodec`
 * too, which is not what anybody who typed it meant. */
static int selected(const char *wanted, const char *key)
{
    size_t length = strlen(key);
    const char *at = wanted;
    while (*at != '\0') {
        const char *end;
        const char *stop;
        while (*at == ' ' || *at == ',') {
            at++;
        }
        end = strchr(at, ',');
        if (end == NULL) {
            end = at + strlen(at);
        }
        stop = end;
        while (stop > at && stop[-1] == ' ') {
            stop--;
        }
        if ((size_t)(stop - at) == length && strncmp(at, key, length) == 0) {
            return 1;
        }
        at = end;
    }
    return 0;
}

/* The account a flow places its call as.
 *
 * Four flows have one of their own on Asterisk, and for the reason the Rust
 * harness gives: the SDES endpoint is `labuser-srtp`, so that the plain one
 * every other flow uses stays plain, INFO's own `dtmf_mode` is
 * `labuser-infodtmf`'s, DTLS-SRTP is `labuser-dtls`'s, and message waiting
 * indication is `labuser-mwi`'s. Same defaults, same variables to override
 * them. Only on Asterisk: the proxy knows one user, and FreeSWITCH behind it
 * decides per extension rather than per account. */
static void account_for(enum flow which, const char *server, const char **user,
                        const char **pass)
{
    const char *named = NULL;
    const char *secret = NULL;
    const char *fallback = NULL;
    if (strcmp(server, "asterisk") != 0) {
        return;
    }
    if (which == FLOW_SRTP || which == FLOW_ACCOUNT_SDES) {
        named = getenv("SIPRAL_USER_SRTP");
        secret = getenv("SIPRAL_PASS_SRTP");
        fallback = "labuser-srtp";
    } else if (which == FLOW_DTMF_INFO) {
        named = getenv("SIPRAL_USER_INFODTMF");
        secret = getenv("SIPRAL_PASS_INFODTMF");
        fallback = "labuser-infodtmf";
    } else if (which == FLOW_DTLS || which == FLOW_ACCOUNT_DTLS) {
        named = getenv("SIPRAL_USER_DTLS");
        secret = getenv("SIPRAL_PASS_DTLS");
        fallback = "labuser-dtls";
    } else if (which == FLOW_MWI) {
        /* the one account whose AOR carries `mailboxes=9007@default`
         * (interop/asterisk's own configuration); the plain one every other
         * flow uses stays plain */
        named = getenv("SIPRAL_USER_MWI");
        secret = getenv("SIPRAL_PASS_MWI");
        fallback = "labuser-mwi";
    } else if (which == FLOW_G729) {
        /* the one endpoint that allows G.729, and allows nothing else, so
         * every other flow's offer is answered as it always was */
        named = getenv("SIPRAL_USER_G729");
        secret = getenv("SIPRAL_PASS_G729");
        fallback = "labuser-g729";
    } else if (which == FLOW_NAT_MOVE) {
        /* the one account set up the way FreePBX sets up an extension behind
         * a NAT: rewrite_contact, one binding, the old one removed */
        named = getenv("SIPRAL_USER_REWRITE");
        secret = getenv("SIPRAL_PASS_REWRITE");
        fallback = "labuser-rewrite";
    } else {
        return;
    }
    *user = named != NULL && named[0] != '\0' ? named : fallback;
    if (secret != NULL && secret[0] != '\0') {
        *pass = secret;
    }
}

/* Take a binding, and give it back. */
static int flow_register(struct endpoint *end)
{
    sipral_status_t status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered, FLOW_PATIENCE_MS)) {
        wrong_text("the registrar never answered");
        return -1;
    }
    if (end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("the registrar refused the binding");
        return -1;
    }
    /* and given back, because a lab that leaves bindings behind is a lab whose
     * next run inherits them */
    end->seen.registration = SIPRAL_REGISTRATION_STATE_UNKNOWN;
    status = sipral_account_unregister(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_unregister", status);
        return -1;
    }
    if (!wait_until(end, unregistered, FLOW_PATIENCE_MS)) {
        wrong_text("the binding was never given back");
        return -1;
    }
    return 0;
}

/* Register, place a call, and wait for it to be answered with media. */
static int up_and_talking(struct endpoint *end, const char *server,
                          const char *extension, uint32_t srtp)
{
    sipral_status_t status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered, so there is nobody to place a call as");
        return -1;
    }
    if (place(end, server, extension, srtp, &end->call) != 0) {
        return -1;
    }
    if (!wait_until(end, answered, FLOW_PATIENCE_MS)) {
        wrong_text("the call was never answered");
        return -1;
    }
    if (end->seen.ended) {
        wrong_text("the call ended before it was answered");
        return -1;
    }
    if (open_media(end, end->call) != 0) {
        return -1;
    }
    return 0;
}

/* Give up whatever is still open: `flow_mwi`'s own subscription, a call
 * (mostly already hung up, since only `flow_mwi` needs one gone before it can
 * finish), a media socket named for a call that was never placed, and the
 * binding. */
static void finish(struct endpoint *end)
{
    if (end->subscription != SIPRAL_HANDLE_NONE) {
        (void)sipral_subscription_end(end->stack, end->subscription, now_ms());
        (void)wait_until(end, NULL, 400u);
        end->subscription = SIPRAL_HANDLE_NONE;
    }
    if (end->call != SIPRAL_HANDLE_NONE && !end->seen.ended) {
        (void)sipral_call_hangup(end->stack, end->call, now_ms());
        (void)wait_until(end, hung_up, 5000u);
    }
    /* a flow that failed between `sipral_stack_nat_map` and placing its call
     * still holds the socket's relay, which `sipral_stack_destroy` would
     * leave on the TURN server for its whole lifetime: the header asks for
     * every socket still named to be unmapped first, and the Refresh that
     * gives the relay back leaves through `sipral_stack_poll_stun` */
    if (end->mapping_media && end->call == SIPRAL_HANDLE_NONE) {
        (void)sipral_stack_nat_unmap(end->stack, end->rtp_address, strlen(end->rtp_address),
                                     now_ms());
        /* the socket stays open for the server's answer, which a 438 makes
         * two round trips */
        (void)wait_until(end, relay_let_go, 2000u);
    }
    if (end->account != SIPRAL_HANDLE_NONE) {
        (void)sipral_account_unregister(end->stack, end->account, now_ms());
        (void)wait_until(end, NULL, 400u);
    }
}

/* Carry audio for a while, so there is something to judge. */
static void dwell(struct endpoint *end, unsigned millis)
{
    uint64_t deadline = now_ms() + millis;
    while (now_ms() < deadline) {
        pump(end, now_ms());
        sleep_ms(5);
    }
}

/* Whether a flow is run against this server at all.
 *
 * Seven of them only against Asterisk, and the Rust harness does the same for
 * the same reasons: `interop/asterisk/extensions.conf` is the only dialplan in
 * the lab with an extension that names a digit back, the one Asterisk names
 * never came back through the proxy from FreeSWITCH, and the SDES endpoint,
 * the INFO one, the echo extension MESSAGE is sent to, the mailbox message
 * waiting indication watches and the one endpoint that allows G.729 all
 * exist only in Asterisk's own configuration.
 * DTLS-SRTP runs on both, since `interop/freeswitch/lab.xml` answers 9005 as
 * well. `docs/11-testing.md` carries the reasons. A flow is not run where it
 * is known not to pass until somebody has found out why.
 *
 * `for_baresip` gates the two phone-to-phone flows, the same way SIPRAL_PEER gates them
 * in interop/harness/src/main.rs: `server` reads "kamailio" for this run and
 * for the ordinary kamailio-to-freeswitch one alike, so the server name alone
 * cannot tell them apart, and only a run that asked for the peer explicitly
 * may dial an account interop/asterisk knows nothing about.
 */
static int runs_against(enum flow which, const char *server, int for_baresip)
{
    switch (which) {
    case FLOW_DTMF:
    case FLOW_DTMF_INFO:
    case FLOW_SRTP:
    case FLOW_HOLD_CODEC_CHANGE:
    case FLOW_MESSAGE:
    case FLOW_MWI:
    case FLOW_G729:
        return strcmp(server, "asterisk") == 0;
    case FLOW_PEER_SRTP:
    case FLOW_PEER_DTLS:
        return for_baresip;
    case FLOW_TWO_REALMS:
    case FLOW_REALM_UNNAMED:
        /* the proxy's own second realm: not the phone-to-phone run, which
         * reads "kamailio" too */
        return strcmp(server, "kamailio") == 0 && !for_baresip;
    case FLOW_PEER_HANGUP: {
        /* its own gate, never `for_baresip`: scripts/lab.sh's own
         * `flows_baresip_hangup` names this peer to keep its own hangup
         * command from ever landing on a call the ordinary three
         * phone-to-phone flows placed */
        const char *hangup_peer = getenv("SIPRAL_PEER");
        return hangup_peer != NULL && strcmp(hangup_peer, "baresip-hangup") == 0;
    }
    case FLOW_ICE_NAT: {
        /* only when named, and with a STUN server to ask: the far end is a
         * second stack behind a second NAT, which only scripts/lab.sh's own
         * ICE steps start, and `server` is that NAT's address rather than a
         * server's name */
        const char *wanted = getenv("SIPRAL_FLOWS");
        const char *stun = getenv("SIPRAL_STUN_SERVER");
        return wanted != NULL && selected(wanted, "icenat") && stun != NULL
               && stun[0] != '\0';
    }
    case FLOW_NAT_INCOMING: {
        /* only when named, with a STUN server to ask: somebody has to call,
         * and only scripts/lab.sh's own `nat` step has Asterisk do it */
        const char *wanted = getenv("SIPRAL_FLOWS");
        const char *stun = getenv("SIPRAL_STUN_SERVER");
        return wanted != NULL && selected(wanted, "natin") && stun != NULL
               && stun[0] != '\0';
    }
    case FLOW_NAT_MOVE: {
        /* the same, for scripts/lab.sh's own `natmove` step, and for a live
         * PBX behind a real NAT, whose extension SIPRAL_USER names */
        const char *wanted = getenv("SIPRAL_FLOWS");
        const char *stun = getenv("SIPRAL_STUN_SERVER");
        return wanted != NULL && selected(wanted, "natmove") && stun != NULL
               && stun[0] != '\0';
    }
    case FLOW_NAT_LOSE: {
        /* the same, for scripts/lab.sh's own `nat-lose` step, which is what
         * does anything to the NAT */
        const char *wanted = getenv("SIPRAL_FLOWS");
        const char *stun = getenv("SIPRAL_STUN_SERVER");
        return wanted != NULL && selected(wanted, "natlose") && stun != NULL
               && stun[0] != '\0';
    }
    case FLOW_ACCOUNT_SDES:
    case FLOW_ACCOUNT_DTLS:
    case FLOW_ACCOUNT_OFF: {
        /* only when named: scripts/lab.sh's own `security` step, against
         * Asterisk and through the proxy to FreeSWITCH */
        const char *wanted = getenv("SIPRAL_FLOWS");
        return wanted != NULL && selected(wanted, flow_key(which));
    }
    case FLOW_NAT: {
        /* only a run that named a STUN server, which is only scripts/lab.sh's
         * own `nat` step: anywhere else there is no NAT in front of this end
         * and nothing for the flow to prove */
        const char *stun = getenv("SIPRAL_STUN_SERVER");
        return stun != NULL && stun[0] != '\0';
    }
    case FLOW_DTLS:
    case FLOW_REGISTER:
    case FLOW_CALL:
    case FLOW_HOLD:
    case FLOW_BLIND:
    case FLOW_ATTENDED:
    case FLOW_COUNT:
    default:
        return 1;
    }
}

/* Which extension a flow calls.
 *
 * The digits need one of their own: `interop/asterisk/extensions.conf`
 * answers 9003 with `Read()` and names the digit straight back with
 * `SendDTMF()`, which is what makes the round trip provable from this end,
 * and it goes back over INFO to an endpoint whose `dtmf_mode` is INFO. SRTP
 * has 9004, DTLS-SRTP 9005 — its own number so a capture shows which leg
 * keyed by handshake without reading the SDP — and `FLOW_MWI`'s own mailbox
 * extension is 9007, whose hangup handler is what leaves the message this
 * flow watches for; `FLOW_G729` calls the echo, 9008 (`Answer(); Echo();`),
 * so what it hears is its own tone back. FLOW_PEER_SRTP and FLOW_PEER_DTLS
 * are the same shape against the phone-to-phone peer: one AOR per media policy
 * (interop/baresip/config/accounts) rather than one per extension number,
 * since baresip is a single client and not a dialplan. Every other flow calls
 * the extension the command line named, and a bridge answers it -- FLOW_CALL
 * and FLOW_HOLD reused against that same peer take scripts/lab.sh's own
 * baresip AOR this way, exactly as interop/harness/src/main.rs's
 * `call_extension` does; `FLOW_MESSAGE` places no call at all, and
 * `flow_message` names its own extension (9006) directly.
 */
static const char *extension_for(enum flow which, const char *named)
{
    switch (which) {
    case FLOW_DTMF:
    case FLOW_DTMF_INFO:
        return "9003";
    case FLOW_SRTP:
        return "9004";
    case FLOW_DTLS:
    case FLOW_ACCOUNT_DTLS:
        return "9005";
    case FLOW_ACCOUNT_SDES:
        /* Asterisk's SDES endpoint answers 9004; FreeSWITCH behind the proxy
         * makes secure media mandatory on 9005 and takes SDES there too */
        return server_for_this_run != NULL && strcmp(server_for_this_run, "asterisk") == 0
                   ? "9004"
                   : "9005";
    case FLOW_MWI:
        return "9007";
    case FLOW_G729:
        return "9008";
    case FLOW_PEER_SRTP:
        return "baresip-srtp";
    case FLOW_PEER_DTLS:
        return "baresip-dtls";
    case FLOW_PEER_HANGUP:
        return "baresip-hangup";
    case FLOW_TWO_REALMS:
    case FLOW_REALM_UNNAMED:
        return SECOND_REALM_EXTENSION;
    case FLOW_REGISTER:
    case FLOW_CALL:
    case FLOW_HOLD:
    case FLOW_BLIND:
    case FLOW_ATTENDED:
    case FLOW_HOLD_CODEC_CHANGE:
    case FLOW_MESSAGE:
    case FLOW_NAT:
    case FLOW_ICE_NAT:
    case FLOW_COUNT:
    default:
        return named;
    }
}

/* Whether the call's media runs under a key, asked of the library. */
static int secured(const struct endpoint *end)
{
    sipral_media_info_t info;
    memset(&info, 0, sizeof info);
    info.size = sizeof info;
    return sipral_media_info(end->media, &info) == SIPRAL_STATUS_OK && info.secured != 0;
}

/* Whether the DTLS-SRTP handshake that keys this call has failed, filling
 * `trouble` with its reason if so.
 *
 * `SIPRAL_EVENT_KIND_MEDIA_FAILED` leaves the call itself up -- nothing else
 * says the handshake went wrong -- so this is checked after every wait
 * `FLOW_DTLS` takes, and the flow ends at once on the first one that finds it
 * true rather than reporting whatever timed out next as if it were the
 * fault. */
static int keying_failed(const struct endpoint *end)
{
    if (!end->seen.media_failed) {
        return 0;
    }
    if (trouble[0] == '\0') {
        (void)snprintf(trouble, sizeof trouble, "the DTLS-SRTP handshake failed: %s",
                       end->seen.fault);
    }
    return 1;
}

/* The SRTP policy a flow places its call with -- a `SIPRAL_SRTP_*`, or zero
 * for the stack's own default, which every flow but these two takes. */
static uint32_t srtp_for(enum flow which)
{
    switch (which) {
    case FLOW_SRTP:
    case FLOW_PEER_SRTP:
        return (uint32_t)SIPRAL_SRTP_REQUIRED;
    case FLOW_DTLS:
    case FLOW_PEER_DTLS:
        return (uint32_t)SIPRAL_SRTP_DTLS_REQUIRED;
    case FLOW_HOLD_APPLICATION:
        /* in the clear, so what leaves through the hold can be read */
        return (uint32_t)SIPRAL_SRTP_NOT_OFFERED;
    case FLOW_REGISTER:
    case FLOW_CALL:
    case FLOW_HOLD:
    case FLOW_BLIND:
    case FLOW_ATTENDED:
    case FLOW_DTMF:
    case FLOW_DTMF_INFO:
    case FLOW_HOLD_CODEC_CHANGE:
    case FLOW_MESSAGE:
    case FLOW_MWI:
    case FLOW_G729:
    case FLOW_PEER_HANGUP:
    case FLOW_NAT:
    case FLOW_ICE_NAT:
    case FLOW_COUNT:
    default:
        return 0u;
    }
}

/* Register, and send a MESSAGE out of any dialog to the lab's own echo
 * extension (RFC 3428 §3). Both halves are waited for -- this end's own send
 * answered with success, and the dialplan's own MESSAGE arriving back --
 * whichever the callback saw first, since it remembers what happened
 * regardless of when this end asks about it.
 *
 * Placed apart from `up_and_talking`, the way `flow_register` is: no call is
 * placed at all.
 */
static int flow_message(struct endpoint *end, const char *server)
{
    char target[192];
    sipral_status_t status;
    sipral_handle_t sent = SIPRAL_HANDLE_NONE;

    status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered, so there is nobody to send a MESSAGE as");
        return -1;
    }

    (void)snprintf(target, sizeof target, "sip:9006@%s", server);
    status = sipral_account_message(end->stack, end->account, target, strlen(target),
                                    "text/plain", strlen("text/plain"),
                                    (const uint8_t *)MESSAGE_BODY, strlen(MESSAGE_BODY),
                                    &sent, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_message", status);
        return -1;
    }
    if (!wait_until(end, message_accepted, FLOW_PATIENCE_MS)) {
        wrong_text("the MESSAGE was never answered");
        return -1;
    }
    if (end->seen.message_sent_status != 200u && end->seen.message_sent_status != 202u) {
        (void)snprintf(trouble, sizeof trouble, "the MESSAGE was answered %u",
                       (unsigned)end->seen.message_sent_status);
        return -1;
    }
    if (!wait_until(end, message_echoed, FLOW_PATIENCE_MS)) {
        wrong_text("no MESSAGE came back");
        return -1;
    }
    return 0;
}

/* Subscribe to this account's own mailbox (RFC 3842), place a call into the
 * lab's own voicemail extension, and watch the mailbox's `new` count climb
 * once Asterisk's own MWI support reports the message the call left.
 *
 * Placed apart from `up_and_talking`, and unlike every flow that uses it:
 * the subscription has to be granted and its first notification read -- the
 * baseline, before anything is left in the mailbox -- before there is
 * anything to place a call for, and the call has to be hung up from here
 * rather than left for `finish` to close, since the hangup is what makes the
 * dialplan announce the message and this flow still has a NOTIFY to wait for
 * after it.
 */
static int flow_mwi(struct endpoint *end, const char *server)
{
    sipral_subscribe_config_t watch;
    sipral_status_t status;

    status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered, so there is no mailbox to watch as");
        return -1;
    }

    memset(&watch, 0, sizeof watch);
    watch.size = sizeof watch;
    watch.target = end->aor;
    watch.target_len = strlen(end->aor);
    watch.package = "message-summary";
    watch.package_len = strlen("message-summary");
    status = sipral_account_subscribe(end->stack, end->account, &watch, &end->subscription,
                                      now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_subscribe", status);
        return -1;
    }
    if (!wait_until(end, subscribed_or_ended, FLOW_PATIENCE_MS) || end->seen.subscription_ended) {
        wrong_text("the message-summary subscription was never granted");
        return -1;
    }

    /* the mailbox's own count, read before anything is left in it: the claim
     * below is that a later notification reads higher than this, not that it
     * starts at zero -- an earlier run may have left mail behind */
    if (!wait_until(end, mailbox_notified, FLOW_PATIENCE_MS) || end->seen.subscription_ended) {
        wrong_text("no message-summary notification ever arrived");
        return -1;
    }
    end->mailbox_baseline = end->seen.mailbox_new_count;

    if (place(end, server, extension_for(FLOW_MWI, NULL), 0u, &end->call) != 0) {
        return -1;
    }
    if (!wait_until(end, answered, FLOW_PATIENCE_MS)) {
        wrong_text("the voicemail call was never answered");
        return -1;
    }
    if (end->seen.ended) {
        wrong_text("the voicemail call ended before it was answered");
        return -1;
    }
    if (open_media(end, end->call) != 0) {
        return -1;
    }
    /* a plain call carrying audio, the same as `FLOW_CALL`'s own dwell --
     * long enough for the dialplan on the far end to have something to hang
     * up on */
    dwell(end, DWELL_MS);
    status = sipral_call_hangup(end->stack, end->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_hangup", status);
        return -1;
    }
    if (!wait_until(end, hung_up, FLOW_PATIENCE_MS)) {
        wrong_text("the voicemail call never ended");
        return -1;
    }

    if (!wait_until(end, mailbox_counted, FLOW_PATIENCE_MS) || end->seen.subscription_ended) {
        wrong_text("the mailbox's new-message count never went up after the voicemail was left");
        return -1;
    }
    return 0;
}

/* `address`, a `host:port`, split in two: the host into `host`, and a pointer
 * to the port returned, or NULL for text with no port in it. */
static const char *split_address(const char *address, char *host, size_t room)
{
    const char *colon = strrchr(address, ':');
    size_t length;
    if (colon == NULL) {
        return NULL;
    }
    length = (size_t)(colon - address);
    if (length >= room) {
        return NULL;
    }
    memcpy(host, address, length);
    host[length] = '\0';
    return colon + 1;
}

/* Whether two `host:port`s name different ports: the NAT moved this one. */
static int port_moved(const char *local, const char *public_address)
{
    char host[SIPRAL_ADDRESS_BYTES];
    const char *before = split_address(local, host, sizeof host);
    const char *after = split_address(public_address, host, sizeof host);
    return before != NULL && after != NULL && strcmp(before, after) != 0;
}

/* Register and call from behind a NAT, with the stack asking a STUN server
 * where each of its two sockets appears from, and check that the far end was
 * told what the server said -- not what this end is bound to.
 *
 * Three things make the check mean something, and each is checked rather
 * than assumed. The server's answer differs from the socket's own address,
 * in the host and in the port (NAT_SIP_PORT), so there is a translation in
 * the way and a Contact or a `c=`/`m=` that took either half from the socket
 * would name somewhere the lab cannot reach. The registrar's own 200
 * lists the public address among the bindings it holds. And the tone comes
 * back: Asterisk sends its audio where `c=` says and nowhere else
 * (`rtp_symmetric` is off in interop/asterisk), so audio arriving at all is
 * audio that found the address STUN put there. A hold then shows the
 * description itself, which only a session change hands back through this
 * ABI, and proves the re-offer kept the public address too.
 */
static int flow_nat(struct endpoint *end, const char *server, const char *extension)
{
    char host[SIPRAL_ADDRESS_BYTES];
    char binding[SIPRAL_ADDRESS_BYTES + 2];
    char c_line[SIPRAL_ADDRESS_BYTES + 16];
    char m_line[32];
    const char *port;
    sipral_status_t status;

    /* first the REGISTER a phone sends before a slow STUN server has
     * answered: the signalling socket's request went out on the first poll,
     * on the SIP socket itself, and its answers are held back until the
     * registrar holds the private address */
    status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered at the private address");
        return -1;
    }
    (void)snprintf(binding, sizeof binding, "@%s>", end->sip_address);
    if (strstr(end->seen.registered_with, binding) == NULL) {
        wrong_text("the registrar never held the private binding, and the run proves nothing "
                   "about taking it back");
        printf("%s\n", end->seen.registered_with);
        return -1;
    }

    /* now the answer, as if it had just arrived: the account moves, and the
     * REGISTER that says so has to take the private binding back */
    end->withhold_stun = 0;
    end->seen.registration = 0;
    end->seen.registered_with[0] = '\0';
    if (end->withheld_len > 0) {
        (void)sipral_stack_receive_datagram(
            end->stack, SIPRAL_TRANSPORT_MAIN, end->withheld, end->withheld_len,
            end->withheld_from, strlen(end->withheld_from), end->sip_address,
            strlen(end->sip_address), now_ms());
    }
    if (!wait_until(end, sip_mapped, FLOW_PATIENCE_MS)) {
        wrong_text("the STUN server never said where the signalling socket is");
        return -1;
    }
    if (end->seen.sip_mapping != SIPRAL_NAT_MAPPING_LEARNED) {
        wrong_text("the STUN server did not answer for the signalling socket");
        return -1;
    }
    if (strcmp(end->seen.sip_public, end->sip_address) == 0) {
        wrong_text("the STUN server saw the signalling socket at its own address: nothing "
                   "translates in front of this end, and the run proves nothing");
        return -1;
    }
    if (!port_moved(end->sip_address, end->seen.sip_public)) {
        wrong_text("the NAT kept the signalling socket's port: a Contact with the socket's own "
                   "port would pass for right, and the run proves nothing about the port");
        return -1;
    }
    printf("  nat   signalling %s appears as %s\n", end->sip_address, end->seen.sip_public);
    if (end->seen.sip_accounts_moved != 1u) {
        wrong_text("the mapping event does not count the one account it moved");
        return -1;
    }

    if (!wait_until(end, registered, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered again at the public address");
        return -1;
    }
    (void)snprintf(binding, sizeof binding, "@%s>", end->seen.sip_public);
    if (strstr(end->seen.registered_with, binding) == NULL) {
        wrong_text("the registrar's own 200 does not list the public address among its "
                   "bindings");
        printf("%s\n", end->seen.registered_with);
        return -1;
    }
    (void)snprintf(binding, sizeof binding, "@%s>", end->sip_address);
    if (strstr(end->seen.registered_with, binding) != NULL) {
        wrong_text("the registrar holds a binding to the private address as well");
        return -1;
    }

    /* the RTP socket next, before the call: it is this end's, and the stack
     * can only ask about a socket it has been told of */
    status = sipral_stack_nat_map(end->stack, end->rtp_address, strlen(end->rtp_address),
                                  now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_nat_map", status);
        return -1;
    }
    end->mapping_media = 1;
    if (!wait_until(end, media_mapped, FLOW_PATIENCE_MS)
        || end->seen.media_mapping != SIPRAL_NAT_MAPPING_LEARNED) {
        wrong_text("the STUN server never said where the RTP socket is");
        return -1;
    }
    if (strcmp(end->seen.media_public, end->rtp_address) == 0) {
        wrong_text("the STUN server saw the RTP socket at its own address");
        return -1;
    }
    if (!port_moved(end->rtp_address, end->seen.media_public)) {
        wrong_text("the NAT kept the RTP socket's port, and the run proves nothing about the "
                   "m= port");
        return -1;
    }
    printf("  nat   media %s appears as %s\n", end->rtp_address, end->seen.media_public);

    if (place(end, server, extension, 0u, &end->call) != 0) {
        return -1;
    }
    if (!wait_until(end, answered, FLOW_PATIENCE_MS)) {
        wrong_text("the call from behind the NAT was never answered");
        return -1;
    }
    if (end->seen.ended) {
        wrong_text("the call from behind the NAT ended before it was answered");
        return -1;
    }
    if (open_media(end, end->call) != 0) {
        return -1;
    }
    /* audio first: Asterisk sends it only where the INVITE's `c=` and `m=`
     * said, so a tone that comes back at all came back to the address STUN
     * put there -- the private one is on a network Asterisk has no route to */
    dwell(end, DWELL_MS);
    if (end->audible == 0) {
        wrong_text("nothing audible came back to the address the offer named");
        return -1;
    }

    /* then a hold, because a session change is where this ABI hands an
     * application its own description back, and a re-offer is the one that
     * must not forget the public address: the call's second description is
     * written from its first */
    status = sipral_call_hold(end->stack, end->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_hold", status);
        return -1;
    }
    if (!wait_until(end, held, FLOW_PATIENCE_MS) || end->seen.ended) {
        wrong_text("the hold was never agreed");
        return -1;
    }
    port = split_address(end->seen.media_public, host, sizeof host);
    if (port == NULL) {
        wrong_text("the media socket's public address is not a host and a port");
        return -1;
    }
    (void)snprintf(c_line, sizeof c_line, "c=IN IP4 %s\r\n", host);
    (void)snprintf(m_line, sizeof m_line, "m=audio %s ", port);
    if (strstr(end->seen.local_sdp, c_line) == NULL
        || strstr(end->seen.local_sdp, m_line) == NULL) {
        wrong_text("the re-offer does not name the address the STUN server reported");
        printf("%s\n", end->seen.local_sdp);
        return -1;
    }
    status = sipral_call_resume(end->stack, end->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_resume", status);
        return -1;
    }
    if (!wait_until(end, resumed, FLOW_PATIENCE_MS) || end->seen.ended) {
        wrong_text("the resume was never agreed");
        return -1;
    }
    dwell(end, 1000u);
    return 0;
}

/* The signalling socket's mapping is in, and the registrar has said it holds
 * the binding at the address that mapping reported. */
static int registered_at_public(const struct endpoint *end)
{
    char binding[SIPRAL_ADDRESS_BYTES + 2];
    if (!end->seen.sip_mapped
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        return end->seen.registration == SIPRAL_REGISTRATION_STATE_FAILED;
    }
    (void)snprintf(binding, sizeof binding, "@%s>", end->seen.sip_public);
    return strstr(end->seen.registered_with, binding) != NULL;
}

/* A call came in. */
static int called(const struct endpoint *end)
{
    return end->seen.incoming != SIPRAL_HANDLE_NONE;
}

/* The `Contact` line of `message`, copied into `out`, or an empty string. */
static void contact_of(const char *message, char *out, size_t room)
{
    const char *line = strstr(message, "\r\nContact: ");
    const char *stop;
    if (line == NULL) {
        keep(out, room, NULL, 0);
        return;
    }
    line += 2;
    stop = strstr(line, "\r\n");
    keep(out, room, line, stop != NULL ? (size_t)(stop - line) : strlen(line));
}

/* How long a call from Asterisk is waited for once this end says it is ready,
 * and how long the call is then given to end: scripts/lab.sh's `nat` step
 * places it within a few seconds, and interop/asterisk's extension 9010
 * echoes for eight seconds before it hangs up. Its `nat-idle` step places it
 * minutes later, and says how long to wait with SIPRAL_CALLED_PATIENCE_MS. */
#define CALLED_PATIENCE_MS 30000u
#define CALLED_ENDS_MS 20000u

/* Registered behind the NAT at the address the STUN server reported for the
 * signalling socket, with that address checked to be a translation. */
static int registered_behind_nat(struct endpoint *end)
{
    sipral_status_t status;

    /* nothing is held back here: the REGISTER that takes a private binding
     * back is `flow_nat`'s to prove */
    end->withhold_stun = 0;
    status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered_at_public, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("never registered at the address the STUN server reported");
        printf("%s\n", end->seen.registered_with);
        return -1;
    }
    if (strcmp(end->seen.sip_public, end->sip_address) == 0
        || !port_moved(end->sip_address, end->seen.sip_public)) {
        wrong_text("the STUN server saw the signalling socket at its own address or port: "
                   "nothing translates in front of this end, and the run proves nothing");
        return -1;
    }
    printf("  nat   signalling %s appears as %s\n", end->sip_address, end->seen.sip_public);
    return 0;
}

/* Say which binding to call, and answer the call that arrives there within
 * `called_patience` milliseconds, as `flow_nat_incoming` above says: the 2xx
 * naming the public address, the ACK and the far end's BYE reaching it, and
 * the echo coming back to the answer's `c=`. */
static int answer_behind_nat(struct endpoint *end, unsigned called_patience)
{
    char binding[SIPRAL_ADDRESS_BYTES + 2];
    char contact[192];
    const char *user_at;
    const char *user_end;
    int stray = 0;
    sipral_status_t status;

    /* the account's user part, off its own address of record */
    user_at = strchr(end->aor, ':');
    user_end = user_at != NULL ? strchr(user_at, '@') : NULL;
    if (user_at == NULL || user_end == NULL) {
        wrong_text("the account's address of record names no user");
        return -1;
    }
    printf("  nat   registrar keep-alive %s\n", keepalive_off() ? "off" : "on (the default)");
    printf("  nat   waiting for a call to sip:%.*s@%s\n", (int)(user_end - user_at - 1),
           user_at + 1, end->seen.sip_public);
    (void)fflush(stdout);
    if (!wait_until(end, called, called_patience)) {
        wrong_text("nobody called");
        return -1;
    }
    end->call = end->seen.incoming;
    /* carried on past rather than stopped at, so the run shows what a call
     * nobody recognised answers with */
    if (end->seen.incoming_account != end->account) {
        wrong_text("the INVITE was not recognised as this account's");
        printf("%s\n", end->seen.invited);
        stray = 1;
    }

    /* the media socket, asked about as the call rings, the way
     * org.sipral.idiomatic's own answerCall does it */
    status = sipral_stack_nat_map(end->stack, end->rtp_address, strlen(end->rtp_address),
                                  now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_nat_map", status);
        return -1;
    }
    end->mapping_media = 1;
    if (!wait_until(end, media_mapped, FLOW_PATIENCE_MS)
        || end->seen.media_mapping != SIPRAL_NAT_MAPPING_LEARNED) {
        wrong_text("the STUN server never said where the RTP socket is");
        return -1;
    }
    printf("  nat   media %s appears as %s\n", end->rtp_address, end->seen.media_public);
    status = sipral_call_answer_media(end->stack, end->call, end->rtp_address,
                                      strlen(end->rtp_address), now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_answer_media", status);
        return -1;
    }

    /* confirmed means the ACK arrived, and the ACK went where the 2xx's
     * `Contact` said */
    if (!wait_until(end, answered, FLOW_PATIENCE_MS) || end->seen.ended) {
        char why[sizeof trouble];
        contact_of(end->answered_with, contact, sizeof contact);
        (void)snprintf(why, sizeof why, "the 2xx was never acknowledged; it named %s",
                       contact[0] != '\0' ? contact : "no Contact at all");
        wrong_text(why);
        return -1;
    }
    contact_of(end->answered_with, contact, sizeof contact);
    printf("  nat   answered with %s\n", contact);
    (void)snprintf(binding, sizeof binding, "@%s>", end->seen.sip_public);
    if (strstr(contact, binding) == NULL) {
        wrong_text("the 2xx's Contact does not name the address the STUN server reported");
        return -1;
    }
    if (open_media(end, end->call) != 0) {
        return -1;
    }

    /* the echo, until the far end hangs up: its BYE is the second request
     * the 2xx's `Contact` routed */
    if (!wait_until(end, hung_up, CALLED_ENDS_MS)
        || end->seen.end_reason != SIPRAL_CALL_END_REASON_REMOTE_HANGUP) {
        wrong_text("the far end's BYE never arrived");
        return -1;
    }
    if (end->audible == 0) {
        wrong_text("nothing audible came back to the address the answer named");
        return -1;
    }
    return stray ? -1 : 0;
}

/* Called from behind a NAT, with the stack asking a STUN server where each of
 * its sockets appears from, and answering the way a phone's own layer does:
 * the media socket named with `sipral_stack_nat_map` when the call rings, and
 * the call answered on it with `sipral_call_answer_media`.
 *
 * `flow_nat` above proves the half a phone starts; this is the half the
 * network starts, and every step of it goes to an address this end wrote. The
 * INVITE arrives at the `Contact` the registrar holds, which has to be the
 * one STUN reported. The 2xx's own `Contact` is where Asterisk sends its ACK
 * and, eight seconds on, its BYE (RFC 3261 §12.1.2: Asterisk, as UAC, sets
 * its remote target from the `Contact` of the response that made the
 * dialog), so it has to name the
 * public address too -- the address the INVITE arrived on is on a network
 * Asterisk has no route to. The answer's `c=`/`m=` is where Asterisk sends
 * the echo, and `rtp_symmetric` is off in interop/asterisk, so an echo that
 * comes back at all found that address. The call is confirmed only by the
 * ACK, and it ends only by the BYE: both are checked, not assumed.
 *
 * scripts/lab.sh calls the URI printed on the `waiting` line, which is the
 * binding this run registered, rather than the account as a whole: the
 * account holds ten bindings, and an earlier run's that was never given back
 * would otherwise take the call.
 */
static int flow_nat_incoming(struct endpoint *end)
{
    if (registered_behind_nat(end) != 0) {
        return -1;
    }
    return answer_behind_nat(end, env_ms("SIPRAL_CALLED_PATIENCE_MS", CALLED_PATIENCE_MS));
}

/* `FLOW_NAT_LOSE`: how long the stack is given, once the NAT has forgotten
 * its mapping, before anybody calls -- longer than the registrar keep-alive's
 * 25 s, the one thing that opens the NAT towards Asterisk again -- and how
 * long, once the NAT has moved the signalling socket, until the stack has
 * seen the move and registered at the new address: the STUN refresh's 25 s,
 * its answer, and the REGISTERs that follow. */
#define NAT_LOSE_SETTLE_MS 35000u
#define NAT_LOSE_MOVE_PATIENCE_MS 60000u

/* How long the echo is listened to after each thing the NAT does to a call,
 * and how many frames of it have to come back in that time. */
#define NAT_LOSE_HEARD_MS 10000u
#define NAT_LOSE_AUDIBLE 25u

/* The file scripts/lab.sh creates in this container once it has done to the
 * NAT what `nat_lose_told` asked for. */
static char nat_lose_file[64];

static int nat_lose_done(const struct endpoint *end)
{
    (void)end;
    return access(nat_lose_file, F_OK) == 0;
}

/* Say that this end is ready for the NAT to `what` -- forget, remap, or for
 * the far end to hang up -- and wait for scripts/lab.sh to say it has, the
 * stack running all the while. */
static int nat_lose_told(struct endpoint *end, const char *what)
{
    (void)snprintf(nat_lose_file, sizeof nat_lose_file, "/tmp/sipral-nat-%s", what);
    printf("  lose  ready: %s\n", what);
    (void)fflush(stdout);
    if (!wait_until(end, nat_lose_done, 60000u)) {
        (void)snprintf(trouble, sizeof trouble, "nobody did %s to the NAT", what);
        return -1;
    }
    return 0;
}

/* The signalling socket's mapping is no longer `nat_lose_before`, and the
 * registrar holds the binding at the one it is now. */
static char nat_lose_before[SIPRAL_ADDRESS_BYTES];

static int moved_and_registered(const struct endpoint *end)
{
    return end->seen.sip_mapped && strcmp(end->seen.sip_public, nat_lose_before) != 0
           && registered_at_public(end);
}

/* The NAT moved the signalling socket to another public port: wait for the
 * stack to see it and register there, and check the registrar let the old
 * binding go. */
static int nat_lose_moved(struct endpoint *end)
{
    char binding[SIPRAL_ADDRESS_BYTES + 2];
    uint64_t from = now_ms();

    keep(nat_lose_before, sizeof nat_lose_before, end->seen.sip_public,
         strlen(end->seen.sip_public));
    if (nat_lose_told(end, "remap") != 0) {
        return -1;
    }
    if (!wait_until(end, moved_and_registered, NAT_LOSE_MOVE_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        (void)snprintf(trouble, sizeof trouble,
                       "the NAT moved the signalling socket and the stack never registered at "
                       "the new address (still %s)",
                       end->seen.sip_public);
        printf("%s\n", end->seen.registered_with);
        return -1;
    }
    printf("  lose  the NAT moved the signalling socket from %s to %s; registered there %u s "
           "later\n",
           nat_lose_before, end->seen.sip_public, (unsigned)((now_ms() - from) / 1000u));
    (void)snprintf(binding, sizeof binding, "@%s>", nat_lose_before);
    if (strstr(end->seen.registered_with, binding) != NULL) {
        wrong_text("the registrar still holds the binding at the address the NAT gave up");
        printf("%s\n", end->seen.registered_with);
        return -1;
    }
    return 0;
}

/* How much of the echo comes back in the next `millis`. */
static unsigned heard_in(struct endpoint *end, unsigned millis)
{
    unsigned before = end->audible;
    dwell(end, millis);
    return end->audible - before;
}

static int address_wanted(const struct endpoint *end)
{
    return end->seen.address_wanted || end->seen.ended;
}

/* What an application does with `SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED`: a
 * new media socket bound, the STUN server asked where it appears from while
 * the call goes on on the old one, and the call re-offered there with
 * `sipral_call_media_readdress`, whose re-INVITE carries the account's new
 * `Contact`. The old socket is closed once the re-offer has gone. */
static int move_media(struct endpoint *end)
{
    static uint8_t buffer[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    static char source[SIPRAL_ADDRESS_BYTES];
    struct sockaddr_in local;
    char host[INET_ADDRSTRLEN];
    char moved[SIPRAL_ADDRESS_BYTES];
    uint64_t deadline = now_ms() + FLOW_PATIENCE_MS;
    sipral_status_t status;
    int fd;

    if (split_address(end->rtp_address, host, sizeof host) == NULL
        || (fd = bind_udp(&local)) < 0) {
        wrong_text("cannot bind a socket to move the call's media to");
        return -1;
    }
    (void)snprintf(moved, sizeof moved, "%s:%u", host, (unsigned)ntohs(local.sin_port));
    end->seen.media_mapped = 0;
    status = sipral_stack_nat_map(end->stack, moved, strlen(moved), now_ms());
    if (status != SIPRAL_STATUS_OK) {
        (void)close(fd);
        wrong("sipral_stack_nat_map", status);
        return -1;
    }
    while (!end->seen.media_mapped && now_ms() < deadline) {
        pump(end, now_ms());
        for (;;) {
            sipral_transmit_t request;
            memset(&request, 0, sizeof request);
            request.size = sizeof request;
            request.data = buffer;
            request.capacity = sizeof buffer;
            request.destination = destination;
            request.destination_capacity = sizeof destination;
            request.source = source;
            request.source_capacity = sizeof source;
            if (sipral_stack_poll_stun(end->stack, &request) != SIPRAL_STATUS_OK
                || request.len == 0) {
                break;
            }
            if (strcmp(source, moved) == 0) {
                struct sockaddr_in to;
                if (address_of(destination, &to) == 0) {
                    (void)sendto(fd, buffer, request.len, 0, (const struct sockaddr *)&to,
                                 sizeof to);
                }
            }
        }
        for (;;) {
            struct sockaddr_in from;
            socklen_t length = sizeof from;
            char from_text[SIPRAL_ADDRESS_BYTES];
            ssize_t got = recvfrom(fd, buffer, sizeof buffer, 0, (struct sockaddr *)&from,
                                   &length);
            if (got <= 0) {
                break;
            }
            if (address_text(&from, from_text, sizeof from_text) == 0) {
                (void)sipral_stack_receive_stun(end->stack, buffer, (size_t)got, from_text,
                                                strlen(from_text), moved, strlen(moved),
                                                now_ms());
            }
        }
        sleep_ms(5);
    }
    if (!end->seen.media_mapped || end->seen.media_mapping != SIPRAL_NAT_MAPPING_LEARNED) {
        (void)close(fd);
        wrong_text("the STUN server never said where the call's new media socket is");
        return -1;
    }
    end->changes_before = end->seen.session_changes;
    status = sipral_call_media_readdress(end->stack, end->call, moved, strlen(moved),
                                         end->seen.media_public,
                                         strlen(end->seen.media_public), now_ms());
    if (status != SIPRAL_STATUS_OK) {
        (void)close(fd);
        wrong("sipral_call_media_readdress", status);
        return -1;
    }
    (void)close(end->rtp_fd);
    end->rtp_fd = fd;
    keep(end->rtp_address, sizeof end->rtp_address, moved, strlen(moved));
    if (!wait_until(end, change_settled, FLOW_PATIENCE_MS) || end->seen.change_refused
        || end->seen.ended) {
        wrong_text("the far end never took the call's new address");
        return -1;
    }
    printf("  lose  the call moved to %s, which appears as %s; the far end took it\n", moved,
           end->seen.media_public);
    return 0;
}

/* 8.12.28: a NAT that forgets this end, or moves it to another port, between
 * calls and in one. scripts/lab.sh's `nat-lose` step runs this three times,
 * SIPRAL_NAT_LOSE naming the case, behind interop/nat's NAT, and does to the
 * NAT what each `ready:` line asks before it creates the file this end waits
 * for (`nat_lose_told`).
 *
 * `forget`: registered at the address STUN reported, the NAT's table is
 * flushed, so every mapping and every filter entry is gone, and the call
 * Asterisk places NAT_LOSE_SETTLE_MS later has to arrive. The NAT gives the
 * socket the same port again when it is next used (interop/nat/route.sh's
 * fixed SNAT), so what has to reopen the way in is this end's own traffic to
 * the registrar: the keep-alive RFC 5626 §3.5 describes.
 *
 * `remap`: the same, with the NAT now putting the signalling socket at
 * another port. The STUN refresh has to see the move, the stack has to
 * register at the new address and take the old binding back, and the call
 * to the new binding has to arrive.
 *
 * `call`: a call to Asterisk's echo, 9008, and the NAT flushed and then moved
 * during it, both sockets to new ports. The echo has to come back after the
 * flush as it is. After the move it cannot: Asterisk sends to the call's
 * `c=`, which the NAT no longer maps, and its requests to the old `Contact`.
 * So once the STUN refresh has seen the move, the stack has to ask for a new
 * address for the call (`SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED`), which this
 * end answers as an application does (`move_media`); then the echo has to
 * come back on the new socket, and the far end's BYE has to reach this end
 * at the end of it: Asterisk sends it to the dialog's remote target, the
 * `Contact` this end last gave it (RFC 3261 §12.2.1.2), which the re-offer
 * carried.
 */
static int flow_nat_lose(struct endpoint *end, const char *server, const char *extension)
{
    const char *which = getenv("SIPRAL_NAT_LOSE");
    unsigned heard;
    sipral_status_t status;

    if (which == NULL) {
        wrong_text("SIPRAL_NAT_LOSE names no case: forget, remap or call");
        return -1;
    }
    if (registered_behind_nat(end) != 0) {
        return -1;
    }
    if (strcmp(which, "forget") == 0) {
        if (nat_lose_told(end, "forget") != 0) {
            return -1;
        }
        dwell(end, NAT_LOSE_SETTLE_MS);
        if (end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
            wrong_text("no longer registered after the NAT forgot the mapping");
            return -1;
        }
        printf("  lose  the NAT forgot every mapping %u s ago\n", NAT_LOSE_SETTLE_MS / 1000u);
        return answer_behind_nat(end, CALLED_PATIENCE_MS);
    }
    if (strcmp(which, "remap") == 0) {
        if (nat_lose_moved(end) != 0) {
            return -1;
        }
        return answer_behind_nat(end, CALLED_PATIENCE_MS);
    }
    if (strcmp(which, "call") != 0) {
        wrong_text("SIPRAL_NAT_LOSE is none of forget, remap or call");
        return -1;
    }

    status = sipral_stack_nat_map(end->stack, end->rtp_address, strlen(end->rtp_address),
                                  now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_nat_map", status);
        return -1;
    }
    end->mapping_media = 1;
    if (!wait_until(end, media_mapped, FLOW_PATIENCE_MS)
        || end->seen.media_mapping != SIPRAL_NAT_MAPPING_LEARNED) {
        wrong_text("the STUN server never said where the RTP socket is");
        return -1;
    }
    printf("  nat   media %s appears as %s\n", end->rtp_address, end->seen.media_public);
    if (place(end, server, extension, 0u, &end->call) != 0) {
        return -1;
    }
    if (!wait_until(end, answered, FLOW_PATIENCE_MS) || end->seen.ended) {
        wrong_text("the call to the echo was never answered");
        return -1;
    }
    if (open_media(end, end->call) != 0) {
        return -1;
    }
    heard = heard_in(end, NAT_LOSE_HEARD_MS);
    printf("  lose  in the call: %u frame(s) of the echo before anything happened\n", heard);
    if (heard < NAT_LOSE_AUDIBLE) {
        wrong_text("the echo never came back, before the NAT did anything");
        return -1;
    }

    if (nat_lose_told(end, "forget") != 0) {
        return -1;
    }
    heard = heard_in(end, NAT_LOSE_HEARD_MS);
    printf("  lose  in the call: %u frame(s) of the echo after the NAT forgot the mapping\n",
           heard);
    if (heard < NAT_LOSE_AUDIBLE || end->seen.ended) {
        wrong_text("the echo stopped when the NAT forgot the mapping");
        return -1;
    }

    if (nat_lose_moved(end) != 0) {
        return -1;
    }
    /* what comes back with nothing done about the move yet: Asterisk sends
     * to the call's `c=` and nowhere else (`rtp_symmetric` is off for this
     * account), which the NAT now holds no mapping for */
    printf("  lose  in the call: %u frame(s) of the echo after the NAT moved it, before the call "
           "moved\n",
           heard_in(end, NAT_LOSE_HEARD_MS / 2u));
    if (!wait_until(end, address_wanted, 1000u) || end->seen.ended) {
        wrong_text("the NAT moved the call's mappings and the stack never asked for a new "
                   "address for it, so the far end goes on sending to the old ones");
        return -1;
    }
    if (move_media(end) != 0) {
        return -1;
    }
    heard = heard_in(end, NAT_LOSE_HEARD_MS);
    printf("  lose  in the call: %u frame(s) of the echo once the call moved\n", heard);
    if (heard < NAT_LOSE_AUDIBLE || end->seen.ended) {
        (void)snprintf(trouble, sizeof trouble,
                       "the echo stopped when the NAT moved the call to other ports: %u frame(s) "
                       "in %u s (%u sent, %u back, %u refused in all)",
                       heard, NAT_LOSE_HEARD_MS / 1000u, end->sent, end->received, end->refused);
        return -1;
    }

    if (nat_lose_told(end, "hangup") != 0) {
        return -1;
    }
    if (!wait_until(end, hung_up, CALLED_ENDS_MS)
        || end->seen.end_reason != SIPRAL_CALL_END_REASON_REMOTE_HANGUP) {
        wrong_text("the far end's BYE never reached this end at its new address");
        return -1;
    }
    printf("  lose  the far end's BYE reached this end at %s\n", end->seen.sip_public);
    return 0;
}

/* Whether two `host:port`s name the same host, whatever their ports. */
static int same_host(const char *one, const char *other)
{
    char first[SIPRAL_ADDRESS_BYTES];
    char second[SIPRAL_ADDRESS_BYTES];
    return split_address(one, first, sizeof first) != NULL
           && split_address(other, second, sizeof second) != NULL
           && strcmp(first, second) == 0;
}

/* ICE chose a path, or the call has nothing left to choose one for. */
static int path_settled(const struct endpoint *end)
{
    return end->seen.path_chosen || end->seen.media_failed || end->seen.ended;
}

/* The media socket's mapping is in, and its relay's outcome too when a TURN
 * server was named: before both, a call on the socket is refused. */
static int media_ready(const struct endpoint *end)
{
    return end->seen.media_mapped && (turn_for_this_flow == NULL || end->seen.relay_seen);
}

static int stun_moved(const struct endpoint *end)
{
    return end->seen.stun_changed;
}

/* A relay asked for on a socket of its own, bound now beside the call's, with
 * the stack's credential as it stands: the media socket the call spent is
 * closed, the new one takes its place, and what the TURN server said is in
 * `end->seen` once this returns 0. The call is over and its media handle is
 * not read again, so the loop drives the new socket's STUN as it drove the
 * first one's before the call. */
static int relay_on_a_new_socket(struct endpoint *end)
{
    struct sockaddr_in local;
    char host[INET_ADDRSTRLEN];
    sipral_status_t status;
    int fd;

    if (split_address(end->rtp_address, host, sizeof host) == NULL
        || (fd = bind_udp(&local)) < 0) {
        wrong_text("cannot bind a socket for another relay");
        return -1;
    }
    if (end->mapping_media && end->call == SIPRAL_HANDLE_NONE) {
        (void)sipral_stack_nat_unmap(end->stack, end->rtp_address, strlen(end->rtp_address),
                                     now_ms());
    }
    (void)close(end->rtp_fd);
    end->rtp_fd = fd;
    (void)snprintf(end->rtp_address, sizeof end->rtp_address, "%s:%u", host,
                   (unsigned)ntohs(local.sin_port));
    end->media = SIPRAL_HANDLE_NONE;
    end->call = SIPRAL_HANDLE_NONE;
    end->seen.media_mapped = 0;
    end->seen.relay_seen = 0;
    end->seen.relay_outcome = 0;
    end->seen.relay_code = 0;
    end->seen.relayed[0] = '\0';
    end->seen.relay_reason[0] = '\0';
    status = sipral_stack_nat_map(end->stack, end->rtp_address, strlen(end->rtp_address),
                                  now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_nat_map", status);
        return -1;
    }
    end->mapping_media = 1;
    if (!wait_until(end, media_ready, FLOW_PATIENCE_MS)) {
        wrong_text("the TURN server never said whether there is another relay");
        return -1;
    }
    return 0;
}

/* The credential's expiry, after the call that outlived it: scripts/lab.sh's
 * `turn-expiry` step hands this end a credential that expired while the call
 * ran, and with SIPRAL_TURN_FRESH_USER and SIPRAL_TURN_FRESH_PASSWORD the one
 * its web service would hand out next. A relay asked for now with the old
 * one has to be refused with 401 -- the server holding the call's allocation
 * to the end is not the server taking the credential for ever -- and one
 * asked for after `sipral_stack_turn_credentials` has to be allocated, on the
 * same stack. That one is given back by `finish`, as every named socket is. */
static int relay_after_expiry(struct endpoint *end)
{
    const char *user = getenv("SIPRAL_TURN_FRESH_USER");
    const char *password = getenv("SIPRAL_TURN_FRESH_PASSWORD");
    sipral_status_t status;

    if (user == NULL || password == NULL) {
        return 0;
    }
    if (relay_on_a_new_socket(end) != 0) {
        return -1;
    }
    if (end->seen.relay_outcome == SIPRAL_NAT_RELAY_ALLOCATED || end->seen.relay_code != 401u) {
        (void)snprintf(trouble, sizeof trouble,
                       "a relay asked for with the expired credential was not refused with 401 "
                       "(outcome %u, code %u, relay %s)",
                       (unsigned)end->seen.relay_outcome, (unsigned)end->seen.relay_code,
                       end->seen.relayed[0] != '\0' ? end->seen.relayed : "none");
        return -1;
    }
    printf("  ice   a new relay with the expired credential: refused, %u %s\n",
           (unsigned)end->seen.relay_code, end->seen.relay_reason);
    status = sipral_stack_turn_credentials(end->stack, user, strlen(user), password,
                                           strlen(password));
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_turn_credentials", status);
        return -1;
    }
    if (relay_on_a_new_socket(end) != 0) {
        return -1;
    }
    if (end->seen.relay_outcome != SIPRAL_NAT_RELAY_ALLOCATED) {
        (void)snprintf(trouble, sizeof trouble,
                       "a relay asked for with the fresh credential was refused (%u): %s",
                       (unsigned)end->seen.relay_code, end->seen.relay_reason);
        return -1;
    }
    printf("  ice   a new relay after sipral_stack_turn_credentials: %s allocated as %s\n",
           end->seen.relayed, user);
    return 0;
}

/* The calling half of two stacks behind two NATs finding each other with full
 * ICE, through this ABI: interop/harness/src/ice_nat.rs's own `call`, with the
 * Rust harness's `answer` behind the second NAT.
 *
 * The media socket is named with `sipral_stack_nat_map` and the call waits for
 * what coturn said about it -- where it appears from, and with a TURN server
 * named, the relay allocated for it -- since the call's description is written
 * from both. Then a call under `SIPRAL_ICE_REQUIRED` to `extension` at
 * `server`, the callee's NAT, which forwards its SIP port and nothing else; a
 * path chosen, the other end's tone heard on it, and the path judged by where
 * the library addresses this end's audio afterwards: through the TURN server
 * when one was named, since the lab's relay step has blocked every other path,
 * and at the callee's NAT otherwise. This end hangs up, and with a relay the
 * Refresh of lifetime zero that gives it back has to have left for the TURN
 * server -- through `sipral_media_poll_transmit` when ICE settled on a pair
 * that does not use it, through `sipral_stack_poll_farewell` when the call's
 * end is what released it. coturn's own log is scripts/lab.sh's half of that
 * check.
 *
 * SIPRAL_ICE_HOLD_MS holds the call on its path that long instead, and
 * SIPRAL_ICE_LATE_MS says how far into the hold its last stretch starts: the
 * far end's tone has to come back during that stretch as well. That is the
 * `turn-expiry` step's call, held past its TURN credential's expiry, after
 * which `relay_after_expiry` asks for two relays more.
 */
static int flow_ice_nat(struct endpoint *end, const char *server, const char *extension)
{
    sipral_call_config_t call;
    char target[192];
    char callee_nat[SIPRAL_ADDRESS_BYTES] = "?";
    uint64_t mapping_from;
    uint64_t offered;
    unsigned hold_ms;
    unsigned late_ms;
    unsigned audible_before_late;
    sipral_status_t status;

    mapping_from = now_ms();
    status = sipral_stack_nat_map(end->stack, end->rtp_address, strlen(end->rtp_address),
                                  mapping_from);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_nat_map", status);
        return -1;
    }
    end->mapping_media = 1;
    if (!wait_until(end, media_ready, FLOW_PATIENCE_MS)) {
        wrong_text(end->seen.media_mapped ? "the TURN server never said whether there is a relay"
                                          : "the STUN server never said where the media socket "
                                            "is");
        return -1;
    }
    if (turn_transport_for_this_flow == SIPRAL_TRANSPORT_TCP) {
        /* the relay step drops every datagram to or from coturn at this
         * end's NAT: a mapping asked over UDP that came back is a block
         * that does not hold, and a relay over TCP proves nothing then */
        if (end->seen.media_mapping != SIPRAL_NAT_MAPPING_UNANSWERED) {
            wrong_text("the STUN server answered over UDP: the network does not drop what goes "
                       "to the TURN server, and the run proves nothing");
            return -1;
        }
        printf("  ice   UDP to the TURN server is dropped: the media socket's mapping went "
               "unanswered\n");
    } else if (end->seen.media_mapping != SIPRAL_NAT_MAPPING_LEARNED) {
        wrong_text("the STUN server did not answer for the media socket");
        return -1;
    } else if (strcmp(end->seen.media_public, end->rtp_address) == 0) {
        wrong_text("the STUN server saw the media socket at its own address: there is no NAT in "
                   "the way, and the run proves nothing");
        return -1;
    }
    {
        /* the `robust` step's first server is dead on purpose: a mapping
         * that came back without the server in use moving means the
         * failover was never exercised. The next server's answer comes
         * first, and the dead one is given up when its question ends */
        const char *expect = getenv("SIPRAL_STUN_EXPECT_FAILOVER");
        if (expect != NULL && strcmp(expect, "1") == 0) {
            if (!wait_until(end, stun_moved, FLOW_PATIENCE_MS)) {
                wrong_text("the first STUN server was to be dead, and the server in use never "
                           "moved");
                return -1;
            }
            printf("  stun  %s did not answer; %s took over\n", end->seen.stun_before,
                   end->seen.stun_now);
        }
    }
    if (turn_for_this_flow != NULL) {
        if (end->seen.relay_outcome != SIPRAL_NAT_RELAY_ALLOCATED) {
            (void)snprintf(trouble, sizeof trouble, "%s gave no relay (%u): %s",
                           turn_for_this_flow, (unsigned)end->seen.relay_code,
                           end->seen.relay_reason);
            return -1;
        }
        printf("  ice   media %s appears as %s, relay %s allocated%s in %u ms\n",
               end->rtp_address,
               end->seen.media_public[0] != '\0' ? end->seen.media_public : "nothing",
               end->seen.relayed,
               turn_transport_for_this_flow == SIPRAL_TRANSPORT_TCP ? " over TCP" : "",
               (unsigned)(end->seen.relay_at_ms - mapping_from));
    } else {
        printf("  ice   media %s appears as %s\n", end->rtp_address, end->seen.media_public);
    }

    (void)snprintf(target, sizeof target, "sip:%s@%s", extension, server);
    memset(&call, 0, sizeof call);
    call.size = sizeof call;
    call.target = target;
    call.target_len = strlen(target);
    call.media_address = end->rtp_address;
    call.media_address_len = strlen(end->rtp_address);
    call.ice = SIPRAL_ICE_REQUIRED;
    offered = now_ms();
    status = sipral_call_place(end->stack, end->account, &call, &end->call, offered);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_place", status);
        return -1;
    }
    if (!wait_until(end, answered, FLOW_PATIENCE_MS)) {
        wrong_text("the call was never answered");
        return -1;
    }
    if (end->seen.ended) {
        wrong_text("the call ended before it was answered");
        return -1;
    }
    if (open_media(end, end->call) != 0) {
        return -1;
    }

    (void)wait_until(end, path_settled, ICE_PATIENCE_MS);
    if (end->seen.media_failed) {
        (void)snprintf(trouble, sizeof trouble, "the media failed: %s", end->seen.fault);
        return -1;
    }
    if (!end->seen.path_chosen) {
        (void)snprintf(trouble, sizeof trouble,
                       "no path was ever chosen (%u sent, %u back): the far end answered no "
                       "check",
                       end->sent, end->received);
        return -1;
    }
    hold_ms = env_ms("SIPRAL_ICE_HOLD_MS", ICE_DWELL_MS);
    late_ms = env_ms("SIPRAL_ICE_LATE_MS", 0u);
    if (late_ms >= hold_ms) {
        late_ms = 0u;
    }
    dwell(end, late_ms);
    audible_before_late = end->audible;
    dwell(end, hold_ms - late_ms);
    if (end->seen.ended) {
        wrong_text("the call ended while the tone was running on its path");
        return -1;
    }
    if (late_ms > 0u && end->audible - audible_before_late < ICE_AUDIBLE) {
        (void)snprintf(trouble, sizeof trouble,
                       "the tone stopped coming back: %u audible frame(s) in the last %u s of a "
                       "%u s call, %u before it (%u sent, %u back, %u refused)",
                       end->audible - audible_before_late, (hold_ms - late_ms) / 1000u,
                       hold_ms / 1000u, audible_before_late, end->sent, end->received,
                       end->refused);
        return -1;
    }
    if (late_ms > 0u) {
        printf("  ice   held %u s on the path; %u audible frame(s) came back in its last %u s\n",
               hold_ms / 1000u, end->audible - audible_before_late,
               (hold_ms - late_ms) / 1000u);
    }
    if (end->audible < ICE_AUDIBLE) {
        (void)snprintf(trouble, sizeof trouble,
                       "a path was chosen, sending to %s, but only %u frame(s) of the tone "
                       "came back (%u sent, %u back, %u refused)",
                       end->media_to, end->audible, end->sent, end->received, end->refused);
        return -1;
    }
    /* with the direct path blocked, audio addressed anywhere but the TURN
     * server -- this end's own relay, or the far end's relayed address on the
     * same server -- is audio the block let through, and proves nothing
     * about the relay; without one, the only address on the callee's side
     * this end can reach is its NAT's */
    if (turn_for_this_flow != NULL && !same_host(end->media_to, turn_for_this_flow)) {
        (void)snprintf(trouble, sizeof trouble,
                       "the path sends to %s, which does not go through the TURN server at %s",
                       end->media_to, turn_for_this_flow);
        return -1;
    }
    if (turn_transport_for_this_flow == SIPRAL_TRANSPORT_TCP
        && end->media_over != SIPRAL_TRANSPORT_TCP) {
        wrong_text("the audio for the relay was not marked for the connection to the TURN "
                   "server");
        return -1;
    }
    if (turn_for_this_flow == NULL
        && (address_text(&end->server, callee_nat, sizeof callee_nat) != 0
            || !same_host(end->media_to, callee_nat))) {
        (void)snprintf(trouble, sizeof trouble,
                       "the path sends to %s, which is not the callee's NAT at %s",
                       end->media_to, callee_nat);
        return -1;
    }
    printf("  ice   path sends to %s, chosen %u ms after the offer and %u ms after the answer\n",
           end->media_to, (unsigned)(end->seen.path_chosen_at_ms - offered),
           (unsigned)(end->seen.path_chosen_at_ms > end->seen.confirmed_at_ms
                          ? end->seen.path_chosen_at_ms - end->seen.confirmed_at_ms
                          : 0u));
    printf("  ice   %u datagram(s) on the media socket before its media handle, %u of them "
           "refused\n",
           end->early, end->early_refused);

    status = sipral_call_hangup(end->stack, end->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_hangup", status);
        return -1;
    }
    if (!wait_until(end, hung_up, FLOW_PATIENCE_MS)) {
        wrong_text("the call never ended");
        return -1;
    }
    if (turn_for_this_flow != NULL) {
        /* the farewell queue is drained on every turn of the loop; a moment
         * more gives the Refresh its turn after the call's own end */
        dwell(end, 500u);
        if (end->relays_given_back == 0) {
            wrong_text("the call ended and its relay was never given back: no Refresh of "
                       "lifetime zero left this end");
            return -1;
        }
        if (!same_host(end->given_back_to, turn_for_this_flow)) {
            (void)snprintf(trouble, sizeof trouble,
                           "the relay's Refresh of lifetime zero went to %s, not to the TURN "
                           "server at %s",
                           end->given_back_to, turn_for_this_flow);
            return -1;
        }
        if (turn_transport_for_this_flow == SIPRAL_TRANSPORT_TCP
            && end->given_back_over != SIPRAL_TRANSPORT_TCP) {
            wrong_text("the relay was given back as a datagram, not on the connection it was "
                       "made on");
            return -1;
        }
        printf("  ice   relay given back: a Refresh of lifetime zero to %s%s\n",
               end->given_back_to,
               end->given_back_over == SIPRAL_TRANSPORT_TCP ? ", on the connection" : "");
        /* the socket stays open until the server has answered that Refresh:
         * a nonce gone stale since the call's last request is a 438, and the
         * Refresh goes again under the new one (RFC 8656 section 8.3) */
        if (!wait_until(end, relay_let_go, FLOW_PATIENCE_MS)) {
            wrong_text("the stack still waits for the TURN server to answer the Refresh that "
                       "gave the relay back");
            return -1;
        }
        printf("  ice   the TURN server answered the relay's deletion: %u Refresh(es) of "
               "lifetime zero sent%s\n",
               end->relays_given_back,
               end->relays_given_back > 1u ? ", the later after a 438 under the new nonce" : "");
        if (turn_transport_for_this_flow == SIPRAL_TRANSPORT_TCP) {
            /* what came back on the connection reaches the library through
             * sipral_stack_turn_receive, which counts no packets: `back`
             * below is the media socket's alone */
            printf("  ice   the connection to the TURN server carried %zu byte(s) out and %zu "
                   "in, the tone that came back among them; %u datagram(s) came back on the "
                   "media socket\n",
                   end->turn_bytes_out, end->turn_bytes_in, end->received);
        }
        if (turn_transport_for_this_flow == 0u && relay_after_expiry(end) != 0) {
            return -1;
        }
    }
    return 0;
}

/* The encryption report of the call a flow placed, stream 0, asked of the
 * library at this moment. */
static int report_of(const struct endpoint *end, sipral_stream_encryption_t *stream)
{
    size_t count = 0;
    sipral_status_t status = sipral_media_encryption_count(end->media, &count);
    if (status != SIPRAL_STATUS_OK || count != 1u) {
        wrong_text("the encryption report does not name one stream");
        return -1;
    }
    memset(stream, 0, sizeof *stream);
    stream->size = sizeof *stream;
    status = sipral_media_encryption_at(end->media, 0, stream);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_media_encryption_at", status);
        return -1;
    }
    return 0;
}

/* 8.10: a call placed on an account that holds it to a policy of its own,
 * the call itself naming none: what the far end answered is what the
 * account asked for, audio crosses, and the encryption report -- asked of
 * the library and carried on the media events -- says how it is protected.
 * SDES keys the stream from the first packet and authenticates nothing;
 * DTLS-SRTP keys it a handshake later and authenticates the far end by the
 * fingerprint its answer carried; off leaves it in the clear. */
static int account_policy_held(struct endpoint *end, enum flow which)
{
    sipral_stream_encryption_t stream;
    uint32_t exchange = which == FLOW_ACCOUNT_SDES   ? (uint32_t)SIPRAL_KEY_EXCHANGE_SDES
                        : which == FLOW_ACCOUNT_DTLS ? (uint32_t)SIPRAL_KEY_EXCHANGE_DTLS
                                                     : (uint32_t)SIPRAL_KEY_EXCHANGE_NONE;
    int encrypted = which != FLOW_ACCOUNT_OFF;
    int authenticated = which == FLOW_ACCOUNT_DTLS;

    if (which == FLOW_ACCOUNT_DTLS) {
        (void)wait_until(end, keyed_media_arrived, DWELL_MS);
        if (keying_failed(end)) {
            return -1;
        }
    }
    dwell(end, DWELL_MS);
    if (report_of(end, &stream) != 0) {
        return -1;
    }
    if (stream.key_exchange != exchange || (stream.encrypted != 0) != encrypted
        || (stream.authenticated != 0) != authenticated || stream.awaiting_keys != 0) {
        (void)snprintf(trouble, sizeof trouble,
                       "the encryption report says key exchange %u, encrypted %u, "
                       "authenticated %u, awaiting %u",
                       (unsigned)stream.key_exchange, (unsigned)stream.encrypted,
                       (unsigned)stream.authenticated, (unsigned)stream.awaiting_keys);
        return -1;
    }
    if (encrypted && stream.suite == SIPRAL_SRTP_SUITE_UNKNOWN) {
        wrong_text("an encrypted stream reports no suite");
        return -1;
    }
    if (end->seen.key_exchange != exchange || (end->seen.report_encrypted != 0) != encrypted) {
        wrong_text("the media events disagree with the encryption report");
        return -1;
    }
    if (encrypted && !secured(end)) {
        wrong_text("the call connected but never ran under the account's policy");
        return -1;
    }
    if (encrypted) {
        end->seen.media_secured = 1;
        end->seen.secured_suite = stream.suite;
    }
    return 0;
}

/* `FLOW_REALM_UNNAMED`: registered, so the account has taken the lab's realm,
 * then a call the proxy challenges under SECOND_REALM. The password is not
 * given to it: the call ends on the challenge, and the event says why and
 * for which realm before it does. */
static int flow_realm_unnamed(struct endpoint *end, const char *server)
{
    sipral_status_t status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered, so the account has no realm of its own yet");
        return -1;
    }
    if (place(end, server, SECOND_REALM_EXTENSION, 0u, &end->call) != 0) {
        return -1;
    }
    if (!wait_until(end, hung_up, FLOW_PATIENCE_MS)) {
        wrong_text("the call challenged for another realm never ended");
        return -1;
    }
    if (end->seen.confirmed) {
        wrong_text("the call went through on a realm the account never named");
        return -1;
    }
    if (!end->seen.challenge_declined) {
        wrong_text("the challenge for the second realm was not reported declined");
        return -1;
    }
    if (end->seen.declined_refusal != SIPRAL_CHALLENGE_REFUSAL_NOT_THE_ACCOUNTS_REALM
        || strstr(end->seen.declined_realms, SECOND_REALM) == NULL) {
        (void)snprintf(trouble, sizeof trouble,
                       "the decline said refusal %u for realms \"%.160s\"",
                       (unsigned)end->seen.declined_refusal, end->seen.declined_realms);
        return -1;
    }
    return 0;
}

/* A hold this end asked for, agreed, carried for a while with what leaves
 * watched, and undone: FLOW_HOLD and FLOW_HOLD_APPLICATION. `loud` says
 * which of the two the frames sent through it have to be -- the
 * application's tone, or silence -- and HELD_FRAMES of them at least. A
 * call that agreed SRTP sends nothing this can read, and only
 * FLOW_HOLD_APPLICATION, which never offers it, insists. */
static int hold_watched(struct endpoint *end, int loud)
{
    sipral_status_t status;
    int readable = !secured(end);
    if (loud && !readable) {
        wrong_text("the call agreed SRTP, so what leaves through the hold cannot be read");
        return -1;
    }
    dwell(end, 500u);
    status = sipral_call_hold(end->stack, end->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_hold", status);
        return -1;
    }
    if (!wait_until(end, held, FLOW_PATIENCE_MS) || end->seen.ended) {
        wrong_text("the hold was never agreed");
        return -1;
    }
    end->watching_hold = readable;
    dwell(end, HELD_WATCH_MS);
    end->watching_hold = 0;
    if (readable
        && (loud ? end->held_loud < HELD_FRAMES
                 : end->held_loud != 0u || end->held_quiet < HELD_FRAMES)) {
        (void)snprintf(trouble, sizeof trouble,
                       "through the hold this end sent %u frames with sound and %u silent, "
                       "where %s was asked for",
                       end->held_loud, end->held_quiet,
                       loud ? "the application's audio" : "silence");
        return -1;
    }
    status = sipral_call_resume(end->stack, end->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_resume", status);
        return -1;
    }
    if (!wait_until(end, resumed, FLOW_PATIENCE_MS) || end->seen.ended) {
        wrong_text("the resume was never agreed");
        return -1;
    }
    return 0;
}

/* `FLOW_NAT_MOVE`'s socket after the move: a port interop/nat/route.sh leaves
 * to MASQUERADE, which keeps it, so the NAT shows the moved socket at the same
 * host and another port -- what a laptop's second interface behind the same
 * router looks like to the registrar. */
#define NAT_SIP_MOVED_PORT 5064u

/* What `FLOW_NAT_MOVE` asks its subscriptions to last, and how long it waits
 * for both to be refreshed: Asterisk grants what is asked from 60 seconds up,
 * and the stack refreshes at 85 % of what was granted. */
#define MOVE_SUBSCRIPTION_S 120u
#define MOVE_REFRESH_PATIENCE_MS 140000u

/* The counts `FLOW_NAT_MOVE` waits for between steps, since the flow started:
 * subscriptions granted, and notifications from the mailbox and from the lamp,
 * one of each wanted after every step; and how many subscriptions had been
 * lost when the wait began. */
static unsigned move_wants_granted;
static unsigned move_wants_mailbox;
static unsigned move_wants_lamp;
static unsigned move_lost_mark;

/* Whether the mailbox is watched: SIPRAL_MOVE_MAILBOX=off leaves it out, for
 * a live PBX whose test extension has none. */
static int move_mailbox;

/* The next step's counts: one more grant and one more notification from each
 * subscription watched, or no more grants when `granting` is zero. */
static void move_mark(const struct endpoint *end, int granting)
{
    unsigned watched = move_mailbox ? 2u : 1u;
    move_wants_granted = end->seen.granted + (granting ? watched : 0u);
    move_wants_mailbox = end->seen.mailbox_notifications + (move_mailbox ? 1u : 0u);
    move_wants_lamp = end->seen.lamp_notifications + 1u;
    move_lost_mark = end->seen.lost;
}

/* Every count reached, or a subscription lost on the way. */
static int move_settled(const struct endpoint *end)
{
    return (end->seen.granted >= move_wants_granted
            && end->seen.mailbox_notifications >= move_wants_mailbox
            && end->seen.lamp_notifications >= move_wants_lamp)
           || end->seen.lost > move_lost_mark;
}

/* What `move_settled` waited for, all of it, and nothing lost. */
static int move_reached(const struct endpoint *end)
{
    return end->seen.lost == move_lost_mark && end->seen.granted >= move_wants_granted
           && end->seen.mailbox_notifications >= move_wants_mailbox
           && end->seen.lamp_notifications >= move_wants_lamp;
}

/* Registered behind the NAT, at an account Asterisk rewrites the Contact
 * for, keeps one binding of, and drops the old binding from when a new one
 * comes (the lab Asterisk's own `labuser-rewrite`: what FreePBX does
 * for an extension behind a NAT). Watching the account's own mailbox and one
 * busy lamp. Then moved: a second socket on another port, which the NAT shows
 * at another port, handed over the way the platform's notification makes an
 * application do it -- the socket bound as the main transport, the change
 * reported, the account rebound -- and the old socket closed.
 *
 * What fails it is what a phone that moved this way lost before 8.12.24: the
 * REGISTER that withdrew the address being left, sent from the new socket in
 * the same request as the new one, was rewritten by Asterisk to the new
 * binding and removed it, and the 200 listed nothing. So the registrar's own
 * 200 has to list the new public address and not the old one; both
 * subscriptions have to be granted again from the new address, notified
 * there, and refreshed there; and scripts/lab.sh then calls the account as a
 * whole, which reaches this end only if the binding the move left is the one
 * Asterisk holds. The call is refused with a 486: its arrival is the proof. */
static int flow_nat_move(struct endpoint *end, const char *server)
{
    char before[SIPRAL_ADDRESS_BYTES];
    char moved[SIPRAL_ADDRESS_BYTES];
    /* room for the port after it in `moved` */
    char host[SIPRAL_ADDRESS_BYTES - 8];
    char binding[SIPRAL_ADDRESS_BYTES + 2];
    char lamp[128];
    char contact[sizeof end->aor + SIPRAL_ADDRESS_BYTES];
    char registrar_address[SIPRAL_ADDRESS_BYTES];
    const char *user_at;
    const char *user_end;
    struct sockaddr_in moved_local;
    sipral_subscribe_config_t watch;
    sipral_handle_t watched_lamp = SIPRAL_HANDLE_NONE;
    sipral_recovery_t recovery = SIPRAL_RECOVERY_UNKNOWN;
    sipral_status_t status;
    int fresh;
    int old;

    /* the STUN answer straight in: this flow is about the move, not about the
     * private address registered before it, which `FLOW_NAT` proves */
    end->withhold_stun = 0;
    if (end->withheld_len > 0) {
        (void)sipral_stack_receive_datagram(
            end->stack, SIPRAL_TRANSPORT_MAIN, end->withheld, end->withheld_len,
            end->withheld_from, strlen(end->withheld_from), end->sip_address,
            strlen(end->sip_address), now_ms());
    }
    status = sipral_account_register(end->stack, end->account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        return -1;
    }
    if (!wait_until(end, registered_at_public, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered at the public address before the move");
        return -1;
    }
    keep(before, sizeof before, end->seen.sip_public, strlen(end->seen.sip_public));
    printf("  move  registered as %s behind the NAT\n", before);

    {
        const char *mailbox = getenv("SIPRAL_MOVE_MAILBOX");
        move_mailbox = mailbox == NULL || strcmp(mailbox, "off") != 0;
    }
    memset(&watch, 0, sizeof watch);
    watch.size = sizeof watch;
    watch.expires_seconds = MOVE_SUBSCRIPTION_S;
    if (move_mailbox) {
        watch.target = end->aor;
        watch.target_len = strlen(end->aor);
        watch.package = "message-summary";
        watch.package_len = strlen("message-summary");
        status = sipral_account_subscribe(end->stack, end->account, &watch, &end->subscription,
                                          now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_account_subscribe", status);
            return -1;
        }
    }
    /* interop/asterisk's own hint, or on a live PBX an extension it keeps
     * one for, named by SIPRAL_MOVE_LAMP */
    {
        const char *named = getenv("SIPRAL_MOVE_LAMP");
        (void)snprintf(lamp, sizeof lamp, "sip:%s@%s",
                       named != NULL && named[0] != '\0' ? named : "9120", server);
    }
    watch.target = lamp;
    watch.target_len = strlen(lamp);
    watch.package = "dialog";
    watch.package_len = strlen("dialog");
    status = sipral_account_subscribe(end->stack, end->account, &watch, &watched_lamp, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_subscribe", status);
        return -1;
    }
    /* before any poll, so its first notification is counted as the lamp's */
    end->seen.lamp = watched_lamp;
    move_mark(end, 1);
    if (!wait_until(end, move_settled, FLOW_PATIENCE_MS) || !move_reached(end)) {
        wrong_text("what is watched was not all granted and notified before the move");
        return -1;
    }
    printf("  move  watching %s%s\n", move_mailbox ? "the mailbox and " : "", lamp);

    /* the move: the new socket first, bound as the main transport, then the
     * change said, then the account pointed at it -- the order
     * bindings/swift's own `networkChanged(to:)` keeps -- and the old socket
     * closed, so nothing can arrive on it any more */
    fresh = bind_udp_at(&moved_local, NAT_SIP_MOVED_PORT);
    if (fresh < 0 || split_address(end->sip_address, host, sizeof host) == NULL) {
        wrong_text("cannot bind the socket to move to");
        if (fresh >= 0) {
            (void)close(fresh);
        }
        return -1;
    }
    (void)snprintf(moved, sizeof moved, "%s:%u", host, (unsigned)ntohs(moved_local.sin_port));
    status = sipral_stack_transport_bind(end->stack, SIPRAL_TRANSPORT_MAIN, 0u, moved,
                                         strlen(moved), NULL, 0, now_ms(), NULL);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_transport_bind", status);
        (void)close(fresh);
        return -1;
    }
    old = end->sip_fd;
    end->sip_fd = fresh;
    (void)close(old);
    keep(end->sip_address, sizeof end->sip_address, moved, strlen(moved));
    end->seen.sip_mapped = 0;
    end->seen.registration = 0;
    end->seen.registered_with[0] = '\0';
    move_mark(end, 1);

    status = sipral_stack_network_changed(end->stack, SIPRAL_LINK_WIRED, host, strlen(host),
                                          "cable", strlen("cable"), 1u, SIPRAL_LINK_WIFI, host,
                                          strlen(host), "wifi", strlen("wifi"), 1u, now_ms(),
                                          &recovery);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_network_changed", status);
        return -1;
    }
    if (recovery != SIPRAL_RECOVERY_REBUILD) {
        wrong_text("another interface was not read as a rebuild");
        return -1;
    }
    user_at = strstr(end->aor, ":");
    user_end = strchr(end->aor, '@');
    if (user_at == NULL || user_end == NULL || user_end <= user_at
        || address_text(&end->server, registrar_address, sizeof registrar_address) != 0) {
        wrong_text("the account's own AOR and registrar are not readable");
        return -1;
    }
    (void)snprintf(contact, sizeof contact, "sip:%.*s@%s", (int)(user_end - user_at - 1),
                   user_at + 1, moved);
    status = sipral_account_rebind(end->stack, end->account, SIPRAL_TRANSPORT_MAIN,
                                   registrar_address, strlen(registrar_address), contact,
                                   strlen(contact), now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_rebind", status);
        return -1;
    }

    if (!wait_until(end, registered_at_public, FLOW_PATIENCE_MS)
        || end->seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered at the public address after the move");
        printf("%s\n", end->seen.registered_with);
        return -1;
    }
    if (strcmp(before, end->seen.sip_public) == 0) {
        wrong_text("the NAT showed the new socket where it showed the old one, and the run "
                   "proves nothing about a move");
        return -1;
    }
    (void)snprintf(binding, sizeof binding, "@%s>", before);
    if (strstr(end->seen.registered_with, binding) != NULL) {
        wrong_text("the registrar still lists the address the move left");
        printf("%s\n", end->seen.registered_with);
        return -1;
    }
    printf("  move  moved to %s, appearing as %s, and registered there\n", moved,
           end->seen.sip_public);

    /* nothing lost on the way: a move is the stack's to recover from, and a
     * subscription it reports as given up is a lamp the user sees go dark */
    if (!wait_until(end, move_settled, FLOW_PATIENCE_MS) || !move_reached(end)) {
        wrong_text("what is watched was not all granted and notified again from the new "
                   "address, with nothing lost");
        return -1;
    }
    move_mark(end, 0);
    printf("  move  watched again from the new address\n");
    (void)fflush(stdout);
    if (!wait_until(end, move_settled, MOVE_REFRESH_PATIENCE_MS) || !move_reached(end)) {
        wrong_text("what is watched was not all refreshed and notified at the new address");
        return -1;
    }
    printf("  move  refreshed there\n");

    printf("  move  waiting for a call to the account\n");
    (void)fflush(stdout);
    if (!wait_until(end, called, CALLED_PATIENCE_MS)) {
        wrong_text("a call to the account never reached the binding the move left");
        return -1;
    }
    status = sipral_call_reject(end->stack, end->seen.incoming, 486u, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_reject", status);
        return -1;
    }
    (void)wait_until(end, NULL, 1000u);
    printf("  move  the call reached the binding the move left\n");

    (void)sipral_subscription_end(end->stack, watched_lamp, now_ms());
    (void)wait_until(end, NULL, 400u);
    return 0;
}

static int run_flow(enum flow which, struct endpoint *end, const char *server,
                    const char *extension, const char *other)
{
    if (which == FLOW_NAT_MOVE) {
        return flow_nat_move(end, server);
    }
    if (which == FLOW_NAT_LOSE) {
        return flow_nat_lose(end, server, extension);
    }
    if (which == FLOW_REGISTER) {
        return flow_register(end);
    }
    if (which == FLOW_NAT) {
        return flow_nat(end, server, extension);
    }
    if (which == FLOW_NAT_INCOMING) {
        return flow_nat_incoming(end);
    }
    if (which == FLOW_ICE_NAT) {
        return flow_ice_nat(end, server, extension);
    }
    if (which == FLOW_MESSAGE) {
        return flow_message(end, server);
    }
    if (which == FLOW_MWI) {
        return flow_mwi(end, server);
    }
    if (which == FLOW_REALM_UNNAMED) {
        return flow_realm_unnamed(end, server);
    }
    if (up_and_talking(end, server, extension_for(which, extension), srtp_for(which))
        != 0) {
        return -1;
    }

    switch (which) {
    case FLOW_CALL:
        dwell(end, DWELL_MS);
        break;

    case FLOW_PEER_HANGUP:
        /* nothing here schedules a hangup of its own -- unlike every other
         * flow in this switch, which either ends the call itself below or
         * leaves it to `finish()` once this function returns. The far end
         * (baresip-hangup, driven by scripts/lab.sh's own
         * `baresip_ctrl_hangup`, backgrounded two seconds into
         * FLOW_PATIENCE_MS) has to be what ends this one, and `end_reason`
         * is checked, not only `hung_up`, so a call this end gave up on for
         * some other reason is not read as the far end's own BYE. */
        if (!wait_until(end, hung_up, FLOW_PATIENCE_MS)
            || end->seen.end_reason != SIPRAL_CALL_END_REASON_REMOTE_HANGUP) {
            wrong_text("the far end's BYE never arrived");
            return -1;
        }
        break;

    case FLOW_SRTP:
    case FLOW_PEER_SRTP:
        /* the same tone as the plain call, and judged the same way: a stream
         * that agreed a key and never decrypted a frame is the failure this
         * flow exists to find, and it looks like silence. FLOW_PEER_SRTP is
         * this same case against the phone-to-phone peer instead of
         * Asterisk -- extension_for() and srtp_for() already point it at
         * that peer's own SRTP account, so nothing below needs to know
         * which one it is running against */
        dwell(end, DWELL_MS);
        if (!secured(end)) {
            wrong_text("the call connected but never ran under SDES");
            return -1;
        }
        break;

    case FLOW_HOLD:
    case FLOW_HOLD_APPLICATION:
        if (hold_watched(end, which == FLOW_HOLD_APPLICATION) != 0) {
            return -1;
        }
        break;

    case FLOW_TWO_REALMS:
        /* answered under the second realm, which only the named list let
         * the password answer: the tone from FreeSWITCH behind the proxy */
        dwell(end, DWELL_MS);
        break;

    case FLOW_BLIND: {
        char target[192];
        sipral_status_t status;
        /* not straight into the REFER: a call the far end has only just
         * answered is a call its own state machine is still settling, and a
         * transfer that arrives inside that window is refused for a reason
         * that has nothing to do with transfers */
        dwell(end, 1500u);
        (void)snprintf(target, sizeof target, "sip:%s@%s", other, server);
        status = sipral_call_transfer(end->stack, end->call, target,
                                      strlen(target), now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_transfer", status);
            return -1;
        }
        if (!wait_until(end, handed_over, FLOW_PATIENCE_MS)) {
            wrong_text("the transfer was never answered");
            return -1;
        }
        if (end->seen.transfer_failed) {
            wrong_text("the far end refused the transfer");
            return -1;
        }
        break;
    }

    case FLOW_ATTENDED: {
        sipral_status_t status;
        dwell(end, 500u);
        /* the second leg: placing it is itself the settling wait the blind
         * flow has to take deliberately */
        if (place(end, server, other, 0u, &end->consulted) != 0) {
            return -1;
        }
        end->seen.confirmed = 0;
        if (!wait_until(end, answered, FLOW_PATIENCE_MS) || end->seen.ended) {
            wrong_text("the consultation was never answered");
            return -1;
        }
        status = sipral_call_transfer_to(end->stack, end->call, end->consulted,
                                         now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_transfer_to", status);
            return -1;
        }
        if (!wait_until(end, handed_over, FLOW_PATIENCE_MS)) {
            wrong_text("the attended transfer was never answered");
            return -1;
        }
        if (end->seen.transfer_failed) {
            wrong_text("the far end refused the attended transfer");
            return -1;
        }
        break;
    }

    case FLOW_DTMF: {
        sipral_status_t status;
        dwell(end, 500u);
        status = sipral_call_send_dtmf(end->stack, end->call, TEST_DIGIT,
                                       strlen(TEST_DIGIT), SIPRAL_DTMF_RTP,
                                       DIGIT_MS, now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_send_dtmf", status);
            return -1;
        }
        /* the lab's dialplan names the digit back as audio, so the wait is for
         * the far end to say it heard, not for this end to finish sending */
        if (!wait_until(end, named_back, FLOW_PATIENCE_MS)) {
            wrong_text("the digit was never named back");
            return -1;
        }
        if (end->seen.ended) {
            wrong_text("the call ended before the digit was named back");
            return -1;
        }
        break;
    }

    case FLOW_DTMF_INFO: {
        sipral_status_t status;
        dwell(end, 500u);
        status = sipral_call_send_dtmf(end->stack, end->call, TEST_DIGIT,
                                       strlen(TEST_DIGIT), SIPRAL_DTMF_INFO_RELAY, 0u,
                                       now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_send_dtmf", status);
            return -1;
        }
        /* both halves: the far end answered the INFO, and the endpoint's own
         * echo named the digit back -- over INFO too, which exercises this
         * end's receiving half against a real peer as well as its sending one */
        if (!wait_until(end, info_answered_and_named_back, FLOW_PATIENCE_MS)) {
            wrong_text(end->seen.dtmf_sent ? "the digit sent by INFO was never named back"
                                           : "the INFO was never answered");
            return -1;
        }
        if (end->seen.ended) {
            wrong_text("the call ended before the digit was named back");
            return -1;
        }
        if (end->seen.dtmf_sent_status < 200u || end->seen.dtmf_sent_status >= 300u) {
            (void)snprintf(trouble, sizeof trouble, "the INFO was answered %u",
                           (unsigned)end->seen.dtmf_sent_status);
            return -1;
        }
        break;
    }

    case FLOW_HOLD_CODEC_CHANGE: {
        sipral_status_t status;
        dwell(end, 500u);
        status = sipral_call_hold(end->stack, end->call, now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_hold", status);
            return -1;
        }
        if (!wait_until(end, held, FLOW_PATIENCE_MS) || end->seen.ended) {
            wrong_text("the hold was never agreed");
            return -1;
        }
        /* a narrower list, offered while the call is held -- which the change
         * keeps: only the codecs move */
        end->changes_before = end->seen.session_changes;
        status = sipral_call_change_codecs(end->stack, end->call, CHANGED_CODECS,
                                           strlen(CHANGED_CODECS), now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_change_codecs", status);
            return -1;
        }
        if (!wait_until(end, change_settled, FLOW_PATIENCE_MS) || end->seen.ended) {
            wrong_text("the codec change was never answered");
            return -1;
        }
        if (end->seen.change_refused) {
            (void)snprintf(trouble, sizeof trouble,
                           "the far end refused the codec change (%u)",
                           (unsigned)end->seen.change_status);
            return -1;
        }
        /* the media's own report of the change comes out of the same drain as
         * the signalling's, a turn or two behind it */
        dwell(end, 200u);
        if (!end->seen.held_here) {
            wrong_text("the codec change took the call off hold");
            return -1;
        }
        if (end->seen.codec_now == end->seen.codec_started) {
            wrong_text("the codec change never moved the call off the one it held on");
            return -1;
        }
        status = sipral_call_resume(end->stack, end->call, now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_resume", status);
            return -1;
        }
        if (!wait_until(end, resumed, FLOW_PATIENCE_MS) || end->seen.ended) {
            wrong_text("the resume was never agreed");
            return -1;
        }
        /* and audio on the new codec, so the counters say something */
        dwell(end, 1000u);
        if (end->seen.codec_now == end->seen.codec_started) {
            wrong_text("the resume went back to the codec the call held on");
            return -1;
        }
        break;
    }

    case FLOW_G729:
        /* the claim is the codec and the echo together: a call that settled
         * on anything else proved nothing about G.729, and `audio_holds`
         * asks for more than a stray frame of the tone back. The lab's
         * Asterisk has no G.729 translator, so what `Echo()` hands back is
         * what this end's encoder wrote, for this end's decoder */
        dwell(end, DWELL_MS);
        if (end->seen.codec_started != (uint32_t)SIPRAL_CODEC_G729) {
            const char *codec = sipral_codec_name(end->seen.codec_started);
            (void)snprintf(trouble, sizeof trouble, "the call settled on %s, not G.729",
                           codec != NULL ? codec : "no codec at all");
            return -1;
        }
        break;

    case FLOW_DTLS:
    case FLOW_PEER_DTLS: {
        /* FLOW_PEER_DTLS is this same case against the phone-to-phone
         * peer's baresip-dtls account instead of Asterisk's
         * or FreeSWITCH's -- extension_for() and srtp_for() already sent it
         * there, and nothing below needs to know which one it is running
         * against: a third independent DTLS-SRTP implementation on the far
         * side of a call this stack placed rather than answered. */
        sipral_status_t status;
        const char *require_audio = getenv("SIPRAL_REQUIRE_AUDIO");
        unsigned audible_at_resume;

        /* the handshake runs silently under the first packets of this call,
         * and `received` only counts real RTP -- `sipral_media_receive`
         * reports the handshake's own records as `SIPRAL_ARRIVAL_HANDSHAKE`
         * and this driver does not count those -- so waiting for it is
         * waiting for the far end's tone to prove the keys are in place,
         * exactly as `Flow::Blind` waits to be worth handing over before it
         * sends its own REFER */
        (void)wait_until(end, keyed_media_arrived, DWELL_MS);
        if (keying_failed(end)) {
            return -1;
        }

        status = sipral_call_hold(end->stack, end->call, now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_hold", status);
            return -1;
        }
        if (!wait_until(end, held_or_unkeyable, FLOW_PATIENCE_MS) || end->seen.ended) {
            wrong_text("the hold was never agreed");
            return -1;
        }
        if (keying_failed(end)) {
            return -1;
        }

        status = sipral_call_resume(end->stack, end->call, now_ms());
        if (status != SIPRAL_STATUS_OK) {
            wrong("sipral_call_resume", status);
            return -1;
        }
        if (!wait_until(end, resumed_or_unkeyable, FLOW_PATIENCE_MS) || end->seen.ended) {
            wrong_text("the resume was never agreed");
            return -1;
        }
        if (keying_failed(end)) {
            return -1;
        }

        /* how many audible frames had already arrived, so what is judged
         * after this is only what the resume itself carried back -- the
         * hold and the resume are both re-offers that hand the DTLS roles
         * back with a=setup:actpass (RFC 8842 §5.5), and audio heard only
         * once they are both agreed is what says the far end answered with
         * the roles already in force */
        audible_at_resume = end->audible;
        dwell(end, DWELL_MS);
        if (keying_failed(end)) {
            return -1;
        }
        if (!end->seen.media_secured) {
            /* not the same question `MEDIA_STARTED` answers: a DTLS call is
             * still waiting for its keys there, and this end has nothing to
             * play until `SIPRAL_EVENT_KIND_MEDIA_SECURED` says the
             * handshake finished */
            wrong_text("the call connected but was never keyed by its DTLS-SRTP handshake");
            return -1;
        }
        if (require_audio != NULL && require_audio[0] != '\0' && require_audio[0] != '0'
            && end->audible <= audible_at_resume) {
            wrong_text("nothing audible came back after the resume");
            return -1;
        }
        break;
    }

    case FLOW_ACCOUNT_SDES:
    case FLOW_ACCOUNT_DTLS:
    case FLOW_ACCOUNT_OFF:
        return account_policy_held(end, which);

    case FLOW_REGISTER:
    case FLOW_MESSAGE:
    case FLOW_MWI:
    case FLOW_NAT:
    case FLOW_ICE_NAT:
    case FLOW_COUNT:
    default:
        break;
    }
    return 0;
}

/* -- the run -------------------------------------------------------------- */

/* Whether the audio a flow carried is worth calling audio.
 *
 * The same question the Rust harness asks and, deliberately, the same answer:
 * a call that sent nothing is a failure whatever else happened, and a call
 * that sent and heard nothing back is a failure only where audio was
 * required. The lab sets SIPRAL_REQUIRE_AUDIO; a developer running this by
 * hand against a server with no media on the extension does not.
 */
static int audio_holds(const struct endpoint *end, enum flow which)
{
    const char *required = getenv("SIPRAL_REQUIRE_AUDIO");
    if (which != FLOW_CALL && which != FLOW_SRTP && which != FLOW_NAT
        && which != FLOW_TWO_REALMS
        && which != FLOW_NAT_INCOMING && which != FLOW_G729 && which != FLOW_PEER_HANGUP
        && which != FLOW_ACCOUNT_SDES && which != FLOW_ACCOUNT_OFF) {
        return 1;
    }
    if (end->sent == 0) {
        wrong_text("no audio left this end");
        return 0;
    }
    if (required == NULL || required[0] == '\0' || required[0] == '0') {
        return 1;
    }
    if (end->audible == 0) {
        wrong_text("nothing audible came back");
        return 0;
    }
    if (which == FLOW_G729 && end->audible < G729_ECHOED) {
        (void)snprintf(trouble, sizeof trouble,
                       "the echo came back as %u audible frames of %u wanted: %u sent, "
                       "%u received, %u refused",
                       end->audible, G729_ECHOED, end->sent, end->received, end->refused);
        return 0;
    }
    return 1;
}

/* -- a local conference of two calls, joined through this stack ----------- */

/* interop/asterisk/extensions.conf's own cadenced tone, the same extension
 * FLOW_CALL dials. */
#define JOIN_TONE_EXTENSION "9000"

/* interop/asterisk/extensions.conf's echo extension, added for this flow:
 * Answer(); Echo(); -- silent on its own, and sends back only whatever it is
 * sent. interop/harness/src/join.rs's own module documentation says why that
 * is enough to prove one call's audio crossed to the other's wire without
 * this harness carrying a second G.711 decoder of its own. */
#define JOIN_ECHO_EXTENSION "9008"

/* How long both calls run joined, driving the mix -- long enough for several
 * turns of the tone extension's own cadence (SPURT_MS/PAUSE_MS, 1200 ms/600
 * ms) to have crossed to the echo extension and come back at least once. */
#define JOIN_DWELL_MS 6000u

/* How many frames audible during the tone extension's own predicted silence
 * have to be seen before the crossing counts as proven rather than a fluke --
 * a hundred milliseconds' worth, which a single stray concealment frame or a
 * moment of network jitter does not reach on its own. */
#define JOIN_CROSSED_THRESHOLD 5u

/* One call this flow placed, and its own RTP socket.
 *
 * `struct endpoint` above carries a single RTP socket because every other
 * flow needs only one call; a join needs two, each with its own local media
 * address, so this flow keeps its own pair rather than growing that struct
 * for everybody else.
 */
struct join_leg {
    sipral_handle_t call;
    sipral_handle_t media;
    int rtp_fd;
    char rtp_address[SIPRAL_ADDRESS_BYTES];
    uint64_t confirmed_at_ms;
};

/* What the callback saw, for the two calls this flow places. `struct seen`
 * above is keyed to one call and cannot tell the tone leg's events from the
 * echo leg's. */
struct join_seen {
    unsigned marker;
    sipral_handle_t tone_call;
    sipral_handle_t echo_call;
    int tone_media_started;
    int echo_media_started;
    uint32_t registration;
};

#define JOIN_MARKER 0x501A10u

static void join_on_event(const sipral_event_t *event, void *user_data)
{
    struct join_seen *seen = (struct join_seen *)user_data;
    if (seen == NULL || seen->marker != JOIN_MARKER || event == NULL) {
        return;
    }
    if (event->kind == SIPRAL_EVENT_KIND_REGISTRATION_CHANGED) {
        seen->registration = event->payload.registration.state;
        return;
    }
    if (event->kind != SIPRAL_EVENT_KIND_MEDIA_STARTED) {
        return;
    }
    if (event->call == seen->tone_call) {
        seen->tone_media_started = 1;
    } else if (event->call == seen->echo_call) {
        seen->echo_media_started = 1;
    }
}

/* `flush_signalling`/`read_signalling` above, taking the stack and the
 * socket as plain arguments rather than a `struct endpoint`: this flow's own
 * stack has no such struct, since it carries two calls rather than one. */
static void join_flush_signalling(sipral_handle_t stack, int sip_fd)
{
    static uint8_t out[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    for (;;) {
        sipral_transmit_t message;
        struct sockaddr_in to;
        memset(&message, 0, sizeof message);
        message.size = sizeof message;
        message.data = out;
        message.capacity = sizeof out;
        message.destination = destination;
        message.destination_capacity = sizeof destination;
        if (sipral_stack_poll_transmit(stack, &message) != SIPRAL_STATUS_OK) {
            return;
        }
        if (message.len == 0) {
            return;
        }
        if (address_of(destination, &to) == 0) {
            (void)sendto(sip_fd, out, message.len, 0, (const struct sockaddr *)&to,
                        sizeof to);
        }
    }
}

static void join_read_signalling(sipral_handle_t stack, int sip_fd,
                                 const char *sip_address, uint64_t now)
{
    static uint8_t in[DATAGRAM];
    for (;;) {
        struct sockaddr_in from;
        socklen_t length = sizeof from;
        char from_text[SIPRAL_ADDRESS_BYTES];
        ssize_t got = recvfrom(sip_fd, in, sizeof in, 0, (struct sockaddr *)&from, &length);
        if (got <= 0) {
            return;
        }
        if (address_text(&from, from_text, sizeof from_text) != 0) {
            continue;
        }
        (void)sipral_stack_receive_datagram(stack, SIPRAL_TRANSPORT_MAIN, in, (size_t)got,
                                            from_text, strlen(from_text), sip_address,
                                            strlen(sip_address), now);
    }
}

/* One turn of signalling alone -- polling the stack, flushing what it wrote,
 * and reading what arrived. Media is this flow's own, driven separately by
 * `join_mix_one` once both calls are joined, and by nothing before that. */
static void join_pump_signalling(sipral_handle_t stack, int sip_fd, const char *sip_address,
                                 uint64_t now)
{
    sipral_poll_result_t result;
    memset(&result, 0, sizeof result);
    result.size = sizeof result;
    (void)sipral_stack_poll(stack, now, &result);
    join_flush_signalling(stack, sip_fd);
    join_read_signalling(stack, sip_fd, sip_address, now);
}

/* `send_media` above, taking a raw socket rather than a `struct endpoint`. */
static void join_send(int fd, const uint8_t *data, size_t len, const char *destination)
{
    struct sockaddr_in to;
    if (len == 0 || address_of(destination, &to) != 0) {
        return;
    }
    (void)sendto(fd, data, len, 0, (const struct sockaddr *)&to, sizeof to);
}

/* Bind a fresh RTP socket, place a call at `extension`, and give it that
 * socket's own address -- interop/harness/src/join.rs's own `place`, in C. */
static int join_place(sipral_handle_t stack, sipral_handle_t account, const char *server,
                      const char *extension, const char *routable, struct join_leg *leg)
{
    struct sockaddr_in local;
    sipral_call_config_t call;
    char target[192];
    sipral_status_t status;

    memset(leg, 0, sizeof *leg);
    leg->call = SIPRAL_HANDLE_NONE;
    leg->media = SIPRAL_HANDLE_NONE;
    leg->rtp_fd = bind_udp(&local);
    if (leg->rtp_fd < 0) {
        wrong_text("cannot bind an RTP socket for the join flow");
        return -1;
    }
    (void)snprintf(leg->rtp_address, sizeof leg->rtp_address, "%s:%u", routable,
                  (unsigned)ntohs(local.sin_port));
    (void)snprintf(target, sizeof target, "sip:%s@%s", extension, server);
    memset(&call, 0, sizeof call);
    call.size = sizeof call;
    call.target = target;
    call.target_len = strlen(target);
    call.media_address = leg->rtp_address;
    call.media_address_len = strlen(leg->rtp_address);
    status = sipral_call_place(stack, account, &call, &leg->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_place", status);
        return -1;
    }
    return 0;
}

/* One frame of the joined pair: read whatever arrived on either socket, mix
 * through the facade, and send what each far end is owed. `*crossed` is set
 * when the mixed frame handed to this end's own loudspeaker was audible
 * while `cadence_ms` -- elapsed since the tone call confirmed -- says the
 * tone extension's own cadence should currently be silent, which
 * interop/harness/src/join.rs's own module documentation explains. Answers
 * whether a frame was mixed at all. */
static int join_mix_one(struct join_leg *tone, struct join_leg *echo, uint64_t cadence_ms,
                        uint64_t now, int *crossed)
{
    static uint8_t in[DATAGRAM];
    static uint8_t out_a[DATAGRAM];
    static uint8_t out_b[DATAGRAM];
    static char destination_a[SIPRAL_ADDRESS_BYTES];
    static char destination_b[SIPRAL_ADDRESS_BYTES];
    static int16_t mic[MAX_FRAME_SAMPLES];
    static int16_t local_out[MAX_FRAME_SAMPLES];
    sipral_media_info_t info;
    sipral_media_packet_t packet_a;
    sipral_media_packet_t packet_b;
    struct join_leg *legs[2];
    size_t frame;
    sipral_status_t status;
    int index;

    *crossed = 0;
    legs[0] = tone;
    legs[1] = echo;
    for (index = 0; index < 2; index++) {
        for (;;) {
            struct sockaddr_in from;
            socklen_t length = sizeof from;
            char from_text[SIPRAL_ADDRESS_BYTES];
            uint32_t arrival = 0;
            ssize_t got = recvfrom(legs[index]->rtp_fd, in, sizeof in, 0,
                                   (struct sockaddr *)&from, &length);
            if (got <= 0) {
                break;
            }
            if (address_text(&from, from_text, sizeof from_text) != 0) {
                continue;
            }
            (void)sipral_media_receive(legs[index]->media, in, (size_t)got, from_text,
                                       strlen(from_text), now, &arrival);
        }
    }

    memset(&info, 0, sizeof info);
    info.size = sizeof info;
    if (sipral_media_info(tone->media, &info) != SIPRAL_STATUS_OK) {
        return -1;
    }
    frame = info.frame_samples;
    if (frame > MAX_FRAME_SAMPLES) {
        frame = MAX_FRAME_SAMPLES;
    }
    memset(mic, 0, frame * sizeof mic[0]);
    memset(local_out, 0, frame * sizeof local_out[0]);

    memset(&packet_a, 0, sizeof packet_a);
    packet_a.size = sizeof packet_a;
    packet_a.data = out_a;
    packet_a.capacity = sizeof out_a;
    packet_a.destination = destination_a;
    packet_a.destination_capacity = sizeof destination_a;
    memset(&packet_b, 0, sizeof packet_b);
    packet_b.size = sizeof packet_b;
    packet_b.data = out_b;
    packet_b.capacity = sizeof out_b;
    packet_b.destination = destination_b;
    packet_b.destination_capacity = sizeof destination_b;

    status = sipral_media_mix(tone->media, echo->media, now, mic, frame, local_out, frame,
                              &packet_a, &packet_b);
    if (status != SIPRAL_STATUS_OK) {
        return -1;
    }
    if (packet_a.len > 0) {
        join_send(tone->rtp_fd, out_a, packet_a.len, destination_a);
    }
    if (packet_b.len > 0) {
        join_send(echo->rtp_fd, out_b, packet_b.len, destination_b);
    }

    if (!in_spurt(cadence_ms) && loudness(local_out, frame) >= AUDIBLE) {
        *crossed = 1;
    }
    return 0;
}

/* Register one account, place both calls, join them, and drive the mix long
 * enough to see one call's tone come back by way of the other --
 * interop/harness/src/join.rs's own `run`, in C. Prints its own result line
 * and answers 0 on success, the same shape `run_flow` answers for every
 * other flow.
 */
static int run_join(const char *server, const struct sockaddr_in *remote, const char *user,
                    const char *pass)
{
    sipral_handle_t stack = SIPRAL_HANDLE_NONE;
    sipral_handle_t account = SIPRAL_HANDLE_NONE;
    struct join_leg tone;
    struct join_leg echo;
    struct join_seen seen;
    sipral_stack_config_t config;
    sipral_account_config_t account_config;
    uint8_t signalling_seed[32];
    uint8_t media_seed[32];
    int sip_fd = -1;
    char routable[INET_ADDRSTRLEN];
    char sip_address[SIPRAL_ADDRESS_BYTES];
    char aor[128];
    char registrar[128];
    char contact[192];
    char registrar_address[SIPRAL_ADDRESS_BYTES];
    struct sockaddr_in sip_local;
    sipral_status_t status;
    uint64_t deadline;
    uint64_t joined_at_ms = 0;
    unsigned mixed_frames = 0;
    unsigned crossed_frames = 0;
    int outcome = -1;

    /* reset here, the same as `main`'s own loop does before every other
     * flow: `wrong`/`wrong_text` keep the first message and say nothing
     * about a second one, and a flow that starts without resetting this
     * would report whatever the flow before it failed with instead of its
     * own reason, or nothing at all if the flow before it passed clean */
    trouble[0] = '\0';

    tone.call = SIPRAL_HANDLE_NONE;
    tone.media = SIPRAL_HANDLE_NONE;
    tone.rtp_fd = -1;
    tone.confirmed_at_ms = 0;
    echo.call = SIPRAL_HANDLE_NONE;
    echo.media = SIPRAL_HANDLE_NONE;
    echo.rtp_fd = -1;
    echo.confirmed_at_ms = 0;
    memset(&seen, 0, sizeof seen);
    seen.marker = JOIN_MARKER;
    seen.tone_call = SIPRAL_HANDLE_NONE;
    seen.echo_call = SIPRAL_HANDLE_NONE;

    /* distinct from `seeds_for`'s own range (0 .. FLOW_COUNT - 1), so this
     * flow's own stack never mints the same branch as another flow's */
    seeds_for(90u, signalling_seed, media_seed);

    if (route_to(remote, routable, sizeof routable) != 0) {
        wrong_text("no route to the lab network");
        goto done;
    }
    sip_fd = bind_udp(&sip_local);
    if (sip_fd < 0) {
        wrong_text("cannot bind a socket");
        goto done;
    }
    (void)snprintf(sip_address, sizeof sip_address, "%s:%u", routable,
                  (unsigned)ntohs(sip_local.sin_port));

    memset(&config, 0, sizeof config);
    config.size = sizeof config;
    config.event_callback = join_on_event;
    config.event_user_data = &seen;
    config.transport = SIPRAL_TRANSPORT_UDP;
    config.bind_address = sip_address;
    config.bind_address_len = strlen(sip_address);
    config.entropy = signalling_seed;
    config.entropy_len = sizeof signalling_seed;
    config.media_seed = media_seed;
    config.media_seed_len = sizeof media_seed;
    config.codecs = "PCMU,PCMA";
    config.codecs_len = strlen("PCMU,PCMA");
    config.media_clock_unix_seconds = (uint64_t)time(NULL);
    status = sipral_stack_create(&config, &stack);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_create", status);
        goto done;
    }

    (void)snprintf(aor, sizeof aor, "sip:%s@%s", user, server);
    (void)snprintf(registrar, sizeof registrar, "sip:%s", server);
    (void)snprintf(contact, sizeof contact, "sip:%s@%s", user, sip_address);
    if (address_text(remote, registrar_address, sizeof registrar_address) != 0) {
        wrong_text("the registrar has no address");
        goto done;
    }
    memset(&account_config, 0, sizeof account_config);
    account_config.size = sizeof account_config;
    account_config.aor = aor;
    account_config.aor_len = strlen(aor);
    account_config.registrar = registrar;
    account_config.registrar_len = strlen(registrar);
    account_config.contact = contact;
    account_config.contact_len = strlen(contact);
    account_config.registrar_address = registrar_address;
    account_config.registrar_address_len = strlen(registrar_address);
    account_config.auth_user = user;
    account_config.auth_user_len = strlen(user);
    account_config.auth_password = pass;
    account_config.auth_password_len = strlen(pass);
    account_config.expires_seconds = 300u;
    status = sipral_account_add(stack, &account_config, &account);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_add", status);
        goto done;
    }

    status = sipral_account_register(stack, account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        goto done;
    }
    deadline = now_ms() + FLOW_PATIENCE_MS;
    for (;;) {
        uint64_t now = now_ms();
        join_pump_signalling(stack, sip_fd, sip_address, now);
        if (seen.registration == SIPRAL_REGISTRATION_STATE_REGISTERED
            || seen.registration == SIPRAL_REGISTRATION_STATE_FAILED) {
            break;
        }
        if (now >= deadline) {
            wrong_text("registration never finished");
            goto done;
        }
        sleep_ms(5);
    }
    if (seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        wrong_text("not registered, so there is nobody to place either call as");
        goto done;
    }

    if (join_place(stack, account, server, JOIN_TONE_EXTENSION, routable, &tone) != 0) {
        goto done;
    }
    seen.tone_call = tone.call;
    if (join_place(stack, account, server, JOIN_ECHO_EXTENSION, routable, &echo) != 0) {
        goto done;
    }
    seen.echo_call = echo.call;

    deadline = now_ms() + FLOW_PATIENCE_MS;
    for (;;) {
        uint64_t now = now_ms();
        join_pump_signalling(stack, sip_fd, sip_address, now);
        if (seen.tone_media_started && seen.echo_media_started) {
            break;
        }
        if (now >= deadline) {
            wrong_text("one of the two calls never got media on it");
            goto done;
        }
        sleep_ms(5);
    }
    /* near enough: Asterisk's own Playtones() started counting when the tone
     * call was answered, a moment before MEDIA_STARTED reached this end */
    tone.confirmed_at_ms = now_ms();

    status = sipral_call_media(stack, tone.call, &tone.media);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_media", status);
        goto done;
    }
    status = sipral_call_media(stack, echo.call, &echo.media);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_media", status);
        goto done;
    }
    status = sipral_call_join(stack, tone.call, echo.call);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_join", status);
        goto done;
    }
    joined_at_ms = now_ms();

    deadline = joined_at_ms + JOIN_DWELL_MS;
    while (now_ms() < deadline) {
        uint64_t now = now_ms();
        int crossed = 0;
        join_pump_signalling(stack, sip_fd, sip_address, now);
        if (join_mix_one(&tone, &echo, now - tone.confirmed_at_ms, now, &crossed) == 0) {
            mixed_frames++;
            if (crossed) {
                crossed_frames++;
            }
        }
        sleep_ms(20);
    }

    (void)sipral_call_leave(stack, tone.call);
    (void)sipral_call_hangup(stack, tone.call, now_ms());
    (void)sipral_call_hangup(stack, echo.call, now_ms());
    deadline = now_ms() + 5000u;
    while (now_ms() < deadline) {
        join_pump_signalling(stack, sip_fd, sip_address, now_ms());
        sleep_ms(5);
    }
    /* the binding goes back too, as every other flow's does: left in place it
     * names a port nobody listens on any more, and the next flow to register
     * the same account shares the account with it -- the lab's MESSAGE echo,
     * sent to every contact, then goes to this one */
    (void)sipral_account_unregister(stack, account, now_ms());
    deadline = now_ms() + 1000u;
    while (now_ms() < deadline) {
        join_pump_signalling(stack, sip_fd, sip_address, now_ms());
        sleep_ms(5);
    }

    if (mixed_frames == 0) {
        wrong_text("joined, but no frame was ever mixed");
        goto done;
    }
    if (crossed_frames < JOIN_CROSSED_THRESHOLD) {
        (void)snprintf(trouble, sizeof trouble,
                       "joined and mixed %u frame(s), but only %u were audible while the "
                       "tone extension's own cadence said it should be silent",
                       mixed_frames, crossed_frames);
        goto done;
    }
    outcome = 0;

done:
    if (outcome == 0) {
        printf("  pass  local conference   (%u frame(s) mixed, %u crossed)\n", mixed_frames,
               crossed_frames);
    } else {
        printf("  FAIL  local conference — %s\n",
               trouble[0] != '\0' ? trouble : "no reason was recorded");
    }
    if (stack != SIPRAL_HANDLE_NONE) {
        (void)sipral_stack_destroy(stack);
    }
    if (tone.rtp_fd >= 0) {
        (void)close(tone.rtp_fd);
    }
    if (echo.rtp_fd >= 0) {
        (void)close(echo.rtp_fd);
    }
    if (sip_fd >= 0) {
        (void)close(sip_fd);
    }
    return outcome;
}

/* The listener's own verdict line: printed once, after the call it answered
 * or placed has ended, in the shape scripts/lab.sh reads -- and returned as
 * the exit code, nonzero when nothing crossed. */
static int listener_done(struct endpoint *end)
{
    printf("ended packets_sent=%u packets_received=%u audible=%u refused=%u\n", end->sent,
           end->received, end->audible, end->refused);
    (void)fflush(stdout);
    return end->sent > 0u && end->received > 0u ? 0 : 1;
}

/* `harness-c listen <server> [port]`: the stack under test as the one that is
 * called or asked, rather than the one that calls.
 *
 * Its signalling socket is on 5060 at the address the route to `server`
 * picks, and its one account is the lab's own at `server`, never registered:
 * nothing needs to reach it through the registrar, and a REFER that asks it
 * to call goes through `server` as every call the account places does.
 *
 *   SIPRAL_ICE=lite      the stack's calls are ICE-lite (`SIPRAL_ICE_LITE`)
 *   SIPRAL_REFERRALS=on  a REFER from outside any dialog reaches this program
 *                        (`sipral_stack_config_t::referrals`); off otherwise,
 *                        which is the default, and the stack refuses it 403
 *   SIPRAL_LISTEN_MS     how long to wait for either, 60 seconds unless set
 *
 * The first call that arrives is answered with this end's media and echoed
 * back frame for frame, until the far end hangs up. The first referral is
 * taken with `sipral_call_accept_transfer`, which places the call it names
 * with this end's media, and the tone is played into it for `DWELL_MS` before
 * this end hangs up. Every step prints a line scripts/lab.sh reads. */
/* -- STIR/SHAKEN between two stacks of this library ----------------------- */

/* 8.10: the numbers the two ends are, as the test certificate scripts/lab.sh's
 * `security` step makes covers the first (interop/stir/run.sh). */
#define STIR_CALLER "12155551212"
#define STIR_CALLED "12125551213"

/* How long one STIR call is given to be verified, answered and heard. */
#define STIR_PATIENCE_MS 15000u

/* Everything a file holds, up to `room` bytes; zero on success. */
static int slurp(const char *path, uint8_t *out, size_t room, size_t *len)
{
    FILE *file;
    if (path == NULL) {
        return -1;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    *len = fread(out, 1, room, file);
    (void)fclose(file);
    return *len == 0 || *len == room ? -1 : 0;
}

/* Fetch the certificate a verification asked for, the way an application
 * does it: over HTTPS, from the URL the PASSporT named, trusting what curl is
 * told to (interop/stir/run.sh sets CURL_CA_BUNDLE). Only a URL made of
 * what a lab URL is made of is fetched, since it goes on a command line. */
static int fetch(const char *url, uint8_t *out, size_t room, size_t *len)
{
    char command[384];
    FILE *pipe;
    const char *at;
    for (at = url; *at != '\0'; at++) {
        if (!isalnum((unsigned char)*at) && strchr(":/._-", *at) == NULL) {
            return -1;
        }
    }
    (void)snprintf(command, sizeof command, "curl -sf --max-time 3 '%s'", url);
    pipe = popen(command, "r");
    if (pipe == NULL) {
        return -1;
    }
    *len = fread(out, 1, room, pipe);
    return pclose(pipe) == 0 && *len > 0 && *len < room ? 0 : -1;
}

/* A socket that does not wait: a signalling connection is read on every
 * turn of the loop, whether or not anything arrived. */
static int unblocked(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* The TCP connection a signed call goes out on, and comes in on: the callee
 * listens on the address its UDP socket has, the caller connects to it, and
 * each binds its end as STIR_TCP_TRANSPORT -- what an application does when
 * `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` says a request will not fit a
 * datagram, done before the request rather than after, since a signed
 * INVITE never does. */
static int stir_connect(struct endpoint *caller, struct endpoint *callee)
{
    struct sockaddr_in at;
    struct sockaddr_in local;
    socklen_t length = sizeof local;
    char caller_local[SIPRAL_ADDRESS_BYTES];
    char callee_local[SIPRAL_ADDRESS_BYTES];
    int listener;
    int one = 1;
    sipral_status_t status;
    if (address_of(callee->sip_address, &at) != 0) {
        wrong_text("the callee has no address");
        return -1;
    }
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0
        || setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0
        || bind(listener, (const struct sockaddr *)&at, sizeof at) != 0
        || listen(listener, 1) != 0) {
        wrong_text("the callee cannot listen on TCP");
        if (listener >= 0) {
            (void)close(listener);
        }
        return -1;
    }
    caller->sip_tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (caller->sip_tcp_fd < 0
        || connect(caller->sip_tcp_fd, (const struct sockaddr *)&at, sizeof at) != 0
        || getsockname(caller->sip_tcp_fd, (struct sockaddr *)&local, &length) != 0
        || address_text(&local, caller_local, sizeof caller_local) != 0) {
        wrong_text("the caller cannot connect on TCP");
        (void)close(listener);
        return -1;
    }
    callee->sip_tcp_fd = accept(listener, NULL, NULL);
    (void)close(listener);
    if (callee->sip_tcp_fd < 0 || unblocked(callee->sip_tcp_fd) != 0
        || unblocked(caller->sip_tcp_fd) != 0) {
        wrong_text("the callee never took the TCP connection");
        return -1;
    }
    (void)snprintf(callee_local, sizeof callee_local, "%s", callee->sip_address);
    status = sipral_stack_transport_bind(caller->stack, STIR_TCP_TRANSPORT,
                                         SIPRAL_TRANSPORT_TCP, caller_local,
                                         strlen(caller_local), callee->sip_address,
                                         strlen(callee->sip_address), now_ms(), NULL);
    if (status == SIPRAL_STATUS_OK) {
        status = sipral_stack_transport_bind(callee->stack, STIR_TCP_TRANSPORT,
                                             SIPRAL_TRANSPORT_TCP, callee_local,
                                             strlen(callee_local), caller_local,
                                             strlen(caller_local), now_ms(), NULL);
    }
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_transport_bind", status);
        return -1;
    }
    return 0;
}

/* Place the call at STIR_CALLED, on the TCP connection above. */
static int stir_place(struct endpoint *caller, const struct endpoint *callee)
{
    sipral_call_config_t call;
    char target[192];
    sipral_status_t status;
    (void)snprintf(target, sizeof target, "sip:%s@%s", STIR_CALLED, callee->sip_address);
    memset(&call, 0, sizeof call);
    call.size = sizeof call;
    call.target = target;
    call.target_len = strlen(target);
    call.media_address = caller->rtp_address;
    call.media_address_len = strlen(caller->rtp_address);
    call.destination = callee->sip_address;
    call.destination_len = strlen(callee->sip_address);
    call.transport = STIR_TCP_TRANSPORT;
    status = sipral_call_place(caller->stack, caller->account, &call, &caller->call, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_call_place", status);
        return -1;
    }
    return 0;
}

/* One call from a signing stack to a verifying one, each on its own
 * sockets in this process: the caller signs as STIR_CALLER with the key at
 * `key_path` whose chain is at `url` (both NULL for a caller that signs
 * nothing), the callee verifies against the anchor at SIPRAL_STIR_ANCHOR
 * under `verification`, fetches the certificate when asked, and answers
 * whatever it is told of. `refused` is whether the callee is expected to
 * refuse the call rather than ring. */
static int stir_call(const char *label, const char *key_path, const char *url,
                     uint32_t verification, int refused, uint32_t outcome, uint32_t code)
{
    static uint8_t key[8192];
    static uint8_t anchor[65536];
    static uint8_t chain[65536];
    size_t key_len = 0;
    size_t anchor_len = 0;
    size_t chain_len = 0;
    struct sockaddr_in nowhere;
    struct sockaddr_in callee_at;
    struct endpoint callee;
    struct endpoint caller;
    sipral_stir_config_t stir;
    sipral_status_t status;
    uint64_t deadline;
    int fetched = 0;
    int ok = 0;

    trouble[0] = '\0';
    if (slurp(getenv("SIPRAL_STIR_ANCHOR"), anchor, sizeof anchor, &anchor_len) != 0) {
        printf("  FAIL  %s — SIPRAL_STIR_ANCHOR names no readable certificate\n", label);
        return -1;
    }
    if (key_path != NULL && slurp(key_path, key, sizeof key, &key_len) != 0) {
        printf("  FAIL  %s — no readable key at %s\n", label, key_path);
        return -1;
    }
    (void)address_of("127.0.0.1:9", &nowhere);

    calling_a_peer = 1;
    stir_key_for_this_flow = NULL;
    stir_url_for_this_flow = NULL;
    stir_verification_for_this_flow = verification;
    if (open_endpoint(&callee, 60u, "127.0.0.1", &nowhere, STIR_CALLED, "") != 0) {
        printf("  FAIL  %s — the callee: %s\n", label, trouble);
        return -1;
    }
    memset(&stir, 0, sizeof stir);
    stir.size = sizeof stir;
    stir.anchors = anchor;
    stir.anchors_len = anchor_len;
    stir.unix_seconds = (uint64_t)time(NULL);
    status = sipral_stack_stir(callee.stack, &stir, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        printf("  FAIL  %s — sipral_stack_stir: %s\n", label, sipral_status_name(status));
        close_endpoint(&callee);
        return -1;
    }

    (void)address_of(callee.sip_address, &callee_at);
    stir_verification_for_this_flow = 0u;
    if (key_path != NULL) {
        stir_key_for_this_flow = key;
        stir_key_len_for_this_flow = key_len;
        stir_url_for_this_flow = url;
    }
    if (open_endpoint(&caller, 61u, "127.0.0.1", &callee_at, "+" STIR_CALLER, "") != 0) {
        printf("  FAIL  %s — the caller: %s\n", label, trouble);
        close_endpoint(&callee);
        return -1;
    }
    stir_key_for_this_flow = NULL;
    stir_url_for_this_flow = NULL;

    if (stir_connect(&caller, &callee) != 0 || stir_place(&caller, &callee) != 0) {
        printf("  FAIL  %s — %s\n", label, trouble);
        close_endpoint(&caller);
        close_endpoint(&callee);
        return -1;
    }

    deadline = now_ms() + STIR_PATIENCE_MS;
    while (now_ms() < deadline) {
        uint64_t now = now_ms();
        pump(&caller, now);
        pump(&callee, now);
        if (callee.seen.certificate_wanted && !fetched) {
            fetched = 1;
            if (fetch(callee.seen.certificate_url, chain, sizeof chain, &chain_len) != 0) {
                chain_len = 0;
            }
            status = sipral_call_stir_certificate(callee.stack, callee.seen.verifying_call,
                                                  chain_len == 0 ? NULL : chain, chain_len,
                                                  now_ms());
            if (status != SIPRAL_STATUS_OK) {
                wrong("sipral_call_stir_certificate", status);
                break;
            }
        }
        if (callee.call == SIPRAL_HANDLE_NONE && callee.seen.incoming != SIPRAL_HANDLE_NONE) {
            callee.call = callee.seen.incoming;
            callee.echoing = 1;
            status = sipral_call_answer_media(callee.stack, callee.call, callee.rtp_address,
                                              strlen(callee.rtp_address), now_ms());
            if (status != SIPRAL_STATUS_OK) {
                wrong("sipral_call_answer_media", status);
                break;
            }
        }
        if (callee.call != SIPRAL_HANDLE_NONE && callee.seen.confirmed
            && callee.media == SIPRAL_HANDLE_NONE && open_media(&callee, callee.call) != 0) {
            break;
        }
        if (caller.seen.confirmed && caller.media == SIPRAL_HANDLE_NONE
            && open_media(&caller, caller.call) != 0) {
            break;
        }
        if (caller.seen.ended || (caller.media != SIPRAL_HANDLE_NONE && caller.audible >= 10u)) {
            break;
        }
        sleep_ms(5);
    }

    if (trouble[0] != '\0') {
        printf("  FAIL  %s — %s\n", label, trouble);
    } else if (!callee.seen.verified) {
        printf("  FAIL  %s — no verdict was reached\n", label);
    } else if (callee.seen.verification_outcome != outcome
               || callee.seen.verification_code != code
               || (callee.seen.verification_refused != 0) != refused) {
        printf("  FAIL  %s — the verdict was outcome %u, failure %u, response %u, refused %u\n",
               label, (unsigned)callee.seen.verification_outcome,
               (unsigned)callee.seen.verification_failure,
               (unsigned)callee.seen.verification_code,
               (unsigned)callee.seen.verification_refused);
    } else if (refused && (caller.seen.confirmed || callee.seen.incoming != SIPRAL_HANDLE_NONE)) {
        printf("  FAIL  %s — a call the callee refused rang all the same\n", label);
    } else if (refused && !caller.seen.ended) {
        printf("  FAIL  %s — the caller never heard the refusal\n", label);
    } else if (!refused
               && (callee.seen.incoming_verification != outcome || caller.audible == 0u)) {
        printf("  FAIL  %s — the call rang carrying verdict %u, and %u audible frames came back\n",
               label, (unsigned)callee.seen.incoming_verification, caller.audible);
    } else if (outcome == SIPRAL_VERIFICATION_OUTCOME_VALID
               && (callee.seen.verification_attestation != SIPRAL_ATTESTATION_A
                   || strcmp(callee.seen.verified_orig, STIR_CALLER) != 0)) {
        printf("  FAIL  %s — verified attestation %u for %s\n", label,
               (unsigned)callee.seen.verification_attestation, callee.seen.verified_orig);
    } else {
        ok = 1;
        if (refused) {
            printf("  pass  %s   (refused %u by the verifying end, the caller hung up on)\n", label,
                   (unsigned)callee.seen.verification_code);
        } else {
            printf("  pass  %s   (verdict %u, %u sent, %u back, %u audible)\n", label,
                   (unsigned)callee.seen.verification_outcome, caller.sent, caller.received,
                   caller.audible);
        }
    }
    if (caller.call != SIPRAL_HANDLE_NONE && !caller.seen.ended) {
        (void)sipral_call_hangup(caller.stack, caller.call, now_ms());
        deadline = now_ms() + 3000u;
        while (now_ms() < deadline && !caller.seen.ended) {
            pump(&caller, now_ms());
            pump(&callee, now_ms());
            sleep_ms(5);
        }
    }
    close_endpoint(&caller);
    close_endpoint(&callee);
    calling_a_peer = 0;
    stir_verification_for_this_flow = 0u;
    return ok ? 0 : -1;
}

/* `harness-c stir`: three calls between a signing stack and a verifying one
 * -- a signed call verified and carried, an unsigned one refused 428 by a
 * strict account, and one signed by a certificate nobody trusts refused 437
 * -- the certificates made for the run by scripts/lab.sh's `security` step
 * (interop/stir/run.sh) and served over HTTPS beside this process. */
static int run_stir(void)
{
    const char *key = getenv("SIPRAL_STIR_KEY");
    const char *url = getenv("SIPRAL_STIR_URL");
    const char *rogue_key = getenv("SIPRAL_STIR_ROGUE_KEY");
    const char *rogue_url = getenv("SIPRAL_STIR_ROGUE_URL");
    int failed = 0;
    if (key == NULL || url == NULL || rogue_key == NULL || rogue_url == NULL) {
        printf("SIPRAL_STIR_KEY, _URL, _ROGUE_KEY and _ROGUE_URL are all needed\n");
        return 1;
    }
    if (stir_call("a signed call, verified and carried", key, url,
                  (uint32_t)SIPRAL_STIR_VERIFICATION_REPORT, 0,
                  (uint32_t)SIPRAL_VERIFICATION_OUTCOME_VALID, 0u)
        != 0) {
        failed++;
    }
    if (stir_call("an unsigned call, refused by a strict account", NULL, NULL,
                  (uint32_t)SIPRAL_STIR_VERIFICATION_STRICT, 1,
                  (uint32_t)SIPRAL_VERIFICATION_OUTCOME_ABSENT, 428u)
        != 0) {
        failed++;
    }
    if (stir_call("a call signed by a certificate nobody trusts, refused", rogue_key, rogue_url,
                  (uint32_t)SIPRAL_STIR_VERIFICATION_STRICT, 1,
                  (uint32_t)SIPRAL_VERIFICATION_OUTCOME_INVALID, 437u)
        != 0) {
        failed++;
    }
    if (failed == 0) {
        printf("every STIR call passed\n");
        return 0;
    }
    printf("%d STIR call(s) failed\n", failed);
    return 1;
}

static int run_listen(const char *server, uint16_t port, const char *user, const char *pass)
{
    struct sockaddr_in remote;
    struct endpoint end;
    const char *ice = getenv("SIPRAL_ICE");
    const char *referrals = getenv("SIPRAL_REFERRALS");
    const char *patience = getenv("SIPRAL_LISTEN_MS");
    uint64_t deadline;
    uint64_t hang_up_at = 0;
    int placed = 0;
    int told_path = 0;

    if (resolve(server, port, &remote) != 0) {
        printf("cannot resolve %s:%u\n", server, (unsigned)port);
        return 1;
    }
    listening = 1;
    ice_for_this_flow = ice != NULL && strcmp(ice, "lite") == 0 ? SIPRAL_ICE_LITE : 0u;
    referrals_for_this_flow = referrals != NULL && strcmp(referrals, "on") == 0
                                  ? SIPRAL_TOGGLE_ON
                                  : SIPRAL_TOGGLE_OFF;
    trouble[0] = '\0';
    if (open_endpoint(&end, 99u, server, &remote, user, pass) != 0) {
        printf("cannot listen: %s\n", trouble);
        return 1;
    }
    printf("waiting for a call or a referral at %s (ice %s, referrals %s)\n", end.sip_address,
           ice_for_this_flow == SIPRAL_ICE_LITE ? "lite" : "off",
           referrals_for_this_flow == SIPRAL_TOGGLE_ON ? "on" : "off");
    (void)fflush(stdout);

    deadline = now_ms() + (patience != NULL ? (uint64_t)strtoul(patience, NULL, 10) : 60000u);
    for (;;) {
        uint64_t now = now_ms();
        sipral_status_t status;
        pump(&end, now);
        if (end.call == SIPRAL_HANDLE_NONE && end.seen.incoming != SIPRAL_HANDLE_NONE) {
            end.call = end.seen.incoming;
            end.echoing = 1;
            status = sipral_call_answer_media(end.stack, end.call, end.rtp_address,
                                              strlen(end.rtp_address), now);
            printf("answered: %s\n", sipral_status_name(status));
            (void)fflush(stdout);
            if (status != SIPRAL_STATUS_OK) {
                break;
            }
        }
        if (end.call == SIPRAL_HANDLE_NONE && end.seen.referral != SIPRAL_HANDLE_NONE) {
            sipral_call_config_t config;
            memset(&config, 0, sizeof config);
            config.size = sizeof config;
            config.media_address = end.rtp_address;
            config.media_address_len = strlen(end.rtp_address);
            printf("referral asked: %s\n", end.seen.referral_target);
            status = sipral_call_accept_transfer(end.stack, end.seen.referral, &config,
                                                 &end.call, now);
            printf("referral taken: %s\n", sipral_status_name(status));
            (void)fflush(stdout);
            if (status != SIPRAL_STATUS_OK) {
                break;
            }
            placed = 1;
        }
        if (end.seen.referral_lapsed != 0u) {
            printf("referral lapsed: %u\n", (unsigned)end.seen.referral_lapsed);
            (void)fflush(stdout);
            break;
        }
        if (end.call != SIPRAL_HANDLE_NONE && end.seen.confirmed
            && end.media == SIPRAL_HANDLE_NONE) {
            if (open_media(&end, end.call) != 0) {
                printf("no media: %s\n", trouble);
                break;
            }
            printf("confirmed\n");
            (void)fflush(stdout);
            if (placed) {
                hang_up_at = now + DWELL_MS;
            }
        }
        if (end.seen.path_chosen && !told_path) {
            told_path = 1;
            printf("path chosen\n");
            (void)fflush(stdout);
        }
        if (hang_up_at != 0u && now >= hang_up_at) {
            hang_up_at = 0;
            (void)sipral_call_hangup(end.stack, end.call, now);
        }
        if (end.seen.ended) {
            int verdict = listener_done(&end);
            /* the BYE this end sent, or the 200 to the far end's, and the
             * RTCP goodbye: a moment for them to leave */
            (void)wait_until(&end, NULL, 300u);
            close_endpoint(&end);
            return verdict;
        }
        if (now >= deadline) {
            printf("nothing arrived in time\n");
            break;
        }
        sleep_ms(5);
    }
    (void)fflush(stdout);
    close_endpoint(&end);
    return 1;
}

/* -- `harness-c push`: a phone asleep, woken by a push -------------------- */

/* `harness-c push <gateway> [port]`: the device half of RFC 8599 against the
 * lab's push gateway (interop/push-gateway) in front of Asterisk, the way a
 * phone lives it. Subscribed to the lab's notification service, which hands
 * out a token as APNs or FCM would, it registers through the gateway with
 * `pn-provider`, `pn-prid` and `pn-param`, and has to be told `+sip.pns` back
 * (`sipral_account_push_echo`). Then it goes to sleep the way an application
 * the system suspends and later ends does: the registration written down with
 * `sipral_account_freeze`, the stack destroyed and both sockets closed, only
 * the notification service's channel left open. It says "asleep" and waits;
 * scripts/lab.sh then has Asterisk call or message the account.
 *
 * Woken, it starts from cold on sockets of its own -- `sipral_stack_cold_start`,
 * `sipral_account_thaw` -- and announces what the push named, which sends the
 * refresh the gateway is waiting for before it lets the held request go
 * (§5.6.2). SIPRAL_PUSH_CASE says what is proved:
 *
 *   call      announced with the INVITE's Call-ID from the push and a caller
 *             the INVITE does not name, so only the Call-ID can match it
 *             (`sipral_account_announce_call`); the INVITE has to arrive as
 *             the announced call, reported before the call itself, and is
 *             answered: the tone goes to Asterisk's echo and comes back, and
 *             Asterisk's BYE ends it
 *   fallback  the same with no Call-ID and the caller the push named
 *             (`sipral_account_announce`), matched by the caller
 *   shared    the `call` case announced on the stack rather than the
 *             account (`sipral_stack_announce`), as for accounts sharing one
 *             token, with the address of record the push's `to` names
 *   message   on FCM's terms, which carry a MESSAGE wake-up and APNs' do
 *             not: woken for a MESSAGE, the binding refreshed with nothing
 *             announced, and the MESSAGE has to arrive
 *   lost      the service accepts the push and loses it: nothing may wake
 *             this end; the gateway's 480 is scripts/lab.sh's to read
 *   late      woken, but refreshing only after the gateway's bucket timer
 *             (SIPRAL_PUSH_LATE_MS): the announcement has to run out as
 *             `SIPRAL_EVENT_KIND_ANNOUNCED_CALL_MISSING` and no call arrive
 *
 * SIPRAL_PNS names the notification service, `host:port`. Every line it
 * prints starts `  push`; a failure is `push: <why>`. */

#define PUSH_PATIENCE_MS 60000u
#define PUSH_LOST_WAIT_MS 15000u
#define PUSH_LATE_MS 12000u
#define PUSH_SNAPSHOT 512u

/* The lab's own parameters: a Team ID and a VoIP topic for APNs (RFC 8599
 * §10), a project ID for FCM (§11). Nothing outside the lab knows them. */
#define PUSH_APNS_PARAM "ABCDE12345.org.sipral.lab.voip"
#define PUSH_FCM_PARAM "sipral-lab"

/* A caller no INVITE in the lab names, for the case that proves the Call-ID
 * alone does the matching. */
#define PUSH_DECOY_CALLER "sip:someone-else@sipral.invalid"

static int push_says(const char *why)
{
    printf("push: %s\n", why);
    (void)fflush(stdout);
    return 1;
}

/* One datagram from the notification service, within `patience_ms`, into
 * `out`, NUL-terminated. Answers whether one came. */
static int push_read(int fd, unsigned patience_ms, char *out, size_t room)
{
    uint64_t deadline = now_ms() + patience_ms;
    while (now_ms() < deadline) {
        ssize_t got = recv(fd, out, room - 1u, 0);
        if (got > 0) {
            out[got] = '\0';
            return 1;
        }
        sleep_ms(20);
    }
    return 0;
}

/* A token from the lab's notification service: SUBSCRIBE, and its answer. */
static int push_subscribe(int fd, const struct sockaddr_in *service, int lose, char *token,
                          size_t room)
{
    char answer[256];
    const char *ask = lose ? "SUBSCRIBE lose" : "SUBSCRIBE deliver";
    unsigned tries;
    for (tries = 0; tries < 5u; tries++) {
        (void)sendto(fd, ask, strlen(ask), 0, (const struct sockaddr *)service, sizeof *service);
        if (push_read(fd, 1000u, answer, sizeof answer)
            && strncmp(answer, "TOKEN ", 6) == 0) {
            keep(token, room, answer + 6, strlen(answer + 6));
            return 0;
        }
    }
    return -1;
}

/* A string member of a flat JSON object the gateway wrote, unescaped, into
 * `out`; an empty string when it is not there. */
static void push_field(const char *payload, const char *name, char *out, size_t room)
{
    char key[64];
    const char *at;
    size_t used = 0;
    out[0] = '\0';
    (void)snprintf(key, sizeof key, "\"%s\":\"", name);
    at = strstr(payload, key);
    if (at == NULL) {
        return;
    }
    at += strlen(key);
    while (*at != '\0' && *at != '"' && used + 1u < room) {
        if (*at == '\\' && at[1] != '\0') {
            at++;
        }
        out[used++] = *at++;
    }
    out[used] = '\0';
}

static int message_or_nothing(const struct endpoint *end)
{
    return end->seen.message_received;
}

static int called_or_missed(const struct endpoint *end)
{
    return end->seen.incoming != SIPRAL_HANDLE_NONE || end->seen.announce_missing;
}

static int run_push(const char *gateway, uint16_t port, const char *user, const char *pass)
{
    const char *which = getenv("SIPRAL_PUSH_CASE");
    const char *pns_text = getenv("SIPRAL_PNS");
    const char *late_text = getenv("SIPRAL_PUSH_LATE_MS");
    unsigned late_ms = late_text != NULL ? (unsigned)strtoul(late_text, NULL, 10) : PUSH_LATE_MS;
    struct sockaddr_in remote;
    struct sockaddr_in service;
    struct endpoint end;
    char pns_host[128];
    char token[96];
    char payload[1024];
    char kind[32];
    char caller[256];
    char call_id[256];
    char to[256];
    uint8_t snapshot[PUSH_SNAPSHOT];
    size_t snapshot_len = 0;
    uint64_t asleep_at;
    sipral_push_echo_t echo;
    sipral_status_t status;
    const char *colon;
    int fd;
    int lost;
    int message;
    int late;

    if (which == NULL || which[0] == '\0') {
        which = "call";
    }
    lost = strcmp(which, "lost") == 0;
    message = strcmp(which, "message") == 0;
    late = strcmp(which, "late") == 0;
    if (!lost && !message && !late && strcmp(which, "call") != 0
        && strcmp(which, "fallback") != 0 && strcmp(which, "shared") != 0) {
        return push_says("SIPRAL_PUSH_CASE is call, fallback, shared, message, lost or late");
    }
    if (pns_text == NULL || (colon = strrchr(pns_text, ':')) == NULL
        || (size_t)(colon - pns_text) >= sizeof pns_host) {
        return push_says("SIPRAL_PNS has to name the notification service as host:port");
    }
    memcpy(pns_host, pns_text, (size_t)(colon - pns_text));
    pns_host[colon - pns_text] = '\0';
    if (resolve(gateway, port, &remote) != 0
        || resolve(pns_host, (uint16_t)atoi(colon + 1), &service) != 0) {
        return push_says("cannot resolve the gateway or the notification service");
    }
    printf("  push  case %s, through the gateway at %s:%u\n", which, gateway, (unsigned)port);

    /* the notification service's channel, which the system keeps open while
     * the application sleeps */
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return push_says("no socket for the notification service");
    }
    (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    if (push_subscribe(fd, &service, lost, token, sizeof token) != 0) {
        (void)close(fd);
        return push_says("the notification service handed out no token");
    }
    printf("  push  token %.8s... from the notification service%s\n", token,
           lost ? ", which will lose every push for it" : "");

    push_provider_for_this_flow = message ? "fcm" : "apns";
    push_prid_for_this_flow = token;
    push_param_for_this_flow = message ? PUSH_FCM_PARAM : PUSH_APNS_PARAM;
    trouble[0] = '\0';
    if (open_endpoint(&end, 97u, "asterisk", &remote, user, pass) != 0) {
        (void)close(fd);
        return push_says(trouble);
    }
    status = sipral_account_register(end.stack, end.account, now_ms());
    if (status != SIPRAL_STATUS_OK || !wait_until(&end, registered, FLOW_PATIENCE_MS)
        || end.seen.registration != SIPRAL_REGISTRATION_STATE_REGISTERED) {
        close_endpoint(&end);
        (void)close(fd);
        return push_says("never registered through the gateway");
    }
    memset(&echo, 0, sizeof echo);
    echo.size = sizeof echo;
    status = sipral_account_push_echo(end.stack, end.account, &echo);
    if (status != SIPRAL_STATUS_OK || !echo.accepted) {
        close_endpoint(&end);
        (void)close(fd);
        return push_says("the 2xx did not promise pushes: no +sip.pns for the service asked for");
    }
    printf("  push  registered at %s as %s, and the 2xx said +sip.pns=\"%s\"\n",
           end.sip_address, user, push_provider_for_this_flow);

    status = sipral_account_freeze(end.stack, end.account, snapshot, sizeof snapshot,
                                   &snapshot_len, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        close_endpoint(&end);
        (void)close(fd);
        return push_says("the registration could not be written down");
    }
    /* suspended, and then ended: nothing of the stack outlives this */
    close_endpoint(&end);
    asleep_at = now_ms();
    printf("  push  asleep: registration frozen in %u bytes, stack destroyed, sockets closed\n",
           (unsigned)snapshot_len);
    (void)fflush(stdout);

    if (lost) {
        int woken = push_read(fd, PUSH_LOST_WAIT_MS, payload, sizeof payload);
        (void)close(fd);
        if (woken) {
            return push_says("a push arrived that the service was told to lose");
        }
        printf("  push  nothing woke this end in %u s: the push was lost\n",
               PUSH_LOST_WAIT_MS / 1000u);
        return 0;
    }
    if (!push_read(fd, PUSH_PATIENCE_MS, payload, sizeof payload)
        || strncmp(payload, "WAKE\n", 5) != 0) {
        (void)close(fd);
        return push_says("no push arrived");
    }
    (void)close(fd);
    push_field(payload + 5, "kind", kind, sizeof kind);
    push_field(payload + 5, "caller", caller, sizeof caller);
    push_field(payload + 5, "call-id", call_id, sizeof call_id);
    push_field(payload + 5, "to", to, sizeof to);
    printf("  push  woken %u ms after falling asleep: %s\n",
           (unsigned)(now_ms() - asleep_at), payload + 5);
    if (late) {
        printf("  push  refreshing only %u ms after the push\n", late_ms);
        (void)fflush(stdout);
        sleep_ms(late_ms);
    }

    /* from cold, on sockets of its own */
    trouble[0] = '\0';
    if (open_endpoint(&end, 98u, "asterisk", &remote, user, pass) != 0) {
        return push_says(trouble);
    }
    (void)sipral_stack_cold_start(end.stack, now_ms());
    status = sipral_account_thaw(end.stack, end.account, snapshot, snapshot_len,
                                 now_ms() - asleep_at, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        close_endpoint(&end);
        return push_says("the frozen registration was refused");
    }
    printf("  push  awake at %s, the registration thawed\n", end.sip_address);

    if (message) {
        if (strcmp(kind, "message") != 0) {
            close_endpoint(&end);
            return push_says("the push was not a MESSAGE's");
        }
        status = sipral_account_refresh_binding(end.stack, end.account, now_ms());
        if (status != SIPRAL_STATUS_OK || !wait_until(&end, message_or_nothing, FLOW_PATIENCE_MS)) {
            finish(&end);
            close_endpoint(&end);
            return push_says("the held MESSAGE never arrived after the refresh");
        }
        printf("  push  the held MESSAGE arrived once the refresh was accepted\n");
        finish(&end);
        close_endpoint(&end);
        return 0;
    }

    {
        sipral_handle_t announcement = SIPRAL_HANDLE_NONE;
        sipral_handle_t arrived = SIPRAL_HANDLE_NONE;
        int by_call_id = strcmp(which, "fallback") != 0;
        int shared = strcmp(which, "shared") == 0;
        const char *announced_caller = strcmp(which, "fallback") != 0 ? PUSH_DECOY_CALLER : caller;
        uint32_t has_ready = 0;
        uint64_t ready_ms = 0;
        if (strcmp(kind, "call") != 0 || caller[0] == '\0' || (by_call_id && call_id[0] == '\0')
            || (shared && to[0] == '\0')) {
            close_endpoint(&end);
            return push_says("the push named no call: kind, caller, call-id and to are wanted");
        }
        if (shared) {
            status = sipral_stack_announce(end.stack, to, strlen(to), announced_caller,
                                           strlen(announced_caller), call_id, strlen(call_id),
                                           &announcement, &arrived, now_ms());
        } else {
            status = sipral_account_announce_call(end.stack, end.account, announced_caller,
                                                  strlen(announced_caller),
                                                  by_call_id ? call_id : NULL,
                                                  by_call_id ? strlen(call_id) : 0u,
                                                  &announcement, &arrived, now_ms());
        }
        if (status != SIPRAL_STATUS_OK || announcement == SIPRAL_HANDLE_NONE) {
            close_endpoint(&end);
            return push_says("the call could not be announced");
        }
        if (shared) {
            printf("  push  announced on the stack for %s, by Call-ID %s, as %s\n", to, call_id,
                   announced_caller);
        } else if (by_call_id) {
            printf("  push  announced by Call-ID %s, as %s\n", call_id, announced_caller);
        } else {
            printf("  push  announced by caller alone, as %s\n", announced_caller);
        }
        (void)fflush(stdout);
        if (!wait_until(&end, called_or_missed, 30000u)) {
            close_endpoint(&end);
            return push_says("neither a call nor the announcement's end came");
        }
        if (late) {
            if (!end.seen.announce_missing || end.seen.incoming != SIPRAL_HANDLE_NONE) {
                finish(&end);
                close_endpoint(&end);
                return push_says("a call came after the gateway had given up on this end");
            }
            printf("  push  no INVITE followed: the announcement was reported missing after %u ms\n",
                   (unsigned)end.seen.announce_waited_ms);
            finish(&end);
            close_endpoint(&end);
            return 0;
        }
        if (end.seen.incoming == SIPRAL_HANDLE_NONE || end.seen.announced != announcement
            || end.seen.announced_at == 0 || end.seen.announced_at > end.seen.incoming_at) {
            finish(&end);
            close_endpoint(&end);
            return push_says("the INVITE that came was not reported as the announced call first");
        }
        printf("  push  the held INVITE arrived as the announced call, named before it was reported\n");
        if (sipral_account_time_to_ready(end.stack, end.account, &has_ready, &ready_ms)
                == SIPRAL_STATUS_OK
            && has_ready) {
            printf("  push  reachable %u ms after the cold start\n", (unsigned)ready_ms);
        }
        end.call = end.seen.incoming;
        status = sipral_call_answer_media(end.stack, end.call, end.rtp_address,
                                          strlen(end.rtp_address), now_ms());
        if (status != SIPRAL_STATUS_OK || !wait_until(&end, answered, FLOW_PATIENCE_MS)
            || end.seen.ended || open_media(&end, end.call) != 0) {
            finish(&end);
            close_endpoint(&end);
            return push_says("the call was not confirmed");
        }
        if (!wait_until(&end, hung_up, CALLED_ENDS_MS)
            || end.seen.end_reason != SIPRAL_CALL_END_REASON_REMOTE_HANGUP) {
            finish(&end);
            close_endpoint(&end);
            return push_says("the far end's BYE never arrived");
        }
        if (end.audible == 0) {
            finish(&end);
            close_endpoint(&end);
            return push_says("nothing audible came back");
        }
        printf("  push  answered, and Asterisk hung up: %u sent, %u back, %u audible\n", end.sent,
               end.received, end.audible);
        finish(&end);
        close_endpoint(&end);
    }
    return 0;
}

/* -- `harness-c robust`: the field failures that need a real network ------ */

/* `harness-c robust <peer> [port]`: the stack against a peer that only
 * listens (interop/robust/listener.py, which prints what reached it), over a
 * link scripts/lab.sh's own `robust` step has made bad. Three things, each
 * a failure softphones meet in the field and each needing a real network to
 * show:
 *
 *   fragments  the link drops IP fragments, as a good many NATs and
 *              firewalls do. Two control datagrams show it does -- 200
 *              bytes that arrive, 1 600 that do not -- and then INVITEs
 *              carrying ICE are placed at exactly 1 300, 1 301 and 1 600
 *              bytes: the first leaves as one datagram, the other two are
 *              never written as datagrams at all. The stack refuses them
 *              as datagrams and asks for a stream
 *              (`SIPRAL_EVENT_KIND_TRANSPORT_WANTED`, RFC 3261 section
 *              18.1.1), this end opens it and places the call again, and
 *              the INVITE goes whole over TCP.
 *   silent     a connection the peer accepts and never answers on: the
 *              operating system is content, and only the stack can end the
 *              call -- Timer B (RFC 3261 section 17.1.1.2) at 32 seconds,
 *              or the stream's own keep-alive going unanswered just before
 *              it.
 *   dark       the same connection with the path gone dark after the
 *              handshake (SIPRAL_ROBUST_DARKEN, a command run once the
 *              connection is up): the kernel retransmits for a quarter of
 *              an hour before it says anything, and the call still ends at
 *              Timer B.
 *   wake       an account registered over TCP, whose connection dies without
 *              a word while the process is suspended: SIPRAL_ROBUST_DARKEN_FLOW,
 *              the start of a filter this end finishes with the connection's
 *              own port, drops that connection's segments and nobody else's.
 *              Woken, the account has to be registered again within five
 *              seconds, over a connection opened because the stack said the
 *              old one had failed (RFC 5626 section 4.4.1). A wake with the
 *              path whole comes first, and stays on the connection it had.
 *
 * SIPRAL_ROBUST names which of the four run, all of them unless it is set.
 * Every line it prints starts `  robust`; a failure is `robust: <why>`. */

#define ROBUST_MARKER 0x0B0057u

/* The INVITE sizes the fragments run aims at: the last one a datagram may
 * carry, the first that may not, and one past an Ethernet frame. */
static const size_t ROBUST_SIZES[3] = { 1300u, 1301u, 1600u };

/* What the stack said, for the one call a robust run places. */
struct robust_seen {
    unsigned marker;
    int wanted;
    uint32_t wanted_protocol;
    size_t wanted_bytes;
    uint32_t wanted_limit;
    int ended;
    uint32_t end_reason;
    uint32_t registration;
    unsigned registered;
    unsigned transport_failed;
    uint32_t transport_error;
};

static void robust_on_event(const sipral_event_t *event, void *user_data)
{
    struct robust_seen *seen = (struct robust_seen *)user_data;
    if (seen == NULL || seen->marker != ROBUST_MARKER || event == NULL) {
        return;
    }
    if (event->kind == SIPRAL_EVENT_KIND_TRANSPORT_WANTED) {
        seen->wanted = 1;
        seen->wanted_protocol = event->payload.transport_wanted.protocol;
        seen->wanted_bytes = event->payload.transport_wanted.request_bytes;
        seen->wanted_limit = event->payload.transport_wanted.limit_bytes;
    } else if (event->kind == SIPRAL_EVENT_KIND_CALL_ENDED) {
        seen->ended = 1;
        seen->end_reason = event->payload.call.end_reason;
    } else if (event->kind == SIPRAL_EVENT_KIND_REGISTRATION_CHANGED) {
        seen->registration = event->payload.registration.state;
        if (seen->registration == SIPRAL_REGISTRATION_STATE_REGISTERED) {
            seen->registered++;
        }
    } else if (event->kind == SIPRAL_EVENT_KIND_TRANSPORT_FAILED) {
        seen->transport_failed++;
        seen->transport_error = event->payload.transport_failed.error;
    }
}

/* One stack, its two datagram sockets, and the connection it may be given. */
struct robust_end {
    sipral_handle_t stack;
    sipral_handle_t account;
    sipral_handle_t call;
    int sip_fd;
    int rtp_fd;
    int tcp_fd;
    char sip_address[SIPRAL_ADDRESS_BYTES];
    char rtp_address[SIPRAL_ADDRESS_BYTES];
    char tcp_local[SIPRAL_ADDRESS_BYTES];
    struct robust_seen seen;
    /* the largest datagram the stack ever had written, and the INVITE it
     * wrote last: how long, and on which transport */
    size_t largest_datagram;
    size_t invite_len;
    uint32_t invite_transport;
};

static void robust_close(struct robust_end *end)
{
    if (end->stack != SIPRAL_HANDLE_NONE) {
        (void)sipral_stack_destroy(end->stack);
        end->stack = SIPRAL_HANDLE_NONE;
    }
    if (end->sip_fd >= 0) {
        (void)close(end->sip_fd);
        end->sip_fd = -1;
    }
    if (end->rtp_fd >= 0) {
        (void)close(end->rtp_fd);
        end->rtp_fd = -1;
    }
    if (end->tcp_fd >= 0) {
        (void)close(end->tcp_fd);
        end->tcp_fd = -1;
    }
}

/* A stack whose one account sends everything to `peer`, the way a trunk knows
 * its far end by address; only the wake run registers it. */
static int robust_open(struct robust_end *end, const struct sockaddr_in *peer, unsigned which)
{
    sipral_stack_config_t config;
    sipral_account_config_t account;
    struct sockaddr_in local;
    char host[INET_ADDRSTRLEN];
    char peer_text[SIPRAL_ADDRESS_BYTES];
    char aor[128];
    char registrar[SIPRAL_ADDRESS_BYTES + 8];
    uint8_t signalling_seed[32];
    uint8_t media_seed[32];
    sipral_status_t status;

    memset(end, 0, sizeof *end);
    end->sip_fd = -1;
    end->rtp_fd = -1;
    end->tcp_fd = -1;
    end->stack = SIPRAL_HANDLE_NONE;
    end->call = SIPRAL_HANDLE_NONE;
    end->seen.marker = ROBUST_MARKER;
    if (route_to(peer, host, sizeof host) != 0
        || address_text(peer, peer_text, sizeof peer_text) != 0) {
        wrong_text("no route to the peer");
        return -1;
    }
    end->sip_fd = bind_udp(&local);
    if (end->sip_fd < 0) {
        wrong_text("cannot bind the signalling socket");
        return -1;
    }
    (void)snprintf(end->sip_address, sizeof end->sip_address, "%s:%u", host,
                   (unsigned)ntohs(local.sin_port));
    end->rtp_fd = bind_udp(&local);
    if (end->rtp_fd < 0) {
        wrong_text("cannot bind the media socket");
        robust_close(end);
        return -1;
    }
    (void)snprintf(end->rtp_address, sizeof end->rtp_address, "%s:%u", host,
                   (unsigned)ntohs(local.sin_port));

    seeds_for(which, signalling_seed, media_seed);
    memset(&config, 0, sizeof config);
    config.size = sizeof config;
    config.event_callback = robust_on_event;
    config.event_user_data = &end->seen;
    config.transport = SIPRAL_TRANSPORT_UDP;
    config.bind_address = end->sip_address;
    config.bind_address_len = strlen(end->sip_address);
    config.entropy = signalling_seed;
    config.entropy_len = sizeof signalling_seed;
    config.media_seed = media_seed;
    config.media_seed_len = sizeof media_seed;
    config.codecs = "PCMU,PCMA";
    config.codecs_len = strlen("PCMU,PCMA");
    config.media_clock_unix_seconds = (uint64_t)time(NULL);
    status = sipral_stack_create(&config, &end->stack);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_create", status);
        robust_close(end);
        return -1;
    }

    (void)snprintf(aor, sizeof aor, "sip:robust@%s", end->sip_address);
    (void)snprintf(registrar, sizeof registrar, "sip:%s", peer_text);
    memset(&account, 0, sizeof account);
    account.size = sizeof account;
    account.aor = aor;
    account.aor_len = strlen(aor);
    account.contact = aor;
    account.contact_len = strlen(aor);
    account.registrar = registrar;
    account.registrar_len = strlen(registrar);
    account.registrar_address = peer_text;
    account.registrar_address_len = strlen(peer_text);
    status = sipral_account_add(end->stack, &account, &end->account);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_add", status);
        robust_close(end);
        return -1;
    }
    return 0;
}

/* Everything the stack wants written: a datagram on the signalling socket,
 * or bytes on the connection it was given. */
static void robust_flush(struct robust_end *end)
{
    static uint8_t out[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    for (;;) {
        sipral_transmit_t message;
        struct sockaddr_in to;
        memset(&message, 0, sizeof message);
        message.size = sizeof message;
        message.data = out;
        message.capacity = sizeof out;
        message.destination = destination;
        message.destination_capacity = sizeof destination;
        if (sipral_stack_poll_transmit(end->stack, &message) != SIPRAL_STATUS_OK
            || message.len == 0) {
            return;
        }
        if (message.len > 7u && memcmp(out, "INVITE ", 7) == 0) {
            end->invite_len = message.len;
            end->invite_transport = message.transport;
        }
        if (message.transport == SIPRAL_TRANSPORT_MAIN) {
            if (message.len > end->largest_datagram) {
                end->largest_datagram = message.len;
            }
            if (address_of(destination, &to) == 0) {
                (void)sendto(end->sip_fd, out, message.len, 0, (const struct sockaddr *)&to,
                             sizeof to);
            }
        } else if (end->tcp_fd >= 0) {
            size_t written = 0;
            while (written < message.len) {
                ssize_t put = send(end->tcp_fd, out + written, message.len - written, NO_SIGNAL);
                if (put <= 0) {
                    break;
                }
                written += (size_t)put;
            }
        }
    }
}

/* One turn: the stack's timers, what it wants written, and whatever came
 * back on either socket. */
static void robust_pump(struct robust_end *end)
{
    static uint8_t in[DATAGRAM];
    sipral_poll_result_t result;
    uint64_t now = now_ms();
    memset(&result, 0, sizeof result);
    result.size = sizeof result;
    (void)sipral_stack_poll(end->stack, now, &result);
    robust_flush(end);
    for (;;) {
        struct sockaddr_in from;
        socklen_t length = sizeof from;
        char from_text[SIPRAL_ADDRESS_BYTES];
        ssize_t got = recvfrom(end->sip_fd, in, sizeof in, 0, (struct sockaddr *)&from, &length);
        if (got <= 0 || address_text(&from, from_text, sizeof from_text) != 0) {
            break;
        }
        (void)sipral_stack_receive_datagram(end->stack, SIPRAL_TRANSPORT_MAIN, in, (size_t)got,
                                            from_text, strlen(from_text), end->sip_address,
                                            strlen(end->sip_address), now);
    }
    if (end->tcp_fd >= 0) {
        ssize_t got = recv(end->tcp_fd, in, sizeof in, 0);
        if (got > 0) {
            (void)sipral_stack_receive_stream(end->stack, 1u, in, (size_t)got, now);
        }
    }
    robust_flush(end);
}

/* A TCP connection to `peer`, bound as transport 1 of the stack: what an
 * application does when a request will not fit a datagram, and what a
 * phone configured for TCP does before its first request. */
static int robust_connect(struct robust_end *end, const struct sockaddr_in *peer)
{
    struct sockaddr_in local;
    socklen_t length = sizeof local;
    char remote[SIPRAL_ADDRESS_BYTES];
    struct timeval instant;
    sipral_status_t status;
    end->tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (end->tcp_fd < 0 || connect(end->tcp_fd, (const struct sockaddr *)peer, sizeof *peer) != 0
        || getsockname(end->tcp_fd, (struct sockaddr *)&local, &length) != 0
        || address_text(&local, end->tcp_local, sizeof end->tcp_local) != 0
        || address_text(peer, remote, sizeof remote) != 0) {
        wrong_text("cannot open a TCP connection to the peer");
        return -1;
    }
    instant.tv_sec = 0;
    instant.tv_usec = 1000;
    (void)setsockopt(end->tcp_fd, SOL_SOCKET, SO_RCVTIMEO, &instant, sizeof instant);
    status = sipral_stack_transport_bind(end->stack, 1u, SIPRAL_TRANSPORT_TCP, end->tcp_local,
                                         strlen(end->tcp_local), remote, strlen(remote), now_ms(),
                                         NULL);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_transport_bind", status);
        return -1;
    }
    return 0;
}

/* Place a call carrying ICE at the peer, with `padding` bytes of an `X-Pad`
 * header to bring the INVITE to the size a run wants, on `transport` (zero
 * for the account's own). What `sipral_call_place` answered; anything but
 * `SIPRAL_STATUS_OK` and `SIPRAL_STATUS_NOT_SENT`, which is an INVITE too
 * large for a datagram with no stream to put it on, is also written to
 * `trouble`. */
static sipral_status_t robust_place(struct robust_end *end, const struct sockaddr_in *peer,
                                    size_t padding, uint32_t transport)
{
    static char pad[2048];
    sipral_call_config_t call;
    sipral_header_t header;
    char target[128];
    char remote[SIPRAL_ADDRESS_BYTES];
    sipral_status_t status;
    if (padding >= sizeof pad || address_text(peer, remote, sizeof remote) != 0) {
        wrong_text("no room for the padding asked for");
        return SIPRAL_STATUS_INVALID_ARGUMENT;
    }
    memset(pad, 'x', padding);
    pad[padding] = '\0';
    (void)snprintf(target, sizeof target, "sip:listener@%s", remote);
    memset(&header, 0, sizeof header);
    header.name = "X-Pad";
    header.name_len = strlen("X-Pad");
    header.value = pad;
    header.value_len = padding;
    memset(&call, 0, sizeof call);
    call.size = sizeof call;
    call.target = target;
    call.target_len = strlen(target);
    call.media_address = end->rtp_address;
    call.media_address_len = strlen(end->rtp_address);
    call.ice = SIPRAL_ICE_OFFERED;
    if (padding > 0) {
        call.headers = &header;
        call.headers_len = 1;
    }
    if (transport != 0u) {
        call.destination = remote;
        call.destination_len = strlen(remote);
        call.transport = transport;
    }
    status = sipral_call_place(end->stack, end->account, &call, &end->call, now_ms());
    if (status != SIPRAL_STATUS_OK && status != SIPRAL_STATUS_NOT_SENT) {
        char why[160];
        size_t why_len = 0;
        if (sipral_last_error_message(why, sizeof why, &why_len) != SIPRAL_STATUS_OK) {
            why[0] = '\0';
        }
        if (trouble[0] == '\0') {
            (void)snprintf(trouble, sizeof trouble, "sipral_call_place: %s: %s",
                           sipral_status_name(status), why);
        }
    }
    return status;
}

/* Turn the loop for up to `patience_ms`, until the INVITE has been written
 * or the stack has asked for a stream. */
static void robust_until_sent(struct robust_end *end, unsigned patience_ms)
{
    uint64_t deadline = now_ms() + patience_ms;
    while (now_ms() < deadline && end->invite_len == 0u && !end->seen.wanted) {
        robust_pump(end);
        sleep_ms(2);
    }
}

/* The size an INVITE comes to with `padding`, placed on a fresh stack; zero
 * when it went nowhere. `*as_datagram` says whether it was written as one. */
static size_t robust_measure(const struct sockaddr_in *peer, size_t padding, unsigned which,
                             int *as_datagram)
{
    struct robust_end end;
    size_t size = 0;
    sipral_status_t placed;
    *as_datagram = 0;
    if (robust_open(&end, peer, which) != 0) {
        return 0;
    }
    placed = robust_place(&end, peer, padding, 0u);
    if (placed != SIPRAL_STATUS_OK && placed != SIPRAL_STATUS_NOT_SENT) {
        robust_close(&end);
        return 0;
    }
    robust_until_sent(&end, 2000u);
    if (end.invite_len != 0u && end.invite_transport == SIPRAL_TRANSPORT_MAIN) {
        size = end.invite_len;
        *as_datagram = 1;
    } else if (end.seen.wanted) {
        size = end.seen.wanted_bytes;
    }
    robust_close(&end);
    return size;
}

/* The two control datagrams, from a socket of their own: what the link does
 * to one small enough for a frame and to one that is not. */
static int robust_controls(const struct sockaddr_in *peer)
{
    static uint8_t control[1600];
    struct sockaddr_in local;
    int fd = bind_udp(&local);
    if (fd < 0) {
        wrong_text("cannot bind the control socket");
        return -1;
    }
    memset(control, 'c', sizeof control);
    memcpy(control, "SIPRAL-CONTROL-SMALL", 20);
    (void)sendto(fd, control, 200, 0, (const struct sockaddr *)peer, sizeof *peer);
    memcpy(control, "SIPRAL-CONTROL-LARGE", 20);
    (void)sendto(fd, control, sizeof control, 0, (const struct sockaddr *)peer, sizeof *peer);
    (void)close(fd);
    printf("  robust  control datagrams of 200 and 1600 bytes sent\n");
    return 0;
}

/* One attempt at an INVITE of exactly `want` bytes, on a stack of its own,
 * and where it went: a datagram at the line, a stream past it. The size an
 * INVITE comes to moves by a byte or two from one stack to the next -- the
 * `o=` line's numbers are not all the same width -- so the caller measures
 * on a stack seeded as this one before choosing `padding`, `*came_to` says
 * what this one came to, and an attempt that missed is 0 for the caller to
 * try again. 1 when it hit the size and went where it should, -1 when it hit it
 * and did not. */
static int robust_one_size(const struct sockaddr_in *peer, size_t want, size_t padding,
                           unsigned which, size_t *came_to)
{
    struct robust_end end;
    uint64_t deadline;
    sipral_status_t placed;
    *came_to = 0;
    if (robust_open(&end, peer, which) != 0) {
        return -1;
    }
    placed = robust_place(&end, peer, padding, 0u);
    if (placed != SIPRAL_STATUS_OK && placed != SIPRAL_STATUS_NOT_SENT) {
        robust_close(&end);
        return -1;
    }
    robust_until_sent(&end, 2000u);
    if (end.invite_len != 0u && end.invite_transport == SIPRAL_TRANSPORT_MAIN) {
        *came_to = end.invite_len;
    } else if (end.seen.wanted) {
        *came_to = end.seen.wanted_bytes;
    }
    if (*came_to != want) {
        robust_close(&end);
        return 0;
    }
    if (want <= 1300u) {
        if (placed != SIPRAL_STATUS_OK || end.invite_transport != SIPRAL_TRANSPORT_MAIN) {
            (void)snprintf(trouble, sizeof trouble,
                           "the %u-byte INVITE was not written as one datagram", (unsigned)want);
            robust_close(&end);
            return -1;
        }
        printf("  robust  the %u-byte INVITE left as a datagram\n", (unsigned)want);
        sleep_ms(200);
        robust_close(&end);
        return 1;
    }
    if (placed != SIPRAL_STATUS_NOT_SENT || end.invite_len != 0u
        || end.seen.wanted_protocol != SIPRAL_TRANSPORT_TCP || end.seen.wanted_limit != 1300u) {
        (void)snprintf(trouble, sizeof trouble,
                       "the %u-byte INVITE did not ask for a stream (placing it said %s, %u "
                       "bytes written, limit %u)",
                       (unsigned)want, sipral_status_name(placed), (unsigned)end.invite_len,
                       (unsigned)end.seen.wanted_limit);
        robust_close(&end);
        return -1;
    }
    printf("  robust  the %u-byte INVITE was refused as a datagram and asked for a stream: "
           "over the %u-byte line\n",
           (unsigned)want, (unsigned)end.seen.wanted_limit);
    if (robust_connect(&end, peer) != 0) {
        robust_close(&end);
        return -1;
    }
    /* the stream the event asked for is open: placing the call again puts
     * the INVITE on it. Its own numbers are a byte or two wider or narrower
     * than the first call's, so it carries two bytes more padding: what this
     * placing proves is that an INVITE over the line goes whole on the
     * stream, and the first one already proved the line to the byte */
    if (robust_place(&end, peer, padding + 2u, 0u) != SIPRAL_STATUS_OK) {
        wrong_text("placing the call again on the stream was refused");
        robust_close(&end);
        return -1;
    }
    deadline = now_ms() + 2000u;
    while (now_ms() < deadline && end.invite_len == 0u) {
        robust_pump(&end);
        sleep_ms(2);
    }
    if (end.invite_len != 0u && end.invite_len <= 1300u
        && end.invite_transport == SIPRAL_TRANSPORT_MAIN && want - end.invite_len <= 2u) {
        /* the second call's numbers came out narrower than even the two
         * bytes added for them, so it came to the line or under it and went
         * as a datagram, as it should. Not the size this attempt is about:
         * the same padding is tried again on a fresh stack */
        *came_to = want;
        robust_close(&end);
        return 0;
    }
    if (end.invite_len <= 1300u || end.invite_transport != 1u) {
        (void)snprintf(trouble, sizeof trouble,
                       "the INVITE placed again was not written on the connection (%u bytes on "
                       "transport %u)",
                       (unsigned)end.invite_len, (unsigned)end.invite_transport);
        robust_close(&end);
        return -1;
    }
    if (end.largest_datagram > 1300u) {
        (void)snprintf(trouble, sizeof trouble, "a %u-byte datagram was written",
                       (unsigned)end.largest_datagram);
        robust_close(&end);
        return -1;
    }
    printf("  robust  placed again, it went whole over TCP as %u bytes, and no datagram over "
           "1300 bytes was written\n",
           (unsigned)end.invite_len);
    sleep_ms(200);
    robust_close(&end);
    return 1;
}

/* The fragments run: see the comment above `ROBUST_MARKER`. */
static int robust_fragments(const struct sockaddr_in *peer)
{
    size_t base;
    size_t at;
    int as_datagram = 0;

    if (robust_controls(peer) != 0) {
        return -1;
    }
    base = robust_measure(peer, 0u, 60u, &as_datagram);
    if (base == 0u) {
        wrong_text("an INVITE with ICE and nothing added was never written");
        return -1;
    }
    if (!as_datagram || base + 9u >= ROBUST_SIZES[0]) {
        (void)snprintf(trouble, sizeof trouble,
                       "an INVITE with ICE and nothing added came to %u bytes%s", (unsigned)base,
                       as_datagram ? "" : ", not as a datagram");
        return -1;
    }
    printf("  robust  an INVITE with ICE and nothing added is %u bytes\n", (unsigned)base);

    for (at = 0; at < sizeof ROBUST_SIZES / sizeof ROBUST_SIZES[0]; at++) {
        size_t want = ROBUST_SIZES[at];
        size_t got = 0;
        /* `X-Pad: ` and its CRLF are nine bytes */
        size_t padding = want - base - 9u;
        unsigned tries;
        int hit = 0;
        for (tries = 0; tries < 12u && hit == 0; tries++) {
            /* Each attempt's stack has numbers of its own widths, so the
             * padding is measured on a stack seeded as the attempt's will
             * be, and corrected for it, before the attempt: correcting by
             * the attempt before carried that stack's widths over to the
             * next, and could miss by two bytes twelve times running. What
             * can still move between the two is the clock in the `o=` line,
             * a second later; the next attempt measures again */
            unsigned which = 61u + (unsigned)at * 16u + tries;
            int probed_as_datagram = 0;
            size_t probed = robust_measure(peer, padding, which, &probed_as_datagram);
            if (probed == 0u) {
                wrong_text("a padded INVITE was never written");
                return -1;
            }
            if (probed != want) {
                padding = probed < want ? padding + (want - probed) : padding - (probed - want);
            }
            hit = robust_one_size(peer, want, padding, which, &got);
            if (hit == 0 && got == 0u) {
                wrong_text("a padded INVITE was never written");
                return -1;
            }
        }
        if (hit < 0) {
            return -1;
        }
        if (hit == 0) {
            (void)snprintf(trouble, sizeof trouble,
                           "could not bring an INVITE to %u bytes (the last came to %u)",
                           (unsigned)want, (unsigned)got);
            return -1;
        }
    }
    return 0;
}

/* A call over a connection nobody answers on, until it ends; `darken` is run
 * once the connection is up. The call has to end at Timer B, 64 times T1. */
static int robust_black_hole(const struct sockaddr_in *peer, const char *label,
                             const char *darken)
{
    struct robust_end end;
    uint64_t placed;
    uint64_t took;
    if (robust_open(&end, peer, darken != NULL ? 91u : 90u) != 0) {
        return -1;
    }
    if (robust_connect(&end, peer) != 0) {
        robust_close(&end);
        return -1;
    }
    if (darken != NULL) {
        if (system(darken) != 0) {
            (void)snprintf(trouble, sizeof trouble, "could not darken the path with: %s", darken);
            robust_close(&end);
            return -1;
        }
        printf("  robust  %s: the path to the peer went dark after the handshake\n", label);
    }
    if (robust_place(&end, peer, 0u, 1u) != SIPRAL_STATUS_OK) {
        wrong_text("the call was not placed on the connection");
        robust_close(&end);
        return -1;
    }
    placed = now_ms();
    while (!end.seen.ended && now_ms() - placed < 60000u) {
        robust_pump(&end);
        sleep_ms(5);
    }
    took = now_ms() - placed;
    robust_close(&end);
    if (!end.seen.ended) {
        (void)snprintf(trouble, sizeof trouble, "the call was still up a minute on");
        return -1;
    }
    /* Timer B is 32 000 ms; the stream's own keep-alive (RFC 5626 section
     * 4.4.1), a double CRLF every 20 to 25 seconds with ten more for the
     * answer, can find the flow dead a little before it, which ends the call
     * the same way. Either is inside the window; the operating system's own
     * give-up is a quarter of an hour away */
    if (end.seen.end_reason != SIPRAL_CALL_END_REASON_UNREACHABLE || took < 29500u
        || took > 34000u) {
        (void)snprintf(trouble, sizeof trouble,
                       "the call ended after %u ms, reason %u, and Timer B is 32 000 ms, "
                       "unreachable",
                       (unsigned)took, (unsigned)end.seen.end_reason);
        return -1;
    }
    printf("  robust  %s: the call ended unreachable at %u ms, %s, over a connection that "
           "never closed\n",
           label, (unsigned)took,
           took >= 31500u ? "at Timer B" : "the flow's keep-alive unanswered just before Timer B");
    return 0;
}

/* The account's requests on the connection `end` has, and a contact there. */
static int robust_rebind(struct robust_end *end, const struct sockaddr_in *peer)
{
    char remote[SIPRAL_ADDRESS_BYTES];
    char contact[SIPRAL_ADDRESS_BYTES + 32];
    sipral_status_t status;
    if (address_text(peer, remote, sizeof remote) != 0) {
        wrong_text("the peer's address is not readable");
        return -1;
    }
    (void)snprintf(contact, sizeof contact, "sip:robust@%s;transport=tcp", end->tcp_local);
    status = sipral_account_rebind(end->stack, end->account, 1u, remote, strlen(remote), contact,
                                   strlen(contact), now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_rebind", status);
        return -1;
    }
    return 0;
}

/* Pump until the account has registered more than `before` times, for up to
 * `patience_ms`; a connection the stack says has failed is replaced, once, as
 * an application does. How long it took, or -1. */
static int robust_until_registered(struct robust_end *end, const struct sockaddr_in *peer,
                                   unsigned before, unsigned patience_ms)
{
    uint64_t started = now_ms();
    int replaced = 0;
    while (now_ms() - started < patience_ms) {
        robust_pump(end);
        if (end->seen.registered > before) {
            return (int)(now_ms() - started);
        }
        if (end->seen.transport_failed > 0 && !replaced) {
            replaced = 1;
            (void)close(end->tcp_fd);
            end->tcp_fd = -1;
            if (robust_connect(end, peer) != 0 || robust_rebind(end, peer) != 0) {
                return -1;
            }
        }
        sleep_ms(5);
    }
    (void)snprintf(trouble, sizeof trouble,
                   "not registered within %u ms: the account reads %u, %u transport(s) failed",
                   patience_ms, (unsigned)end->seen.registration, end->seen.transport_failed);
    return -1;
}

/* The process suspended and woken, and the account registered again. */
static int robust_sleep_and_wake(struct robust_end *end, const struct sockaddr_in *peer)
{
    sipral_suspending_t report;
    sipral_status_t status;
    unsigned before;
    memset(&report, 0, sizeof report);
    report.size = sizeof report;
    status = sipral_stack_suspending(end->stack, now_ms(), &report);
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_suspending", status);
        return -1;
    }
    before = end->seen.registered;
    status = sipral_stack_resumed(end->stack, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_stack_resumed", status);
        return -1;
    }
    return robust_until_registered(end, peer, before, 5000u);
}

/* The wake run: see the comment above `ROBUST_MARKER`. */
static int robust_wake(const struct sockaddr_in *peer, const char *darken_flow)
{
    struct robust_end end;
    struct sockaddr_in local;
    socklen_t length = sizeof local;
    char command[512];
    sipral_status_t status;
    int took = -1;
    if (robust_open(&end, peer, 92u) != 0) {
        return -1;
    }
    if (robust_connect(&end, peer) != 0 || robust_rebind(&end, peer) != 0) {
        robust_close(&end);
        return -1;
    }
    status = sipral_account_register(end.stack, end.account, now_ms());
    if (status != SIPRAL_STATUS_OK) {
        wrong("sipral_account_register", status);
        robust_close(&end);
        return -1;
    }
    if (robust_until_registered(&end, peer, 0u, 5000u) < 0) {
        robust_close(&end);
        return -1;
    }

    took = robust_sleep_and_wake(&end, peer);
    if (took < 0 || end.seen.transport_failed != 0) {
        if (took >= 0) {
            wrong_text("a connection that was whole was taken for failed on the wake");
        }
        robust_close(&end);
        return -1;
    }
    printf("  robust  wake: registered again %d ms after the wake, on the connection it had\n",
           took);

    if (getsockname(end.tcp_fd, (struct sockaddr *)&local, &length) != 0) {
        wrong_text("the connection's own port is not readable");
        robust_close(&end);
        return -1;
    }
    (void)snprintf(command, sizeof command, "%s match ip sport %u 0xffff flowid 1:3", darken_flow,
                   (unsigned)ntohs(local.sin_port));
    if (system(command) != 0) {
        (void)snprintf(trouble, sizeof trouble, "could not darken the connection with: %.200s",
                       command);
        robust_close(&end);
        return -1;
    }
    took = robust_sleep_and_wake(&end, peer);
    if (took >= 0
        && (end.seen.transport_failed != 1
            || end.seen.transport_error != SIPRAL_TRANSPORT_ERROR_TIMED_OUT)) {
        (void)snprintf(trouble, sizeof trouble,
                       "registered again with %u transport(s) failed, error %u: the old "
                       "connection was not dark, or was not said to have timed out",
                       end.seen.transport_failed, (unsigned)end.seen.transport_error);
        took = -1;
    }
    robust_close(&end);
    if (took < 0) {
        return -1;
    }
    printf("  robust  wake: the connection had died in silence, and the account was registered "
           "again on a new one %d ms after the wake\n",
           took);
    return 0;
}

static int run_robust(const char *peer_name, uint16_t port)
{
    struct sockaddr_in peer;
    const char *which = getenv("SIPRAL_ROBUST");
    const char *darken = getenv("SIPRAL_ROBUST_DARKEN");
    const char *darken_flow = getenv("SIPRAL_ROBUST_DARKEN_FLOW");
    int failed = 0;
    if (resolve(peer_name, port, &peer) != 0) {
        printf("cannot resolve %s:%u\n", peer_name, (unsigned)port);
        return 1;
    }
    if (which == NULL || which[0] == '\0') {
        which = "fragments,wake,silent,dark";
    }
    if (selected(which, "fragments")) {
        trouble[0] = '\0';
        if (robust_fragments(&peer) != 0) {
            printf("robust: fragments: %s\n", trouble);
            failed = 1;
        }
    }
    /* before `dark`, which darkens every connection there is after it */
    if (selected(which, "wake")) {
        trouble[0] = '\0';
        if (darken_flow == NULL || darken_flow[0] == '\0') {
            printf("robust: wake: SIPRAL_ROBUST_DARKEN_FLOW names no filter to darken one "
                   "connection with\n");
            failed = 1;
        } else if (robust_wake(&peer, darken_flow) != 0) {
            printf("robust: wake: %s\n", trouble);
            failed = 1;
        }
    }
    if (selected(which, "silent")) {
        trouble[0] = '\0';
        if (robust_black_hole(&peer, "silent", NULL) != 0) {
            printf("robust: silent: %s\n", trouble);
            failed = 1;
        }
    }
    if (selected(which, "dark")) {
        trouble[0] = '\0';
        if (darken == NULL || darken[0] == '\0') {
            printf("robust: dark: SIPRAL_ROBUST_DARKEN names no command to darken the path\n");
            failed = 1;
        } else if (robust_black_hole(&peer, "dark", darken) != 0) {
            printf("robust: dark: %s\n", trouble);
            failed = 1;
        }
    }
    (void)fflush(stdout);
    return failed;
}

/* -- `harness-c isup`: a carrier gateway's calls (SIP-T, SIP-I) ---------- */

/* `harness-c isup <gateway> [port]`: the stack as the line a carrier gateway
 * serves, against interop/isup/gateway.py, which writes the ISUP of each
 * call from ITU-T Q.763 itself and carries it beside the SDP (RFC 3204).
 * Registered at the gateway, and trusting it as RFC 3325's trust domain:
 *
 *   in      the gateway's call: an anonymous From, the IAM beside the offer.
 *           What the event and the identity lists say about the caller has
 *           to be what the IAM said -- the number asserted, withheld, the
 *           diversion and its reason, the IAM's own numbers as text -- and
 *           `sipral_message_isup` and `sipral_isup_read` have to find and
 *           read the IAM in the INVITE. Answered; the gateway's BYE carries
 *           a REL and no Reason, and the end's Q.850 cause is the REL's.
 *   out     a call placed to the gateway: the 180 carries an ACM, the 183
 *           a CPG beside its SDP, the 200 an ANM beside its SDP, each read
 *           off the event's message; the gateway's BYE carries a REL.
 *   busy    a second call, refused 486 with a REL: the cause is the REL's.
 *
 * Between `in` and `out` the gateway sends an INVITE whose ISUP is ANSI and
 * required, which the stack refuses 415 by itself and which never reaches
 * here: gateway.py judges that one. Every line starts `  isup`; a failure
 * is `isup: <why>`. */

#define ISUP_MARKER 0x15C0DEu
#define ISUP_PATIENCE_MS 20000u
#define ISUP_PROGRESSES 8u

struct isup_seen {
    unsigned marker;
    uint32_t registration;
    sipral_handle_t incoming;
    uint32_t trusted;
    uint32_t privacy;
    char asserted[128];
    char diverted[128];
    char diversion_reason[32];
    uint8_t invite[8192];
    size_t invite_len;
    /* every provisional of the call placed: its state, the ISUP message type
     * its body carried (zero for none), and what that message said -- an
     * ACM's called party's status, a CPG's event */
    uint32_t progress_state[ISUP_PROGRESSES];
    uint32_t progress_status[ISUP_PROGRESSES];
    uint32_t progress_isup[ISUP_PROGRESSES];
    uint32_t progress_detail[ISUP_PROGRESSES];
    unsigned progresses;
    int confirmed;
    uint32_t confirmed_isup;
    int ended;
    uint32_t status_code;
    uint32_t cause_q850;
    char cause_text[96];
};

/* The ISUP message a whole SIP message carries, read into `read`: its
 * message type code, or zero when it carries none that reads. */
static uint32_t isup_in(const uint8_t *message, size_t len, sipral_isup_t *read)
{
    size_t offset = 0;
    size_t found = 0;
    memset(read, 0, sizeof *read);
    read->size = sizeof *read;
    if (message == NULL || len == 0
        || sipral_message_isup(message, len, &offset, &found) != SIPRAL_STATUS_OK || found == 0
        || sipral_isup_read(message + offset, found, read) != SIPRAL_STATUS_OK) {
        return 0;
    }
    return read->message_type;
}

static void isup_on_event(const sipral_event_t *event, void *user_data)
{
    struct isup_seen *seen = (struct isup_seen *)user_data;
    sipral_isup_t read;
    if (seen == NULL || seen->marker != ISUP_MARKER || event == NULL) {
        return;
    }
    switch (event->kind) {
    case SIPRAL_EVENT_KIND_REGISTRATION_CHANGED:
        seen->registration = event->payload.registration.state;
        break;
    case SIPRAL_EVENT_KIND_INCOMING_CALL:
        if (seen->incoming == SIPRAL_HANDLE_NONE) {
            const sipral_call_event_t *call = &event->payload.call;
            seen->incoming = event->call;
            seen->trusted = call->identity_trusted;
            seen->privacy = call->privacy;
            keep(seen->asserted, sizeof seen->asserted, call->asserted_uri, call->asserted_uri_len);
            keep(seen->diverted, sizeof seen->diverted, call->diverted_from,
                 call->diverted_from_len);
            keep(seen->diversion_reason, sizeof seen->diversion_reason, call->diversion_reason,
                 call->diversion_reason_len);
            seen->invite_len = event->message_len < sizeof seen->invite ? event->message_len : 0;
            if (seen->invite_len > 0) {
                memcpy(seen->invite, event->message, seen->invite_len);
            }
        }
        break;
    case SIPRAL_EVENT_KIND_CALL_PROGRESS:
        if (seen->progresses < ISUP_PROGRESSES) {
            unsigned at = seen->progresses++;
            seen->progress_state[at] = event->payload.call.state;
            seen->progress_status[at] = event->payload.call.status_code;
            seen->progress_isup[at] = isup_in(event->message, event->message_len, &read);
            seen->progress_detail[at] = read.message_type == 6u ? read.called_status : read.event;
        }
        break;
    case SIPRAL_EVENT_KIND_CALL_CONFIRMED:
        seen->confirmed = 1;
        seen->confirmed_isup = isup_in(event->message, event->message_len, &read);
        break;
    case SIPRAL_EVENT_KIND_CALL_ENDED:
        seen->ended = 1;
        seen->status_code = event->payload.call.status_code;
        seen->cause_q850 = event->payload.call.cause_q850;
        keep(seen->cause_text, sizeof seen->cause_text, event->payload.call.cause_text,
             event->payload.call.cause_text_len);
        break;
    default:
        break;
    }
}

struct isup_end {
    sipral_handle_t stack;
    sipral_handle_t account;
    int sip_fd;
    int rtp_fd;
    char sip_address[SIPRAL_ADDRESS_BYTES];
    char rtp_address[SIPRAL_ADDRESS_BYTES];
    char gateway[SIPRAL_ADDRESS_BYTES];
    struct isup_seen seen;
};

static void isup_close(struct isup_end *end)
{
    if (end->stack != SIPRAL_HANDLE_NONE) {
        (void)sipral_stack_destroy(end->stack);
        end->stack = SIPRAL_HANDLE_NONE;
    }
    if (end->sip_fd >= 0) {
        (void)close(end->sip_fd);
        end->sip_fd = -1;
    }
    if (end->rtp_fd >= 0) {
        (void)close(end->rtp_fd);
        end->rtp_fd = -1;
    }
}

static int isup_says(const char *why)
{
    printf("isup: %s\n", why);
    (void)fflush(stdout);
    return 1;
}

/* A stack whose one account registers at the gateway and trusts it. */
static int isup_open(struct isup_end *end, const struct sockaddr_in *gateway)
{
    sipral_stack_config_t config;
    sipral_account_config_t account;
    struct sockaddr_in local;
    char host[INET_ADDRSTRLEN];
    char trusted[INET_ADDRSTRLEN];
    char aor[128];
    char registrar[128];
    char contact[128];
    uint8_t signalling_seed[32];
    uint8_t media_seed[32];
    sipral_status_t status;

    memset(end, 0, sizeof *end);
    end->sip_fd = -1;
    end->rtp_fd = -1;
    end->stack = SIPRAL_HANDLE_NONE;
    end->seen.marker = ISUP_MARKER;
    end->seen.incoming = SIPRAL_HANDLE_NONE;
    if (route_to(gateway, host, sizeof host) != 0
        || address_text(gateway, end->gateway, sizeof end->gateway) != 0
        || inet_ntop(AF_INET, &gateway->sin_addr, trusted, sizeof trusted) == NULL) {
        return isup_says("no route to the gateway");
    }
    end->sip_fd = bind_udp(&local);
    if (end->sip_fd < 0) {
        return isup_says("cannot bind the signalling socket");
    }
    (void)snprintf(end->sip_address, sizeof end->sip_address, "%s:%u", host,
                   (unsigned)ntohs(local.sin_port));
    end->rtp_fd = bind_udp(&local);
    if (end->rtp_fd < 0) {
        isup_close(end);
        return isup_says("cannot bind the media socket");
    }
    (void)snprintf(end->rtp_address, sizeof end->rtp_address, "%s:%u", host,
                   (unsigned)ntohs(local.sin_port));

    seeds_for(70u, signalling_seed, media_seed);
    memset(&config, 0, sizeof config);
    config.size = sizeof config;
    config.event_callback = isup_on_event;
    config.event_user_data = &end->seen;
    config.transport = SIPRAL_TRANSPORT_UDP;
    config.bind_address = end->sip_address;
    config.bind_address_len = strlen(end->sip_address);
    config.entropy = signalling_seed;
    config.entropy_len = sizeof signalling_seed;
    config.media_seed = media_seed;
    config.media_seed_len = sizeof media_seed;
    config.codecs = "PCMU,PCMA";
    config.codecs_len = strlen("PCMU,PCMA");
    config.media_clock_unix_seconds = (uint64_t)time(NULL);
    status = sipral_stack_create(&config, &end->stack);
    if (status != SIPRAL_STATUS_OK) {
        isup_close(end);
        return isup_says("the stack would not start");
    }

    (void)snprintf(aor, sizeof aor, "sip:alice@%s", end->gateway);
    (void)snprintf(registrar, sizeof registrar, "sip:%s", end->gateway);
    (void)snprintf(contact, sizeof contact, "sip:alice@%s", end->sip_address);
    memset(&account, 0, sizeof account);
    account.size = sizeof account;
    account.aor = aor;
    account.aor_len = strlen(aor);
    account.registrar = registrar;
    account.registrar_len = strlen(registrar);
    account.registrar_address = end->gateway;
    account.registrar_address_len = strlen(end->gateway);
    account.contact = contact;
    account.contact_len = strlen(contact);
    account.expires_seconds = 300u;
    account.trusted_peers = trusted;
    account.trusted_peers_len = strlen(trusted);
    status = sipral_account_add(end->stack, &account, &end->account);
    if (status != SIPRAL_STATUS_OK) {
        isup_close(end);
        return isup_says("the account would not be added");
    }
    return 0;
}

/* One turn: the timers, what the stack wants written, what came back. */
static void isup_pump(struct isup_end *end)
{
    static uint8_t buffer[DATAGRAM];
    static char destination[SIPRAL_ADDRESS_BYTES];
    sipral_poll_result_t result;
    uint64_t now = now_ms();
    memset(&result, 0, sizeof result);
    result.size = sizeof result;
    (void)sipral_stack_poll(end->stack, now, &result);
    for (;;) {
        struct sockaddr_in from;
        socklen_t length = sizeof from;
        char from_text[SIPRAL_ADDRESS_BYTES];
        ssize_t got = recvfrom(end->sip_fd, buffer, sizeof buffer, 0, (struct sockaddr *)&from,
                               &length);
        if (got <= 0 || address_text(&from, from_text, sizeof from_text) != 0) {
            break;
        }
        (void)sipral_stack_receive_datagram(end->stack, SIPRAL_TRANSPORT_MAIN, buffer, (size_t)got,
                                            from_text, strlen(from_text), end->sip_address,
                                            strlen(end->sip_address), now);
    }
    for (;;) {
        sipral_transmit_t message;
        struct sockaddr_in to;
        memset(&message, 0, sizeof message);
        message.size = sizeof message;
        message.data = buffer;
        message.capacity = sizeof buffer;
        message.destination = destination;
        message.destination_capacity = sizeof destination;
        if (sipral_stack_poll_transmit(end->stack, &message) != SIPRAL_STATUS_OK
            || message.len == 0) {
            break;
        }
        if (address_of(destination, &to) == 0) {
            (void)sendto(end->sip_fd, buffer, message.len, 0, (const struct sockaddr *)&to,
                         sizeof to);
        }
    }
}

/* Turn the loop until `done` says so or `patience_ms` is spent. */
static int isup_until(struct isup_end *end, int (*done)(const struct isup_seen *),
                      unsigned patience_ms)
{
    uint64_t deadline = now_ms() + patience_ms;
    while (now_ms() < deadline) {
        isup_pump(end);
        if (done != NULL && done(&end->seen)) {
            return 1;
        }
        sleep_ms(5);
    }
    return 0;
}

static int isup_registered(const struct isup_seen *seen)
{
    return seen->registration == SIPRAL_REGISTRATION_STATE_REGISTERED;
}

static int isup_unregistered(const struct isup_seen *seen)
{
    return seen->registration == SIPRAL_REGISTRATION_STATE_UNREGISTERED;
}

static int isup_called(const struct isup_seen *seen)
{
    return seen->incoming != SIPRAL_HANDLE_NONE;
}

static int isup_ended(const struct isup_seen *seen)
{
    return seen->ended;
}

/* One entry of one of the incoming call's identity lists, or "" for none. */
static void isup_identity(const struct isup_end *end, uint32_t which, char *out, size_t room)
{
    size_t count = 0;
    size_t needed = 0;
    out[0] = '\0';
    if (sipral_call_identity_count(end->stack, end->seen.incoming, which, &count)
            != SIPRAL_STATUS_OK
        || count == 0) {
        return;
    }
    if (sipral_call_identity_text(end->stack, end->seen.incoming, 0, which, out, room, &needed)
        != SIPRAL_STATUS_OK) {
        out[0] = '\0';
    }
}

/* What the gateway's call said about its caller, and how it ended. */
static int isup_incoming(struct isup_end *end)
{
    struct isup_seen *seen = &end->seen;
    sipral_isup_t read;
    char calling[64];
    char additional[64];
    char original[64];
    char redirecting[64];
    char called[64];
    size_t offset = 0;
    size_t len = 0;
    size_t needed = 0;
    int failed = 0;

    if (!isup_until(end, isup_called, ISUP_PATIENCE_MS)) {
        return isup_says("the gateway's call never came in");
    }
    printf("  isup  in: asserted %s, privacy %s, diverted from %s (%s)\n",
           seen->asserted[0] != '\0' ? seen->asserted : "(none)",
           (seen->privacy & SIPRAL_PRIVACY_ID) != 0u ? "id" : "(none)",
           seen->diverted[0] != '\0' ? seen->diverted : "(none)", seen->diversion_reason);
    if (seen->trusted != 1u || strcmp(seen->asserted, "tel:+15555550100") != 0
        || (seen->privacy & SIPRAL_PRIVACY_ID) == 0u
        || strcmp(seen->diverted, "tel:+15555550101") != 0
        || strcmp(seen->diversion_reason, "no-answer") != 0) {
        failed = isup_says("the caller the event names is not the one the IAM gave");
    }
    isup_identity(end, SIPRAL_IDENTITY_TEXT_ISUP_CALLING, calling, sizeof calling);
    isup_identity(end, SIPRAL_IDENTITY_TEXT_ISUP_ADDITIONAL_CALLING, additional,
                  sizeof additional);
    isup_identity(end, SIPRAL_IDENTITY_TEXT_ISUP_ORIGINAL_CALLED, original, sizeof original);
    isup_identity(end, SIPRAL_IDENTITY_TEXT_ISUP_REDIRECTING, redirecting, sizeof redirecting);
    printf("  isup  in: the IAM's numbers: calling %s, additional %s, original called %s, "
           "redirecting %s\n",
           calling, additional, original, redirecting);
    if (strcmp(calling, "+15555550100") != 0 || strcmp(additional, "+15555550199") != 0
        || strcmp(original, "+15555550103") != 0 || strcmp(redirecting, "+15555550101") != 0) {
        failed = isup_says("the identity lists do not carry the IAM's numbers");
    }
    if (isup_in(seen->invite, seen->invite_len, &read) != 1u
        || sipral_message_isup(seen->invite, seen->invite_len, &offset, &len) != SIPRAL_STATUS_OK
        || sipral_isup_number(seen->invite + offset, len, SIPRAL_ISUP_NUMBER_CALLED, called,
                              sizeof called, &needed)
               != SIPRAL_STATUS_OK) {
        failed = isup_says("the INVITE's IAM could not be found and read through the ABI");
    } else {
        printf("  isup  in: read from the INVITE: IAM to %s, calling presentation %u "
               "screening %u, redirection counter %u, reasons %u and %u, category %u\n",
               called, (unsigned)read.calling_presentation, (unsigned)read.calling_screening,
               (unsigned)read.redirection_counter, (unsigned)read.redirecting_reason,
               (unsigned)read.original_redirecting_reason, (unsigned)read.calling_category);
        if (strcmp(called, "5555550102") != 0 || read.calling_presentation != 1u
            || read.calling_screening != 3u || read.redirection_counter != 2u
            || read.redirecting_reason != 2u || read.original_redirecting_reason != 3u
            || read.calling_category != 10u) {
            failed = isup_says("the IAM read through the ABI is not the one the gateway wrote");
        }
    }
    (void)fflush(stdout);
    if (sipral_call_answer_media(end->stack, seen->incoming, end->rtp_address,
                                 strlen(end->rtp_address), now_ms())
        != SIPRAL_STATUS_OK) {
        return isup_says("the gateway's call could not be answered");
    }
    if (!isup_until(end, isup_ended, ISUP_PATIENCE_MS)) {
        return isup_says("the gateway never hung up");
    }
    printf("  isup  in: ended by the gateway's BYE: Q.850 %u (%s)\n", (unsigned)seen->cause_q850,
           seen->cause_text);
    (void)fflush(stdout);
    if (seen->cause_q850 != 16u || strcmp(seen->cause_text, "Normal call clearing") != 0) {
        failed = isup_says("the end's cause is not the REL's");
    }
    return failed;
}

/* Place a call to the gateway and turn the loop until it ends. */
static int isup_place(struct isup_end *end, const char *number)
{
    sipral_call_config_t call;
    sipral_handle_t placed = SIPRAL_HANDLE_NONE;
    char target[128];
    memset(&end->seen.progress_state, 0, sizeof end->seen.progress_state);
    end->seen.progresses = 0;
    end->seen.confirmed = 0;
    end->seen.confirmed_isup = 0;
    end->seen.ended = 0;
    end->seen.cause_q850 = 0;
    end->seen.status_code = 0;
    end->seen.cause_text[0] = '\0';
    (void)snprintf(target, sizeof target, "sip:%s@%s", number, end->gateway);
    memset(&call, 0, sizeof call);
    call.size = sizeof call;
    call.target = target;
    call.target_len = strlen(target);
    call.media_address = end->rtp_address;
    call.media_address_len = strlen(end->rtp_address);
    if (sipral_call_place(end->stack, end->account, &call, &placed, now_ms())
        != SIPRAL_STATUS_OK) {
        return isup_says("the call could not be placed");
    }
    if (!isup_until(end, isup_ended, ISUP_PATIENCE_MS)) {
        return isup_says("the call placed never ended");
    }
    return 0;
}

/* The call placed and answered: what each response carried. */
static int isup_outgoing(struct isup_end *end)
{
    struct isup_seen *seen = &end->seen;
    int rung = 0;
    int early = 0;
    int failed = 0;
    unsigned at;
    if (isup_place(end, "+15555550199") != 0) {
        return 1;
    }
    for (at = 0; at < seen->progresses; at++) {
        printf("  isup  out: %u, state %u, ISUP message type %u (%u)\n",
               (unsigned)seen->progress_status[at], (unsigned)seen->progress_state[at],
               (unsigned)seen->progress_isup[at], (unsigned)seen->progress_detail[at]);
        if (seen->progress_state[at] == SIPRAL_CALL_STATE_RINGING && seen->progress_isup[at] == 6u
            && seen->progress_detail[at] == 1u) {
            rung = 1;
        }
        if (seen->progress_state[at] == SIPRAL_CALL_STATE_EARLY_MEDIA
            && seen->progress_isup[at] == 44u && seen->progress_detail[at] == 3u) {
            early = 1;
        }
    }
    printf("  isup  out: answered with ISUP %u, ended by the gateway's BYE: Q.850 %u (%s)\n",
           (unsigned)seen->confirmed_isup, (unsigned)seen->cause_q850, seen->cause_text);
    (void)fflush(stdout);
    if (!rung) {
        failed = isup_says("no 180 rang with an ACM saying the subscriber was free");
    }
    if (!early) {
        failed = isup_says("no 183 brought early media beside a CPG");
    }
    if (!seen->confirmed || seen->confirmed_isup != 9u) {
        failed = isup_says("the call was not answered by a 200 carrying an ANM");
    }
    if (seen->cause_q850 != 31u || strcmp(seen->cause_text, "Normal, unspecified") != 0) {
        failed = isup_says("the end's cause is not the REL's");
    }
    return failed;
}

/* The call refused 486 with a REL. */
static int isup_busy(struct isup_end *end)
{
    struct isup_seen *seen = &end->seen;
    if (isup_place(end, "+15555550198") != 0) {
        return 1;
    }
    printf("  isup  busy: refused %u: Q.850 %u (%s)\n", (unsigned)seen->status_code,
           (unsigned)seen->cause_q850, seen->cause_text);
    (void)fflush(stdout);
    if (seen->status_code != 486u || seen->cause_q850 != 17u
        || strcmp(seen->cause_text, "User busy") != 0) {
        return isup_says("the refusal's cause is not the REL's");
    }
    return 0;
}

static int run_isup(const char *gateway_name, uint16_t port)
{
    struct sockaddr_in gateway;
    struct isup_end end;
    int failed = 0;
    if (resolve(gateway_name, port, &gateway) != 0) {
        printf("cannot resolve %s:%u\n", gateway_name, (unsigned)port);
        return 1;
    }
    if (isup_open(&end, &gateway) != 0) {
        return 1;
    }
    if (sipral_account_register(end.stack, end.account, now_ms()) != SIPRAL_STATUS_OK
        || !isup_until(&end, isup_registered, ISUP_PATIENCE_MS)) {
        isup_close(&end);
        return isup_says("the gateway never took the registration");
    }
    printf("  isup  registered at the gateway %s from %s\n", end.gateway, end.sip_address);
    (void)fflush(stdout);
    failed |= isup_incoming(&end);
    failed |= isup_outgoing(&end);
    failed |= isup_busy(&end);
    if (sipral_account_unregister(end.stack, end.account, now_ms()) == SIPRAL_STATUS_OK) {
        (void)isup_until(&end, isup_unregistered, 5000u);
    }
    isup_close(&end);
    if (!failed) {
        printf("  isup  the caller, the progress and the cause came from the ISUP\n");
    }
    (void)fflush(stdout);
    return failed;
}

int main(int argc, char **argv)
{
    const char *server = argc > 1 ? argv[1] : "kamailio";
    uint16_t port = (uint16_t)(argc > 2 ? atoi(argv[2]) : 5060);
    const char *extension = argc > 3 ? argv[3] : "9000";
    const char *other = argc > 4 ? argv[4] : "9001";
    /* the lab's own account unless something else is named, exactly as the
     * Rust harness does it and for the same reason */
    const char *user = getenv("SIPRAL_USER");
    const char *pass = getenv("SIPRAL_PASS");
    const char *wanted = getenv("SIPRAL_FLOWS");
    /* The phone-to-phone peer: interop/harness/src/main.rs's own
     * SIPRAL_PEER gate, read the same way here so FLOW_PEER_SRTP and
     * FLOW_PEER_DTLS cannot start dialling baresip's accounts from a run
     * that never asked for that peer. */
    const char *peer = getenv("SIPRAL_PEER");
    int for_baresip = peer != NULL && strcmp(peer, "baresip") == 0;
    int robust;
    struct sockaddr_in remote;
    char remote_text[SIPRAL_ADDRESS_BYTES];
    int failed = 0;
    int which;

    if (user == NULL || user[0] == '\0') {
        user = "labuser";
    }
    if (pass == NULL || pass[0] == '\0') {
        pass = "labpass";
    }
    if (port == 0) {
        port = 5060;
    }

    /* the header and the library agree about their own shapes before anything
     * is built on either: a mismatch here is the one failure that would make
     * every line below it meaningless */
    if (sipral_abi_check(SIPRAL_ABI_VERSION_MAJOR, SIPRAL_ABI_VERSION_MINOR)
        != SIPRAL_STATUS_OK) {
        printf("the library does not speak this header's ABI\n");
        return 1;
    }

    listening = strcmp(server, "listen") == 0;
    robust = strcmp(server, "robust") == 0;
    server_for_this_run = server;
    if (!listening && !robust && strcmp(server, "stir") != 0 && strcmp(server, "push") != 0
        && strcmp(server, "isup") != 0) {
        if (resolve(server, port, &remote) != 0
            || address_text(&remote, remote_text, sizeof remote_text) != 0) {
            printf("cannot resolve %s:%u\n", server, (unsigned)port);
            return 1;
        }
        printf("lab: %s:%u at %s, extension %s, as %s\n", server, (unsigned)port,
               remote_text, extension, user);
    }

    /* `g_run_seed`, once, before the loop below ever calls `seeds_for`:
     * pinned by `SIPRAL_HARNESS_SEED` (64 hex digits) so a failing run can be
     * repeated exactly, or drawn fresh from the OS otherwise. Printed either
     * way, so a run that is not pinned can still be told apart from the one
     * before it. */
    {
        const char *pinned = getenv("SIPRAL_HARNESS_SEED");
        char hex[65];
        if (pinned != NULL) {
            if (parse_hex_seed(pinned, g_run_seed) != 0) {
                printf("SIPRAL_HARNESS_SEED is not 64 hex digits: %s\n", pinned);
                return 1;
            }
        } else if (run_entropy(g_run_seed) != 0) {
            printf("cannot draw a run seed from the OS\n");
            return 1;
        }
        seed_hex(g_run_seed, hex);
        printf("seed: %s\n", hex);
    }

    /* `harness-c stir`: two stacks of this library, one signing and one
     * verifying, with nothing between them */
    if (strcmp(server, "stir") == 0) {
        return run_stir();
    }

    /* `harness-c robust <peer> [port]`: the same */
    if (robust) {
        uint16_t peer_port = (uint16_t)(argc > 3 ? atoi(argv[3]) : 5060);
        return run_robust(argc > 2 ? argv[2] : "listener", peer_port == 0 ? 5060u : peer_port);
    }

    /* `harness-c isup <gateway> [port]`: the same */
    if (strcmp(server, "isup") == 0) {
        uint16_t gateway_port = (uint16_t)(argc > 3 ? atoi(argv[3]) : 5070);
        return run_isup(argc > 2 ? argv[2] : "127.0.0.1", gateway_port == 0 ? 5070u : gateway_port);
    }

    /* `harness-c push <gateway> [port]`: the same */
    if (strcmp(server, "push") == 0) {
        uint16_t gateway_port = (uint16_t)(argc > 3 ? atoi(argv[3]) : 5060);
        return run_push(argc > 2 ? argv[2] : "pushgw", gateway_port == 0 ? 5060u : gateway_port,
                        user, pass);
    }

    /* `harness-c listen <server> [port]`: the words move one to the right */
    if (listening) {
        uint16_t listen_port = (uint16_t)(argc > 3 ? atoi(argv[3]) : 5060);
        return run_listen(argc > 2 ? argv[2] : "asterisk",
                          listen_port == 0 ? 5060u : listen_port, user, pass);
    }

    for (which = 0; which < (int)FLOW_COUNT; which++) {
        struct endpoint end;
        enum flow flow = (enum flow)which;
        const char *flow_user = user;
        const char *flow_pass = pass;
        int outcome;

        if (wanted != NULL && wanted[0] != '\0' && !selected(wanted, flow_key(flow))) {
            continue;
        }
        if (!runs_against(flow, server, for_baresip)) {
            continue;
        }
        account_for(flow, server, &flow_user, &flow_pass);
        stun_for_this_flow = flow == FLOW_NAT || flow == FLOW_NAT_INCOMING || flow == FLOW_ICE_NAT
                                     || flow == FLOW_NAT_MOVE || flow == FLOW_NAT_LOSE
                                 ? getenv("SIPRAL_STUN_SERVER")
                                 : NULL;
        calling_a_peer = flow == FLOW_ICE_NAT;
        codecs_for_this_flow = flow == FLOW_G729 ? "G729" : NULL;
        held_audio_for_this_flow = flow == FLOW_HOLD_APPLICATION
                                       ? (uint32_t)SIPRAL_HELD_AUDIO_APPLICATION
                                       : 0u;
        realms_for_this_flow = flow == FLOW_TWO_REALMS ? LAB_REALMS : NULL;
        account_srtp_for_this_flow = flow == FLOW_ACCOUNT_SDES
                                         ? (uint32_t)SIPRAL_SRTP_REQUIRED
                                     : flow == FLOW_ACCOUNT_DTLS
                                         ? (uint32_t)SIPRAL_SRTP_DTLS_REQUIRED
                                     : flow == FLOW_ACCOUNT_OFF ? (uint32_t)SIPRAL_SRTP_NOT_OFFERED
                                                                : 0u;
        turn_for_this_flow = NULL;
        turn_user_for_this_flow = NULL;
        turn_password_for_this_flow = NULL;
        turn_transport_for_this_flow = 0;
        if (flow == FLOW_ICE_NAT) {
            /* interop/harness/src/ice_nat.rs's own three variables: the
             * callee behind the other NAT reads the same ones */
            const char *turn = getenv("SIPRAL_TURN_SERVER");
            const char *over = getenv("SIPRAL_TURN_TRANSPORT");
            if (over != NULL && strcmp(over, "tcp") == 0) {
                turn_transport_for_this_flow = SIPRAL_TRANSPORT_TCP;
            } else if (over != NULL && over[0] != '\0' && strcmp(over, "udp") != 0) {
                printf("  FAIL  %s — SIPRAL_TURN_TRANSPORT is %s, and this harness reaches a "
                       "TURN server over udp or tcp: it carries no TLS of its own\n",
                       flow_name(flow), over);
                failed++;
                continue;
            }
            if (turn != NULL && turn[0] != '\0') {
                turn_for_this_flow = turn;
                turn_user_for_this_flow = getenv("SIPRAL_TURN_USER");
                turn_password_for_this_flow = getenv("SIPRAL_TURN_PASSWORD");
                if (turn_user_for_this_flow == NULL || turn_password_for_this_flow == NULL) {
                    printf("  FAIL  %s — SIPRAL_TURN_SERVER needs SIPRAL_TURN_USER and "
                           "SIPRAL_TURN_PASSWORD\n",
                           flow_name(flow));
                    failed++;
                    continue;
                }
            }
            /* the caller, as the Rust harness names it: the callee answers
             * whoever calls */
            flow_user = "caller";
        }

        trouble[0] = '\0';
        if (open_endpoint(&end, (unsigned)which, server, &remote, flow_user, flow_pass)
            != 0) {
            printf("  FAIL  %s — %s\n", flow_name(flow), trouble);
            failed++;
            continue;
        }
        outcome = run_flow(flow, &end, server, extension, other);
        if (outcome == 0 && !audio_holds(&end, flow)) {
            outcome = -1;
        }
        finish(&end);

        if (outcome == 0) {
            if (flow == FLOW_REGISTER) {
                printf("  pass  %s\n", flow_name(flow));
            } else if (end.seen.media_secured) {
                printf("  pass  %s   (%u sent, %u back, %u audible, %u refused; SRTP %s)\n",
                       flow_name(flow), end.sent, end.received, end.audible,
                       end.refused, suite_name(end.seen.secured_suite));
            } else {
                printf("  pass  %s   (%u sent, %u back, %u audible, %u refused)\n",
                       flow_name(flow), end.sent, end.received, end.audible,
                       end.refused);
            }
        } else {
            printf("  FAIL  %s — %s\n", flow_name(flow),
                   trouble[0] != '\0' ? trouble : "no reason was recorded");
            failed++;
        }
        close_endpoint(&end);
    }

    /* this lab's own echo extension (interop/asterisk's 9008) exists only on
     * Asterisk, the same reason the SDES and codec-change flows above are
     * gated to it. Two calls placed on one account, which `enum flow` and
     * `run_flow` have no shape for -- see `run_join`'s own documentation --
     * so this is driven outside that dispatch entirely, the way
     * interop/harness/src/main.rs's own `join::run` is. */
    if (strcmp(server, "asterisk") == 0
        && (wanted == NULL || wanted[0] == '\0' || selected(wanted, "join"))) {
        if (run_join(server, &remote, user, pass) != 0) {
            failed++;
        }
    }

    if (failed == 0) {
        printf("every flow passed\n");
        return 0;
    }
    printf("%d flow(s) failed\n", failed);
    return 1;
}

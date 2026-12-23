/* SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
 * Copyright (c) 2026 Sipral
 *
 * Hand-written shim beside the generated sipral_jni.c. The generated
 * binding passes structs a caller part-fills with buffers as bare
 * addresses (`packet: Long`), which Kotlin cannot build
 * (bindings/kotlin/README.md, docs/08-ffi.md). This file builds them from
 * plain byte arrays so org.sipral.idiomatic stays pure Kotlin.
 *
 * Each entry point builds its sipral_media_packet_t (two for
 * sipral_media_mix) on the C stack over Java arrays the caller owns and
 * copies the results back; no pointer is kept past the call, as in
 * sipral_jni.c. The same is done below for sipral_path_candidate_t and
 * sipral_transmit_t.
 */

#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "sipral.h"

/* Fill one sipral_media_packet_t over the caller's pinned data and
 * destination buffers, run `fetch`, and copy `len`, `destination_len` and
 * `protocol` into `outLen`, as many as it has room for. Returns the
 * status. */
static jint
run_packet_call(JNIEnv *env, jbyteArray outData, jbyteArray outDestination, jlongArray outLen,
    sipral_status_t (*fetch)(sipral_media_packet_t *, void *), void *arg)
{
    sipral_media_packet_t packet;
    jbyte *data_buf;
    jsize data_cap;
    jbyte *dest_buf = NULL;
    jsize dest_cap = 0;
    sipral_status_t status;
    jlong lens[3];
    jsize room;

    memset(&packet, 0, sizeof packet);
    packet.size = sizeof packet;

    data_cap = (*env)->GetArrayLength(env, outData);
    data_buf = (*env)->GetByteArrayElements(env, outData, NULL);
    if (data_buf == NULL) {
        return (jint)-1;
    }
    packet.data = (uint8_t *)data_buf;
    packet.capacity = (size_t)data_cap;

    if (outDestination != NULL) {
        dest_cap = (*env)->GetArrayLength(env, outDestination);
        dest_buf = (*env)->GetByteArrayElements(env, outDestination, NULL);
        if (dest_buf == NULL) {
            (*env)->ReleaseByteArrayElements(env, outData, data_buf, JNI_ABORT);
            return (jint)-1;
        }
        packet.destination = (char *)dest_buf;
        packet.destination_capacity = (size_t)dest_cap;
    }

    status = fetch(&packet, arg);

    (*env)->ReleaseByteArrayElements(env, outData, data_buf, 0);
    if (dest_buf != NULL) {
        (*env)->ReleaseByteArrayElements(env, outDestination, dest_buf, 0);
    }

    lens[0] = (jlong)packet.len;
    lens[1] = (jlong)packet.destination_len;
    lens[2] = (jlong)packet.protocol;
    room = (*env)->GetArrayLength(env, outLen);
    (*env)->SetLongArrayRegion(env, outLen, 0, room < 3 ? room : 3, lens);
    return (jint)status;
}

struct capture_args {
    sipral_handle_t media;
    uint64_t now_ms;
    const int16_t *samples;
    size_t sample_count;
};

static sipral_status_t
capture_fetch(sipral_media_packet_t *packet, void *raw)
{
    struct capture_args *args = (struct capture_args *)raw;
    return sipral_media_capture(args->media, args->now_ms, args->samples, args->sample_count, packet);
}

JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_mediaCapture(JNIEnv *env, jclass cls,
    jlong media, jlong nowMs, jshortArray samples, jbyteArray outData, jbyteArray outDestination, jlongArray outLen)
{
    struct capture_args args;
    jshort *samples_data;
    jsize sample_count;
    jint status;

    (void)cls;
    sample_count = (*env)->GetArrayLength(env, samples);
    samples_data = (*env)->GetShortArrayElements(env, samples, NULL);
    if (samples_data == NULL) {
        return (jint)-1;
    }
    args.media = (sipral_handle_t)media;
    args.now_ms = (uint64_t)nowMs;
    args.samples = (const int16_t *)samples_data;
    args.sample_count = (size_t)sample_count;
    status = run_packet_call(env, outData, outDestination, outLen, capture_fetch, &args);
    (*env)->ReleaseShortArrayElements(env, samples, samples_data, JNI_ABORT);
    return status;
}

/* One sipral_media_packet_t over caller-owned arrays, for the entry point
 * that fills two at once and so cannot use run_packet_call. */
struct pinned_packet {
    sipral_media_packet_t packet;
    jbyteArray data;
    jbyte *data_buf;
    jbyteArray destination;
    jbyte *dest_buf;
};

/* Pin `outData` (and `outDestination`, when not null) under `pinned`'s
 * packet. Returns 0, or -1 with nothing left pinned. */
static int
pin_packet(JNIEnv *env, struct pinned_packet *pinned, jbyteArray outData,
    jbyteArray outDestination)
{
    memset(pinned, 0, sizeof *pinned);
    pinned->packet.size = sizeof pinned->packet;
    pinned->data = outData;
    pinned->data_buf = (*env)->GetByteArrayElements(env, outData, NULL);
    if (pinned->data_buf == NULL) {
        return -1;
    }
    pinned->packet.data = (uint8_t *)pinned->data_buf;
    pinned->packet.capacity = (size_t)(*env)->GetArrayLength(env, outData);
    if (outDestination != NULL) {
        pinned->destination = outDestination;
        pinned->dest_buf = (*env)->GetByteArrayElements(env, outDestination, NULL);
        if (pinned->dest_buf == NULL) {
            (*env)->ReleaseByteArrayElements(env, outData, pinned->data_buf, JNI_ABORT);
            return -1;
        }
        pinned->packet.destination = (char *)pinned->dest_buf;
        pinned->packet.destination_capacity =
            (size_t)(*env)->GetArrayLength(env, outDestination);
    }
    return 0;
}

/* Copy what the library wrote back into the arrays, and the lengths into
 * `outLen` as run_packet_call does. */
static void
unpin_packet(JNIEnv *env, struct pinned_packet *pinned, jlongArray outLen)
{
    jlong lens[3];
    jsize room;

    (*env)->ReleaseByteArrayElements(env, pinned->data, pinned->data_buf, 0);
    if (pinned->dest_buf != NULL) {
        (*env)->ReleaseByteArrayElements(env, pinned->destination, pinned->dest_buf, 0);
    }
    lens[0] = (jlong)pinned->packet.len;
    lens[1] = (jlong)pinned->packet.destination_len;
    lens[2] = (jlong)pinned->packet.protocol;
    room = (*env)->GetArrayLength(env, outLen);
    (*env)->SetLongArrayRegion(env, outLen, 0, room < 3 ? room : 3, lens);
}

/* sipral_media_mix: a microphone frame into each of two joined calls, and
 * what their far ends sent into `local`. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_mediaMix(JNIEnv *env, jclass cls,
    jlong mediaA, jlong mediaB, jlong nowMs, jshortArray mic, jshortArray local,
    jbyteArray outDataA, jbyteArray outDestinationA, jlongArray outLenA,
    jbyteArray outDataB, jbyteArray outDestinationB, jlongArray outLenB)
{
    struct pinned_packet a;
    struct pinned_packet b;
    jshort *mic_buf;
    jshort *local_buf;
    sipral_status_t status;

    (void)cls;
    mic_buf = (*env)->GetShortArrayElements(env, mic, NULL);
    if (mic_buf == NULL) {
        return (jint)-1;
    }
    local_buf = (*env)->GetShortArrayElements(env, local, NULL);
    if (local_buf == NULL) {
        (*env)->ReleaseShortArrayElements(env, mic, mic_buf, JNI_ABORT);
        return (jint)-1;
    }
    if (pin_packet(env, &a, outDataA, outDestinationA) != 0) {
        (*env)->ReleaseShortArrayElements(env, local, local_buf, JNI_ABORT);
        (*env)->ReleaseShortArrayElements(env, mic, mic_buf, JNI_ABORT);
        return (jint)-1;
    }
    if (pin_packet(env, &b, outDataB, outDestinationB) != 0) {
        unpin_packet(env, &a, outLenA);
        (*env)->ReleaseShortArrayElements(env, local, local_buf, JNI_ABORT);
        (*env)->ReleaseShortArrayElements(env, mic, mic_buf, JNI_ABORT);
        return (jint)-1;
    }
    status = sipral_media_mix((sipral_handle_t)mediaA, (sipral_handle_t)mediaB,
        (uint64_t)nowMs, (const int16_t *)mic_buf, (size_t)(*env)->GetArrayLength(env, mic),
        (int16_t *)local_buf, (size_t)(*env)->GetArrayLength(env, local), &a.packet, &b.packet);
    unpin_packet(env, &b, outLenB);
    unpin_packet(env, &a, outLenA);
    (*env)->ReleaseShortArrayElements(env, local, local_buf, 0);
    (*env)->ReleaseShortArrayElements(env, mic, mic_buf, JNI_ABORT);
    return (jint)status;
}

struct media_now_args {
    sipral_handle_t media;
    uint64_t now_ms;
};

static sipral_status_t
poll_rtcp_fetch(sipral_media_packet_t *packet, void *raw)
{
    struct media_now_args *args = (struct media_now_args *)raw;
    return sipral_media_poll_rtcp(args->media, args->now_ms, packet);
}

JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_mediaPollRtcp(JNIEnv *env, jclass cls,
    jlong media, jlong nowMs, jbyteArray outData, jbyteArray outDestination, jlongArray outLen)
{
    struct media_now_args args;

    (void)cls;
    args.media = (sipral_handle_t)media;
    args.now_ms = (uint64_t)nowMs;
    return run_packet_call(env, outData, outDestination, outLen, poll_rtcp_fetch, &args);
}

static sipral_status_t
poll_transmit_fetch(sipral_media_packet_t *packet, void *raw)
{
    struct media_now_args *args = (struct media_now_args *)raw;
    return sipral_media_poll_transmit(args->media, args->now_ms, packet);
}

JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_mediaPollTransmit(JNIEnv *env, jclass cls,
    jlong media, jlong nowMs, jbyteArray outData, jbyteArray outDestination, jlongArray outLen)
{
    struct media_now_args args;

    (void)cls;
    args.media = (sipral_handle_t)media;
    args.now_ms = (uint64_t)nowMs;
    return run_packet_call(env, outData, outDestination, outLen, poll_transmit_fetch, &args);
}

struct farewell_args {
    sipral_handle_t stack;
    sipral_handle_t out_call;
};

static sipral_status_t
farewell_fetch(sipral_media_packet_t *packet, void *raw)
{
    struct farewell_args *args = (struct farewell_args *)raw;
    return sipral_stack_poll_farewell(args->stack, &args->out_call, packet);
}

JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_stackPollFarewell(JNIEnv *env, jclass cls,
    jlong stack, jbyteArray outData, jbyteArray outDestination, jlongArray outLen, jlongArray outCall)
{
    struct farewell_args args;
    jint status;
    jlong call_slot;

    (void)cls;
    args.stack = (sipral_handle_t)stack;
    args.out_call = 0;
    status = run_packet_call(env, outData, outDestination, outLen, farewell_fetch, &args);
    call_slot = (jlong)args.out_call;
    (*env)->SetLongArrayRegion(env, outCall, 0, 1, &call_slot);
    return status;
}

struct conference_args {
    sipral_handle_t conference;
    sipral_handle_t out_call;
};

static sipral_status_t
conference_fetch(sipral_media_packet_t *packet, void *raw)
{
    struct conference_args *args = (struct conference_args *)raw;
    return sipral_local_conference_poll_transmit(args->conference, &args->out_call, packet);
}

/* sipral_local_conference_poll_transmit: the oldest packet a local
 * conference member owes its far end, with its call in outCall. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_localConferencePollTransmit(JNIEnv *env, jclass cls,
    jlong conference, jbyteArray outData, jbyteArray outDestination, jlongArray outLen, jlongArray outCall)
{
    struct conference_args args;
    jint status;
    jlong call_slot;

    (void)cls;
    args.conference = (sipral_handle_t)conference;
    args.out_call = 0;
    status = run_packet_call(env, outData, outDestination, outLen, conference_fetch, &args);
    call_slot = (jlong)args.out_call;
    (*env)->SetLongArrayRegion(env, outCall, 0, 1, &call_slot);
    return status;
}

static sipral_status_t
poll_text_fetch(sipral_media_packet_t *packet, void *raw)
{
    struct media_now_args *args = (struct media_now_args *)raw;
    return sipral_media_poll_text(args->media, args->now_ms, packet);
}

/* sipral_media_poll_text: the next datagram due on the text socket. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_mediaPollText(JNIEnv *env, jclass cls,
    jlong media, jlong nowMs, jbyteArray outData, jbyteArray outDestination, jlongArray outLen)
{
    struct media_now_args args;

    (void)cls;
    args.media = (sipral_handle_t)media;
    args.now_ms = (uint64_t)nowMs;
    return run_packet_call(env, outData, outDestination, outLen, poll_text_fetch, &args);
}

struct recording_args {
    sipral_handle_t media;
    uint32_t far_end;
};

static sipral_status_t
poll_recording_fetch(sipral_media_packet_t *packet, void *raw)
{
    struct recording_args *args = (struct recording_args *)raw;
    return sipral_media_poll_recording(args->media, packet, &args->far_end);
}

/* sipral_media_poll_recording: the next copy for the recording server,
 * with its socket (0 this end's, 1 the far end's) in `outFarEnd`. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_mediaPollRecording(JNIEnv *env, jclass cls,
    jlong media, jbyteArray outData, jbyteArray outDestination, jlongArray outLen, jlongArray outFarEnd)
{
    struct recording_args args;
    jint status;
    jlong far_end;

    (void)cls;
    args.media = (sipral_handle_t)media;
    args.far_end = 0;
    status = run_packet_call(env, outData, outDestination, outLen, poll_recording_fetch, &args);
    far_end = (jlong)args.far_end;
    (*env)->SetLongArrayRegion(env, outFarEnd, 0, 1, &far_end);
    return status;
}

/* sipral_media_path_candidate_at: both address buffers are the caller's,
 * and `outNumbers` comes back as [priority, kind, outcome, code,
 * local_kind, remote_kind, local_len, remote_len]. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralMediaNative_mediaPathCandidateAt(JNIEnv *env, jclass cls,
    jlong media, jlong index, jbyteArray outLocal, jbyteArray outRemote, jlongArray outNumbers)
{
    sipral_path_candidate_t path;
    jbyte *local_buf;
    jbyte *remote_buf;
    sipral_status_t status;
    jlong numbers[8];

    (void)cls;
    memset(&path, 0, sizeof path);
    path.size = sizeof path;

    local_buf = (*env)->GetByteArrayElements(env, outLocal, NULL);
    if (local_buf == NULL) {
        return (jint)-1;
    }
    remote_buf = (*env)->GetByteArrayElements(env, outRemote, NULL);
    if (remote_buf == NULL) {
        (*env)->ReleaseByteArrayElements(env, outLocal, local_buf, JNI_ABORT);
        return (jint)-1;
    }
    path.local = (char *)local_buf;
    path.local_capacity = (size_t)(*env)->GetArrayLength(env, outLocal);
    path.remote = (char *)remote_buf;
    path.remote_capacity = (size_t)(*env)->GetArrayLength(env, outRemote);

    status = sipral_media_path_candidate_at((sipral_handle_t)media, (size_t)index, &path);

    (*env)->ReleaseByteArrayElements(env, outRemote, remote_buf, 0);
    (*env)->ReleaseByteArrayElements(env, outLocal, local_buf, 0);

    numbers[0] = (jlong)path.priority;
    numbers[1] = (jlong)path.kind;
    numbers[2] = (jlong)path.outcome;
    numbers[3] = (jlong)path.code;
    numbers[4] = (jlong)path.local_kind;
    numbers[5] = (jlong)path.remote_kind;
    numbers[6] = (jlong)path.local_len;
    numbers[7] = (jlong)path.remote_len;
    (*env)->SetLongArrayRegion(env, outNumbers, 0, 8, numbers);
    return (jint)status;
}

/* sipral_stack_poll_transmit: sipral_transmit_t has the same gap in
 * SipralAbi.kt as sipral_media_packet_t. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralSignalNative_stackPollTransmit(JNIEnv *env, jclass cls,
    jlong stack, jbyteArray outData, jbyteArray outDestination, jlongArray outLen)
{
    sipral_transmit_t transmit;
    jbyte *data_buf;
    jsize data_cap;
    jbyte *dest_buf;
    jsize dest_cap;
    sipral_status_t status;
    jlong lens[4];
    jsize room;

    (void)cls;
    memset(&transmit, 0, sizeof transmit);
    transmit.size = sizeof transmit;

    data_cap = (*env)->GetArrayLength(env, outData);
    data_buf = (*env)->GetByteArrayElements(env, outData, NULL);
    if (data_buf == NULL) {
        return (jint)-1;
    }
    transmit.data = (uint8_t *)data_buf;
    transmit.capacity = (size_t)data_cap;

    dest_cap = (*env)->GetArrayLength(env, outDestination);
    dest_buf = (*env)->GetByteArrayElements(env, outDestination, NULL);
    if (dest_buf == NULL) {
        (*env)->ReleaseByteArrayElements(env, outData, data_buf, JNI_ABORT);
        return (jint)-1;
    }
    transmit.destination = (char *)dest_buf;
    transmit.destination_capacity = (size_t)dest_cap;
    /* transmit.source left empty: only used where the caller's socket is
     * unconnected and needs no source address (loopback tests, the lab
     * agent). */

    status = sipral_stack_poll_transmit((sipral_handle_t)stack, &transmit);

    (*env)->ReleaseByteArrayElements(env, outData, data_buf, 0);
    (*env)->ReleaseByteArrayElements(env, outDestination, dest_buf, 0);

    /* the transport fourth, for a caller with room: a recording session's
     * connection is not the main one */
    lens[0] = (jlong)transmit.len;
    lens[1] = (jlong)transmit.destination_len;
    lens[2] = (jlong)transmit.protocol;
    lens[3] = (jlong)transmit.transport;
    room = (*env)->GetArrayLength(env, outLen);
    (*env)->SetLongArrayRegion(env, outLen, 0, room < 4 ? room : 4, lens);
    return (jint)status;
}

/* sipral_stack_poll_stun: here the source matters, since it names the
 * media socket the request must leave from. All three buffers are the
 * caller's; `outLen` comes back as [len, destination_len, source_len,
 * protocol], as many as fit, the last saying datagram or bytes for a TURN
 * connection over TCP or TLS. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralSignalNative_stackPollStun(JNIEnv *env, jclass cls,
    jlong stack, jbyteArray outData, jbyteArray outDestination, jbyteArray outSource,
    jlongArray outLen)
{
    sipral_transmit_t transmit;
    jbyte *data_buf;
    jbyte *dest_buf;
    jbyte *source_buf;
    sipral_status_t status;
    jlong lens[4];
    jsize room;

    (void)cls;
    memset(&transmit, 0, sizeof transmit);
    transmit.size = sizeof transmit;

    data_buf = (*env)->GetByteArrayElements(env, outData, NULL);
    if (data_buf == NULL) {
        return (jint)-1;
    }
    dest_buf = (*env)->GetByteArrayElements(env, outDestination, NULL);
    if (dest_buf == NULL) {
        (*env)->ReleaseByteArrayElements(env, outData, data_buf, JNI_ABORT);
        return (jint)-1;
    }
    source_buf = (*env)->GetByteArrayElements(env, outSource, NULL);
    if (source_buf == NULL) {
        (*env)->ReleaseByteArrayElements(env, outDestination, dest_buf, JNI_ABORT);
        (*env)->ReleaseByteArrayElements(env, outData, data_buf, JNI_ABORT);
        return (jint)-1;
    }
    transmit.data = (uint8_t *)data_buf;
    transmit.capacity = (size_t)(*env)->GetArrayLength(env, outData);
    transmit.destination = (char *)dest_buf;
    transmit.destination_capacity = (size_t)(*env)->GetArrayLength(env, outDestination);
    transmit.source = (char *)source_buf;
    transmit.source_capacity = (size_t)(*env)->GetArrayLength(env, outSource);

    status = sipral_stack_poll_stun((sipral_handle_t)stack, &transmit);

    (*env)->ReleaseByteArrayElements(env, outSource, source_buf, 0);
    (*env)->ReleaseByteArrayElements(env, outDestination, dest_buf, 0);
    (*env)->ReleaseByteArrayElements(env, outData, data_buf, 0);

    lens[0] = (jlong)transmit.len;
    lens[1] = (jlong)transmit.destination_len;
    lens[2] = (jlong)transmit.source_len;
    lens[3] = (jlong)transmit.protocol;
    room = (*env)->GetArrayLength(env, outLen);
    (*env)->SetLongArrayRegion(env, outLen, 0, room < 4 ? room : 4, lens);
    return (jint)status;
}

/* sipral_stack_transport_bind for the main transport, rebound at `local`
 * after a network change. The remote is NULL, a datagram transport's
 * "none": the generated shim would turn an empty array into a pointer the
 * stack reads as an address and refuses. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralSignalNative_stackTransportRebind(JNIEnv *env, jclass cls,
    jlong stack, jbyteArray local, jlong nowMs)
{
    jbyte *local_buf;
    jsize local_len;
    sipral_status_t status;

    (void)cls;
    local_len = (*env)->GetArrayLength(env, local);
    local_buf = (*env)->GetByteArrayElements(env, local, NULL);
    if (local_buf == NULL) {
        return (jint)-1;
    }
    status = sipral_stack_transport_bind((sipral_handle_t)stack, SIPRAL_TRANSPORT_MAIN, 0,
        (const char *)local_buf, (size_t)local_len, NULL, 0, (uint64_t)nowMs, NULL);
    (*env)->ReleaseByteArrayElements(env, local, local_buf, JNI_ABORT);
    return (jint)status;
}

/* Video (SipralVideoNative.kt). Frames and datagrams cross in direct
 * buffers, so the library reads and writes them where the codec and the
 * socket do. */

/* A direct buffer's address, or NULL when `room` octets from `offset` are
 * not in it. */
static uint8_t *
direct_octets(JNIEnv *env, jobject buffer, jlong offset, jlong room)
{
    uint8_t *start = (uint8_t *)(*env)->GetDirectBufferAddress(env, buffer);

    if (start == NULL || offset < 0 || room < 0
        || offset > (*env)->GetDirectBufferCapacity(env, buffer) - room) {
        return NULL;
    }
    return start + offset;
}

/* One sipral_video_packet_t over `outData` and `outDestination`, filled by
 * the video at `video`, or by the stack at `stack` when that is not zero.
 * `out` comes back as [len, destination_len, next_poll_in_ms, has_deadline,
 * control, call]. */
static jint
video_packet(JNIEnv *env, jlong stack, jlong video, jlong now_ms, jobject outData,
    jbyteArray outDestination, jlongArray out)
{
    sipral_video_packet_t packet;
    sipral_handle_t call = 0;
    sipral_status_t status;
    jbyte *destination;
    jlong said[6];

    memset(&packet, 0, sizeof packet);
    packet.size = sizeof packet;
    packet.data = direct_octets(env, outData, 0, 0);
    if (packet.data == NULL) {
        return (jint)SIPRAL_STATUS_INVALID_ARGUMENT;
    }
    packet.capacity = (size_t)(*env)->GetDirectBufferCapacity(env, outData);
    destination = (*env)->GetByteArrayElements(env, outDestination, NULL);
    if (destination == NULL) {
        return (jint)-1;
    }
    packet.destination = (char *)destination;
    packet.destination_capacity = (size_t)(*env)->GetArrayLength(env, outDestination);

    if (stack != 0) {
        status = sipral_stack_poll_video_farewell((sipral_handle_t)stack, &call, &packet);
    } else {
        status = sipral_video_poll_transmit((sipral_handle_t)video, (uint64_t)now_ms, &packet);
    }

    (*env)->ReleaseByteArrayElements(env, outDestination, destination, 0);
    said[0] = (jlong)packet.len;
    said[1] = (jlong)packet.destination_len;
    said[2] = (jlong)packet.next_poll_in_ms;
    said[3] = (jlong)packet.has_deadline;
    said[4] = (jlong)packet.control;
    said[5] = (jlong)call;
    (*env)->SetLongArrayRegion(env, out, 0, 6, said);
    return (jint)status;
}

JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralVideoNative_pollTransmit(JNIEnv *env, jclass cls, jlong video,
    jlong nowMs, jobject outData, jbyteArray outDestination, jlongArray out)
{
    (void)cls;
    return video_packet(env, 0, video, nowMs, outData, outDestination, out);
}

JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralVideoNative_pollFarewell(JNIEnv *env, jclass cls, jlong stack,
    jobject outData, jbyteArray outDestination, jlongArray out)
{
    (void)cls;
    return video_packet(env, stack, 0, 0, outData, outDestination, out);
}

/* sipral_video_next: `out` comes back as [len, kind, keyframe, timestamp,
 * arrived_ms, after_loss]. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralVideoNative_next(JNIEnv *env, jclass cls, jlong video,
    jobject outData, jlongArray out)
{
    sipral_video_frame_t frame;
    sipral_status_t status;
    jlong said[6];

    (void)cls;
    memset(&frame, 0, sizeof frame);
    frame.size = sizeof frame;
    frame.data = direct_octets(env, outData, 0, 0);
    if (frame.data == NULL) {
        return (jint)SIPRAL_STATUS_INVALID_ARGUMENT;
    }
    frame.capacity = (size_t)(*env)->GetDirectBufferCapacity(env, outData);
    status = sipral_video_next((sipral_handle_t)video, &frame);
    said[0] = (jlong)frame.len;
    said[1] = (jlong)frame.kind;
    said[2] = (jlong)frame.keyframe;
    said[3] = (jlong)frame.timestamp;
    said[4] = (jlong)frame.arrived_ms;
    said[5] = (jlong)frame.after_loss;
    (*env)->SetLongArrayRegion(env, out, 0, 6, said);
    return (jint)status;
}

/* sipral_video_send_frame over `length` octets of `data` from `offset`. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralVideoNative_sendFrame(JNIEnv *env, jclass cls, jlong video,
    jobject data, jint offset, jint length, jlong capturedMs)
{
    const uint8_t *frame = direct_octets(env, data, offset, length);
    uint32_t packets = 0;

    (void)cls;
    if (frame == NULL) {
        return (jint)SIPRAL_STATUS_INVALID_ARGUMENT;
    }
    return (jint)sipral_video_send_frame((sipral_handle_t)video, frame, (size_t)length,
        (uint64_t)capturedMs, &packets);
}

/* sipral_video_receive over the first `length` octets of `data`. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralVideoNative_receive(JNIEnv *env, jclass cls, jlong video,
    jobject data, jint length, jbyteArray from, jlong nowMs)
{
    const uint8_t *datagram = direct_octets(env, data, 0, length);
    uint32_t taken = 0;
    jbyte *from_buf;
    sipral_status_t status;

    (void)cls;
    if (datagram == NULL) {
        return (jint)SIPRAL_STATUS_INVALID_ARGUMENT;
    }
    from_buf = (*env)->GetByteArrayElements(env, from, NULL);
    if (from_buf == NULL) {
        return (jint)-1;
    }
    status = sipral_video_receive((sipral_handle_t)video, datagram, (size_t)length,
        (const char *)from_buf, (size_t)(*env)->GetArrayLength(env, from), (uint64_t)nowMs,
        &taken);
    (*env)->ReleaseByteArrayElements(env, from, from_buf, JNI_ABORT);
    return (jint)status;
}

/* sipral_call_move_video. `publicAddress` is null for a socket seen from
 * outside as it is: the generated shim has no way to say so. */
JNIEXPORT jint JNICALL
Java_org_sipral_idiomatic_SipralVideoNative_moveVideo(JNIEnv *env, jclass cls, jlong stack,
    jlong call, jbyteArray address, jbyteArray publicAddress)
{
    jbyte *address_buf;
    jbyte *public_buf = NULL;
    jsize public_len = 0;
    sipral_status_t status;

    (void)cls;
    address_buf = (*env)->GetByteArrayElements(env, address, NULL);
    if (address_buf == NULL) {
        return (jint)-1;
    }
    if (publicAddress != NULL) {
        public_len = (*env)->GetArrayLength(env, publicAddress);
        public_buf = (*env)->GetByteArrayElements(env, publicAddress, NULL);
        if (public_buf == NULL) {
            (*env)->ReleaseByteArrayElements(env, address, address_buf, JNI_ABORT);
            return (jint)-1;
        }
    }
    status = sipral_call_move_video((sipral_handle_t)stack, (sipral_handle_t)call,
        (const char *)address_buf, (size_t)(*env)->GetArrayLength(env, address),
        (const char *)public_buf, (size_t)public_len);
    if (public_buf != NULL) {
        (*env)->ReleaseByteArrayElements(env, publicAddress, public_buf, JNI_ABORT);
    }
    (*env)->ReleaseByteArrayElements(env, address, address_buf, JNI_ABORT);
    return (jint)status;
}

// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.jvm;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.sipral.idiomatic.CallVideo;
import org.sipral.idiomatic.CallVideoListener;
import org.sipral.idiomatic.VideoFrame;
import org.sipral.idiomatic.VideoSent;

/** What an application's encoder and decoder would see of one call's video,
 * with pictures that only look like H.264. */
final class Pictures implements CallVideoListener {
    static final long WAIT_MS = 15_000;

    final BlockingQueue<byte[]> frames = new LinkedBlockingQueue<>();
    final BlockingQueue<Boolean> wanted = new LinkedBlockingQueue<>();
    final BlockingQueue<Long> bitRates = new LinkedBlockingQueue<>();

    Pictures(CallVideo video) {
        video.setListener(this);
    }

    @Override
    public void onFrame(CallVideo video, VideoFrame frame) {
        byte[] copy = new byte[frame.getData().remaining()];
        frame.getData().get(copy);
        frames.add(copy);
    }

    @Override
    public void onKeyframeWanted(CallVideo video) {
        wanted.add(Boolean.TRUE);
    }

    @Override
    public void onBitRate(CallVideo video, long bitsPerSecond) {
        bitRates.add(bitsPerSecond);
    }

    /** A keyframe. Of 3000 bytes it takes more than a packet: a source is
     * believed after two in a row (RFC 3550 A.1). */
    static byte[] keyframe(int fill) {
        byte[] head = {0, 0, 0, 1, 0x67, 0x42, (byte) 0xe0, 0x1f, 0, 0, 0, 1, 0x68, (byte) 0xce, 0x06, (byte) 0xe2, 0, 0, 0, 1, 0x65};
        byte[] frame = Arrays.copyOf(head, head.length + 3000);
        Arrays.fill(frame, head.length, frame.length, (byte) (fill | 0x80));
        return frame;
    }

    /** Whether {@code frame} comes here within {@code waitMs}. */
    boolean comes(byte[] frame, long waitMs) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMs);
        while (true) {
            byte[] came = frames.poll(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            if (came == null || Arrays.equals(came, frame)) {
                return came != null;
            }
        }
    }

    /** A keyframe {@code sender} is given arrives here as it was sent. */
    void take(CallVideo sender, int fill) throws InterruptedException {
        byte[] frame = keyframe(fill);
        assertSame(VideoSent.QUEUED, SipralJava.sendFrame(sender, ByteBuffer.wrap(frame)));
        assertTrue(comes(frame, WAIT_MS), "picture " + fill + " never came");
    }
}

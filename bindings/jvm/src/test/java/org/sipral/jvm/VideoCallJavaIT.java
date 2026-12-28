// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Calls with video between two stacks on loopback, from plain Java.

package org.sipral.jvm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.util.EnumSet;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Test;
import org.sipral.SipralDirection;
import org.sipral.SipralEventKind;
import org.sipral.SipralException;
import org.sipral.SipralStatus;
import org.sipral.SipralVideoChange;
import org.sipral.SipralVideoCodec;
import org.sipral.idiomatic.CallVideo;
import org.sipral.idiomatic.SipralAccount;
import org.sipral.idiomatic.SipralCall;
import org.sipral.idiomatic.SipralClient;
import org.sipral.idiomatic.VideoOptions;
import org.sipral.idiomatic.VideoSent;

class VideoCallJavaIT {
    private static final long WAIT_MS = Pictures.WAIT_MS;

    /** What becomes of one call's video, in order. */
    private static final class Changes implements AutoCloseable {
        private final BlockingQueue<SipralVideoChange> told = new LinkedBlockingQueue<>();
        private final AutoCloseable listening;

        Changes(SipralCall call) {
            listening = SipralJava.subscribeVideo(call, news -> told.add(news.getChange()));
        }

        /** The next {@code change}, whatever else is told before it. */
        void next(SipralVideoChange change) throws InterruptedException {
            SipralVideoChange heard;
            do {
                heard = told.poll(WAIT_MS, TimeUnit.MILLISECONDS);
                assertNotNull(heard, "never told " + change);
            } while (heard != change);
        }

        @Override
        public void close() throws Exception {
            listening.close();
        }
    }

    private static SipralAwaited<SipralCall> ring(SipralClient alice, SipralClient bob, VideoOptions video) throws Exception {
        SipralAccount line = SipralJava.addAccount(alice, "sip:alice@example.invalid", bob.getBindAddress());
        SipralJava.addAccount(bob, "sip:bob@example.invalid", alice.getBindAddress());
        return SipralJava.awaitNext(
            bob.getEvents(), EnumSet.of(SipralEventKind.INCOMING_CALL), WAIT_MS,
            () -> SipralJava.placeCall(alice, line, "sip:bob@example.invalid", "127.0.0.1", null, video));
    }

    @Test
    void picturesCrossBothWays() throws Exception {
        try (SipralClient alice = SipralJava.open("127.0.0.1"); SipralClient bob = SipralJava.open("127.0.0.1")) {
            SipralAwaited<SipralCall> placed = ring(alice, bob, SipralJava.videoOptions("H264"));
            assertTrue(bob.offersVideo(placed.getEvent().getCall()));
            try (SipralCall callA = placed.getResult();
                 SipralCall callB = SipralJava.answerCall(bob, placed.getEvent(), "127.0.0.1", null, SipralJava.videoOptions());
                 Changes atA = new Changes(callA)) {
                CallVideo videoA = SipralJava.waitVideo(callA, WAIT_MS);
                CallVideo videoB = SipralJava.waitVideo(callB, WAIT_MS);
                assertEquals(SipralVideoCodec.H264.getValue(), videoA.info().getCodec());
                Pictures picturesA = new Pictures(videoA);
                Pictures picturesB = new Pictures(videoB);
                assertNotNull(picturesA.wanted.poll(WAIT_MS, TimeUnit.MILLISECONDS), "no keyframe was asked for");
                SipralJava.waitConfirmed(callB, WAIT_MS);
                picturesB.take(videoA, 1);
                picturesA.take(videoB, 2);

                picturesA.wanted.clear();
                videoB.requestKeyframe();
                assertNotNull(picturesA.wanted.poll(WAIT_MS, TimeUnit.MILLISECONDS), "the keyframe asked for was never heard of");
                videoA.adaptBitRate(900_000);
                assertEquals(300_000L, picturesA.bitRates.poll(WAIT_MS, TimeUnit.MILLISECONDS));

                callA.directVideo(SipralDirection.RECV_ONLY);
                atA.next(SipralVideoChange.CHANGED);
                assertSame(VideoSent.NOT_SENDING, SipralJava.sendFrame(videoA, ByteBuffer.wrap(Pictures.keyframe(3))));
                callA.directVideo(SipralDirection.SEND_RECV);
                atA.next(SipralVideoChange.CHANGED);
                picturesB.take(videoA, 4);
                assertEquals(2L, videoA.statistics().getFramesSent());

                callA.removeVideo();
                atA.next(SipralVideoChange.ENDED);
                assertNull(callA.getVideo());
                assertThrows(TimeoutException.class, () -> SipralJava.waitVideo(callA, 50));
            }
        }
    }

    @Test
    void videoRefusedAndAddedByTheOtherEnd() throws Exception {
        try (SipralClient alice = SipralJava.open("127.0.0.1"); SipralClient bob = SipralJava.open("127.0.0.1")) {
            SipralAwaited<SipralCall> placed = ring(alice, bob, SipralJava.videoOptions());
            try (SipralCall callA = placed.getResult(); Changes atA = new Changes(callA);
                 SipralCall callB = SipralJava.answerCall(bob, placed.getEvent())) {
                atA.next(SipralVideoChange.REFUSED);
                SipralJava.waitConfirmed(callB, WAIT_MS);
                assertNull(callA.getVideo());
                // the offer stands, so the other end may still take it
                long patience = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MS);
                while (true) {
                    try {
                        SipralJava.addVideo(callB);
                        break;
                    } catch (SipralException busy) {
                        assertSame(SipralStatus.WRONG_STATE, busy.getStatus());
                        assertTrue(System.nanoTime() < patience, "video could never be added");
                        Thread.sleep(20);
                    }
                }
                CallVideo videoA = SipralJava.waitVideo(callA, WAIT_MS);
                CallVideo videoB = SipralJava.waitVideo(callB, WAIT_MS);
                Pictures picturesB = new Pictures(videoB);
                assertNotNull(new Pictures(videoA).wanted.poll(WAIT_MS, TimeUnit.MILLISECONDS), "no keyframe was asked for");
                picturesB.take(videoA, 1);
            }
        }
    }
}

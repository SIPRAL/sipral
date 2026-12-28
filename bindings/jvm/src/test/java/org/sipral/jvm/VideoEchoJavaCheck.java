// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// A call with video from Java to the harness's picture echo, which
// SIPRAL_VIDEO_ECHO names: run by scripts/check.sh, which builds it. Maven
// runs the *IT classes alone, against the packaged jar.

package org.sipral.jvm;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.sipral.idiomatic.CallVideo;
import org.sipral.idiomatic.SipralAccount;
import org.sipral.idiomatic.SipralCall;
import org.sipral.idiomatic.SipralClient;
import org.sipral.idiomatic.VideoSent;

class VideoEchoJavaCheck {
    @Test
    void picturesComeBackAsTheyLeft() throws Exception {
        String tool = System.getenv("SIPRAL_VIDEO_ECHO");
        assertNotNull(tool, "SIPRAL_VIDEO_ECHO names the harness: cargo build -p sipral-interop --features video");
        String there;
        try (DatagramSocket spare = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            there = "127.0.0.1:" + spare.getLocalPort();
        }
        Process echo = new ProcessBuilder(tool, "--video-echo", there).redirectErrorStream(true).start();
        try (SipralClient client = SipralJava.open("127.0.0.1"); BufferedReader said = echo.inputReader()) {
            String ready = CompletableFuture.supplyAsync(() -> said.lines().findFirst().orElse(""))
                .get(Pictures.WAIT_MS, TimeUnit.MILLISECONDS);
            assertTrue(ready.startsWith("echoing pictures"), ready);
            SipralAccount line = SipralJava.addAccount(client, "sip:caller@example.invalid", there);
            try (SipralCall call = SipralJava.placeCall(client, line, "sip:echo@" + there, "127.0.0.1", null, SipralJava.videoOptions())) {
                CallVideo video = SipralJava.waitVideo(call, Pictures.WAIT_MS);
                Pictures back = new Pictures(video);
                for (int at = 1; at <= 10; at++) {
                    byte[] frame = Pictures.keyframe(at);
                    // like an encoder, which goes on: the echo drops what comes
                    // before the ACK that brings its call up
                    long patience = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Pictures.WAIT_MS);
                    do {
                        assertTrue(System.nanoTime() < patience, "picture " + at + " never came back");
                        assertSame(VideoSent.QUEUED, SipralJava.sendFrame(video, ByteBuffer.wrap(frame)));
                    } while (!back.comes(frame, 500));
                }
            }
        } finally {
            echo.destroyForcibly().waitFor();
        }
    }
}

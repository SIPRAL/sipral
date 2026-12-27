// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The loopback call of LoopbackCallKotlinIT from plain Java: idiomatic
// classes where their methods are plain, SipralJava for suspend functions,
// defaults and flows. Run by failsafe against the packaged jar.

package org.sipral.jvm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Constructor;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Test;
import org.sipral.Sipral;
import org.sipral.SipralAbiVersion;
import org.sipral.SipralAudioActivation;
import org.sipral.SipralCallState;
import org.sipral.SipralEventKind;
import org.sipral.SipralException;
import org.sipral.SipralHeader;
import org.sipral.SipralStatus;
import org.sipral.SipralStreamStats;
import org.sipral.SipralTransport;
import org.sipral.idiomatic.SipralAccount;
import org.sipral.idiomatic.SipralAudioDevices;
import org.sipral.idiomatic.SipralAudioMode;
import org.sipral.idiomatic.SipralCall;
import org.sipral.idiomatic.SipralClient;
import org.sipral.idiomatic.SipralFarEnd;
import org.sipral.idiomatic.SipralMedia;

class LoopbackCallJavaIT {
    private static final long WAIT_MS = 15_000;

    @Test
    void aCallBetweenTwoStacksOnLoopback() throws Exception {
        try (SipralClient alice = SipralJava.open("127.0.0.1");
             SipralClient bob = SipralJava.open("127.0.0.1", 0, "sipral-jvm-test")) {
            assertEquals(SipralNatives.currentPlatform(), SipralNatives.loaded());

            SipralAccount fromAlice = SipralJava.addAccount(alice, "sip:alice@example.invalid", bob.getBindAddress());
            SipralJava.addAccount(bob, "sip:bob@example.invalid", alice.getBindAddress());

            SipralAwaited<SipralCall> placed = SipralJava.awaitNext(
                bob.getEvents(), EnumSet.of(SipralEventKind.INCOMING_CALL), WAIT_MS,
                () -> SipralJava.placeCall(alice, fromAlice, "sip:bob@example.invalid"));
            try (SipralCall callA = placed.getResult();
                 SipralCall callB = SipralJava.answerCall(bob, placed.getEvent())) {
                CompletableFuture<Void> confirmedA = SipralJava.confirmed(callA, WAIT_MS);
                SipralJava.waitConfirmed(callB, WAIT_MS);
                confirmedA.get(WAIT_MS, TimeUnit.MILLISECONDS);
                assertSame(SipralCallState.CONFIRMED, callA.getState());
                assertSame(SipralCallState.CONFIRMED, callB.getState());

                SipralMedia mediaA = until(() -> callA.getMedia());
                SipralMedia mediaB = until(() -> callB.getMedia());
                until(() -> mediaA.statistics().getPacketsReceived() > 0 ? Boolean.TRUE : null);
                until(() -> mediaB.statistics().getPacketsReceived() > 0 ? Boolean.TRUE : null);
                assertTrue(mediaA.statistics().getPacketsSent() > 0, "alice sent no RTP");
                assertTrue(mediaB.statistics().getPacketsSent() > 0, "bob sent no RTP");
                assertNull(SipralJava.farEndOf(record(0)), "no report yet is not a report of nothing lost");
                assertEquals(new SipralFarEnd(50 / 256.0, 51, 52, 53), SipralJava.farEndOf(record(1)));

                List<Character> digits = new ArrayList<>();
                try (AutoCloseable listening = SipralJava.subscribe(callB.getDigits(), event -> {
                    Character digit = SipralJava.digitOf(event);
                    if (digit != null) {
                        synchronized (digits) {
                            digits.add(digit);
                        }
                    }
                })) {
                    SipralJava.sendDtmf(callA, "7*9");
                    until(() -> {
                        synchronized (digits) {
                            return digits.size() >= 3 ? Boolean.TRUE : null;
                        }
                    });
                }
                synchronized (digits) {
                    assertEquals(List.of('7', '*', '9'), digits);
                }

                callB.hangup();
                SipralJava.waitEnded(callA, WAIT_MS);
                SipralJava.ended(callB, WAIT_MS).get(WAIT_MS, TimeUnit.MILLISECONDS);
                assertTrue(callA.getEnded() && callB.getEnded());

                ExecutionException late = assertThrows(ExecutionException.class,
                    () -> SipralJava.confirmed(callA, 50).get(WAIT_MS, TimeUnit.MILLISECONDS));
                assertTrue(late.getCause() instanceof IllegalStateException, "a call already ended is never confirmed");
            }
            assertThrows(TimeoutException.class, () -> SipralJava.awaitNext(
                bob.getEvents(), EnumSet.of(SipralEventKind.INCOMING_CALL), 100, () -> null));
        }
    }

    /** An account on its own TCP connection beside one on the client's UDP
     * socket, added from Java: its REGISTER reaches a TCP-only registrar over
     * a connection the client opened. */
    @Test
    void theCeilingsAServerRaisesReachTheLibrary() throws Exception {
        try (SipralClient plain = SipralJava.open("127.0.0.1");
             SipralClient roomy = SipralJava.open("127.0.0.1", 0, null, 1_000L, 3_256L)) {
            assertEquals(128L, plain.settings().getMaxDialogs());
            assertEquals(256L, plain.settings().getMaxServerTransactions());
            assertEquals(1_000L, roomy.settings().getMaxDialogs());
            assertEquals(3_256L, roomy.settings().getMaxServerTransactions());
        }
    }

    @Test
    void anAccountOnAConnectionOfItsOwnRegistersOverTcp() throws Exception {
        try (ServerSocket registrar = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
             SipralClient client = SipralJava.open("127.0.0.1")) {
            String address = "127.0.0.1:" + registrar.getLocalPort();
            CompletableFuture<String> register = CompletableFuture.supplyAsync(() -> {
                try (Socket connection = registrar.accept()) {
                    connection.setSoTimeout((int) WAIT_MS);
                    StringBuilder held = new StringBuilder();
                    byte[] buffer = new byte[65536];
                    while (held.indexOf("\r\n\r\n") < 0) {
                        int read = connection.getInputStream().read(buffer);
                        if (read < 0) {
                            break;
                        }
                        held.append(new String(buffer, 0, read, StandardCharsets.UTF_8));
                    }
                    return held.toString();
                } catch (Exception failed) {
                    throw new IllegalStateException(failed);
                }
            });
            SipralAccount account = SipralJava.addAccount(
                client, "sip:alice@example.invalid", address, "sip:example.invalid", null, null, SipralTransport.TCP);
            assertSame(SipralTransport.TCP, account.getStreamProtocol());
            account.register();
            String message = register.get(WAIT_MS, TimeUnit.MILLISECONDS);
            assertTrue(message.startsWith("REGISTER "), message);
            assertTrue(message.contains("Via: SIP/2.0/TCP "), message);
            assertTrue(message.contains(";transport=tcp"), message);
        }
    }

    /** An account added from Java with its {@code +sip.instance} and a header
     * field of its own: both are on the REGISTER a registrar on loopback
     * receives. Refused with a 503 twice, it waits within the 30 seconds its
     * registration was limited to, where RFC 5626 §4.5's second wait is 60
     * to 120. */
    @Test
    void anAccountsInstanceAndHeadersReachItsRegister() throws Exception {
        try (DatagramSocket registrar = new DatagramSocket(0, InetAddress.getLoopbackAddress());
             SipralClient client = SipralJava.open("127.0.0.1")) {
            String instance = "urn:uuid:0f9e8d7c-6b5a-4c3d-8e2f-1a0b9c8d7e6f";
            SipralAccount account = SipralJava.addAccount(
                client, "sip:alice@example.invalid", "127.0.0.1:" + registrar.getLocalPort(), "sip:example.invalid",
                null, null, null, null, List.of(), null, null, false, instance,
                List.of(new SipralHeader("X-Device-Class", "server")), false, 0L, 30L);
            List<String> registers = new CopyOnWriteArrayList<>();
            CompletableFuture.runAsync(() -> refuse(registrar, registers));
            BlockingQueue<Long> waits = new LinkedBlockingQueue<>();
            try (AutoCloseable listening = SipralJava.subscribe(client.getEvents(), event -> {
                long wait = event.getPayload().getRegistration().getRetryInMs();
                if (wait > 0) {
                    waits.add(wait);
                }
            })) {
                account.register();
                assertTrue(waits.poll(WAIT_MS, TimeUnit.MILLISECONDS) != null, "the first refusal was not told");
                account.register();
                Long second = waits.poll(WAIT_MS, TimeUnit.MILLISECONDS);
                assertTrue(second != null && second >= 15_000 && second <= 30_000, "the second wait is " + second + " ms");
            }
            String message = registers.get(0);
            assertTrue(message.startsWith("REGISTER "), message);
            assertTrue(message.contains(";+sip.instance=\"<" + instance + ">\""), message);
            assertTrue(message.contains("\r\nX-Device-Class: server\r\n"), message);
        }
    }

    /** Answers 503 to every REGISTER {@code registrar} receives, keeping it
     * in {@code registers}, until the socket is closed. */
    private static void refuse(DatagramSocket registrar, List<String> registers) {
        byte[] buffer = new byte[65536];
        while (!registrar.isClosed()) {
            try {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                registrar.receive(packet);
                String register = new String(packet.getData(), 0, packet.getLength(), StandardCharsets.UTF_8);
                registers.add(register);
                StringBuilder answer = new StringBuilder("SIP/2.0 503 Service Unavailable\r\n");
                for (String line : register.split("\r\n")) {
                    if (line.matches("(Via|From|Call-ID|CSeq): .*")) {
                        answer.append(line).append("\r\n");
                    } else if (line.startsWith("To: ")) {
                        answer.append(line).append(";tag=registrar\r\n");
                    }
                }
                byte[] bytes = answer.append("Content-Length: 0\r\n\r\n").toString().getBytes(StandardCharsets.UTF_8);
                registrar.send(new DatagramPacket(bytes, bytes.length, packet.getSocketAddress()));
            } catch (IOException closed) {
                return;
            }
        }
    }

    /** Account realms reach the library one per line from Java: a realm
     * containing a comma is one realm, and one with a control byte is
     * refused. */
    @Test
    void theRealmsAnAccountNamesReachTheLibrary() throws Exception {
        try (SipralClient client = SipralJava.open("127.0.0.1")) {
            SipralJava.addAccount(client, "sip:alice@example.invalid", "127.0.0.1:5060", null, "alice", "open sesame",
                null, null, List.of("registrar.example", "sbc, inc."));
            SipralException refused = assertThrows(SipralException.class, () -> SipralJava.addAccount(
                client, "sip:bob@example.invalid", "127.0.0.1:5060", null, null, null, null, null,
                List.of("registrar.example", "sbc\texample")));
            assertSame(SipralStatus.INVALID_ARGUMENT, refused.getStatus());
        }
    }

    /** A call's frame rate chosen from Java: at 24 kHz a 20 ms frame is 480
     * samples whatever the codec and RTP still flows both ways; other rates
     * are refused and change nothing; 0 restores the codec's. */
    @Test
    void theApplicationChoosesTheRateOfItsFrames() throws Exception {
        try (SipralClient alice = SipralJava.open("127.0.0.1");
             SipralClient bob = SipralJava.open("127.0.0.1")) {
            SipralAccount fromAlice = SipralJava.addAccount(alice, "sip:alice@example.invalid", bob.getBindAddress());
            SipralJava.addAccount(bob, "sip:bob@example.invalid", alice.getBindAddress());
            SipralAwaited<SipralCall> placed = SipralJava.awaitNext(
                bob.getEvents(), EnumSet.of(SipralEventKind.INCOMING_CALL), WAIT_MS,
                () -> SipralJava.placeCall(alice, fromAlice, "sip:bob@example.invalid"));
            try (SipralCall callA = placed.getResult();
                 SipralCall callB = SipralJava.answerCall(bob, placed.getEvent())) {
                SipralJava.waitConfirmed(callA, WAIT_MS);
                SipralJava.waitConfirmed(callB, WAIT_MS);
                SipralMedia mediaA = until(() -> callA.getMedia());
                SipralMedia mediaB = until(() -> callB.getMedia());
                int codecRate = mediaB.getSampleRate();

                for (SipralMedia media : List.of(mediaA, mediaB)) {
                    media.setAppRate(24_000);
                    assertEquals(24_000, media.getSampleRate());
                    assertEquals(480, media.getFrameSamples());
                    assertEquals(24_000L, media.info().getSampleRate());
                }
                SipralException refused = assertThrows(SipralException.class, () -> mediaB.setAppRate(44_100));
                assertSame(SipralStatus.INVALID_ARGUMENT, refused.getStatus());
                assertEquals(480, mediaB.getFrameSamples());

                long before = mediaB.statistics().getPacketsReceived();
                short[] tone = new short[480 * 5];
                java.util.Arrays.fill(tone, (short) 4_096);
                mediaA.sendAudio(tone);
                until(() -> mediaB.statistics().getPacketsReceived() > before + 5 ? Boolean.TRUE : null);

                mediaB.setAppRate(0);
                assertEquals(codecRate, mediaB.getSampleRate());
            }
        }
    }

    /** Echo cancellation switched on a running client from Java: application
     * mode has no engine to switch; device mode with closed devices opens
     * nothing and reads the switch back from settings. */
    @Test
    void theEchoCancellationIsSwitchedOnARunningClient() throws Exception {
        try (SipralClient pumped = SipralJava.open("127.0.0.1")) {
            assertNull(pumped.getAudio());
            assertTrue(pumped.settings().getSystemEchoCancellation());
        }
        if ((Sipral.INSTANCE.capabilities().getFeatures() & Sipral.FEATURE_AUDIO_DEVICE) == 0) {
            return;
        }
        try (SipralClient client = SipralJava.open(
                "127.0.0.1", 0, null, new SipralAudioMode.Device(SipralAudioActivation.MANUAL))) {
            SipralAudioDevices audio = client.getAudio();
            audio.setSystemEchoCancellation(false);
            assertFalse(client.settings().getSystemEchoCancellation());
            assertFalse(audio.status().isActive());
            audio.setSystemEchoCancellation(true);
            assertTrue(client.settings().getSystemEchoCancellation());
        }
    }

    /** The binding's load-time version check, asked from Java about other
     * versions: any minor up to the library's is served; a later minor,
     * another major or any 0.x is refused, naming the caller's version. */
    @Test
    void theAbiCheckKeepsTheOneXRule() {
        SipralAbiVersion library = Sipral.INSTANCE.abiVersion();
        assertEquals(Sipral.ABI_VERSION_MAJOR, library.getMajor());
        assertTrue(library.getMinor() >= Sipral.ABI_VERSION_MINOR, "library minor " + library.getMinor());
        for (long minor = 0; minor <= library.getMinor(); minor++) {
            Sipral.INSTANCE.abiCheck(library.getMajor(), minor);
        }
        long[][] refusedVersions = {
            {library.getMajor(), library.getMinor() + 1},
            {library.getMajor() + 1, 0},
            {0, 36},
        };
        for (long[] version : refusedVersions) {
            SipralException refused = assertThrows(SipralException.class,
                () -> Sipral.INSTANCE.abiCheck(version[0], version[1]));
            assertSame(SipralStatus.UNSUPPORTED_VERSION, refused.getStatus());
            String named = version[0] + "." + version[1];
            assertTrue(refused.getMessage().contains(named), refused.getMessage());
        }
    }

    private interface Probe<T> {
        T get() throws Exception;
    }

    /** A record of a call whose every member is its own position, but the one
     * that says whether the far end has {@code reported}. */
    private static SipralStreamStats record(long reported) throws Exception {
        for (Constructor<?> constructor : SipralStreamStats.class.getConstructors()) {
            Class<?>[] types = constructor.getParameterTypes();
            if (types.length == 54) {
                Object[] members = new Object[types.length];
                for (int slot = 0; slot < members.length; slot++) {
                    long value = slot == 49 ? reported : slot;
                    members[slot] = types[slot] == float.class ? (Object) (float) value : (Object) value;
                }
                return (SipralStreamStats) constructor.newInstance(members);
            }
        }
        throw new AssertionError("no constructor takes the record's 54 members");
    }

    /** What {@code probe} answers once it answers anything, polled until then. */
    private static <T> T until(Probe<T> probe) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MS);
        while (true) {
            T value = probe.get();
            if (value != null) {
                return value;
            }
            if (System.nanoTime() > deadline) {
                throw new TimeoutException("nothing within " + WAIT_MS + " ms");
            }
            Thread.sleep(20);
        }
    }
}

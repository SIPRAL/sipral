# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""What interop/voice/shaper.py promises without a kernel under it: that a
seed names one list of fates, and that a packet finds its own in it."""

import struct
import unittest

import shaper

LOSSY = "delay 40ms 15ms loss gemodel 4% 40% 60% 2% reorder 1% 30%"


def rtp(sequence, ssrc=0x1234, payload_type=0, timestamp=0):
    return struct.pack("!BBHII", 0x80, payload_type, sequence, timestamp, ssrc) + bytes(160)


def lost(fates):
    return [place for place, (gone, _) in enumerate(fates) if gone]


class Drawing(unittest.TestCase):
    def test_a_seed_names_one_list(self):
        spec = shaper.parse(LOSSY)
        self.assertEqual(shaper.draw(spec, 7, "in", 3000), shaper.draw(spec, 7, "in", 3000))

    def test_another_seed_names_another(self):
        spec = shaper.parse(LOSSY)
        self.assertNotEqual(lost(shaper.draw(spec, 7, "in", 3000)),
                            lost(shaper.draw(spec, 8, "in", 3000)))

    def test_the_two_directions_do_not_share_their_luck(self):
        spec = shaper.parse(LOSSY)
        self.assertNotEqual(lost(shaper.draw(spec, 7, "in", 3000)),
                            lost(shaper.draw(spec, 7, "out", 3000)))

    def test_a_longer_list_begins_as_the_shorter_one(self):
        spec = shaper.parse(LOSSY)
        self.assertEqual(shaper.draw(spec, 7, "in", 500), shaper.draw(spec, 7, "in", 3000)[:500])

    def test_this_seed_loses_these_packets_for_good(self):
        # the list a seed names is what makes two measurements a year apart
        # the same measurement: a change here is a change of every number
        # the lab has published, on every Python it runs under
        fates = shaper.draw(shaper.parse("loss 10%"), 1, "in", 60)
        self.assertEqual(lost(fates), [19, 36, 37, 48, 51, 57])
        self.assertTrue(all(delay == 0.0 for _, delay in fates))
        fates = shaper.draw(shaper.parse(LOSSY), 1, "in", 100)
        self.assertEqual(lost(fates), [30, 31, 33, 73, 87])
        self.assertEqual([round(delay, 3) for _, delay in fates[:6]],
                         [41.86, 31.415, 51.447, 53.083, 51.665, 37.295])

    def test_independent_loss_is_about_its_share(self):
        fates = shaper.draw(shaper.parse("loss 10%"), 3, "in", 30000)
        self.assertAlmostEqual(len(lost(fates)) / 30000, 0.10, delta=0.01)

    def test_the_two_state_model_loses_in_runs(self):
        fates = shaper.draw(shaper.parse(LOSSY), 3, "in", 30000)
        gone = lost(fates)
        share = len(gone) / 30000
        # 4 % to enter the bad state and 40 % to leave it: a tenth of the
        # time there, losing 60 % of it, and 2 % of the rest
        self.assertAlmostEqual(share, 0.0727, delta=0.015)
        together = sum(1 for before, after in zip(gone, gone[1:]) if after == before + 1)
        self.assertGreater(together / len(gone), 3 * share)

    def test_the_delay_stays_within_its_jitter(self):
        fates = shaper.draw(shaper.parse("delay 40ms 15ms"), 5, "in", 5000)
        delays = [delay for _, delay in fates]
        self.assertGreaterEqual(min(delays), 25.0)
        self.assertLessEqual(max(delays), 55.0)
        self.assertAlmostEqual(sum(delays) / len(delays), 40.0, delta=1.0)

    def test_a_normal_delay_is_never_negative(self):
        fates = shaper.draw(shaper.parse("delay 20ms 30ms distribution normal"), 5, "in", 5000)
        self.assertGreaterEqual(min(delay for _, delay in fates), 0.0)

    def test_a_packet_that_jumps_the_queue_is_not_delayed(self):
        fates = shaper.draw(shaper.parse("delay 40ms reorder 5%"), 9, "in", 20000)
        jumped = sum(1 for _, delay in fates if delay == 0.0)
        self.assertAlmostEqual(jumped / 20000, 0.05, delta=0.01)

    def test_nothing_crosses_an_outage(self):
        fates = shaper.draw(shaper.parse("outage 4s 3s"), 1, "in", 500)
        self.assertEqual(lost(fates), list(range(200, 350)))

    def test_an_outage_is_one_for_both_directions(self):
        spec = shaper.parse("burst 2500ms 60ms 200ms")
        self.assertEqual(lost(shaper.draw(spec, 4, "in", 3000)),
                         lost(shaper.draw(spec, 4, "out", 3000)))

    def test_a_burst_takes_between_three_and_ten_packets(self):
        gone = lost(shaper.draw(shaper.parse("burst 2500ms 60ms 200ms"), 4, "in", 30000))
        runs, length = [], 1
        for before, after in zip(gone, gone[1:]):
            if after == before + 1:
                length += 1
            else:
                runs.append(length)
                length = 1
        self.assertGreater(len(runs), 100)
        self.assertGreaterEqual(min(runs), 3)
        # two bursts may touch
        self.assertLessEqual(sorted(runs)[len(runs) * 9 // 10], 11)

    def test_a_stall_delivers_what_it_held_at_once(self):
        fates = shaper.draw(shaper.parse("stall 2500ms 120ms 350ms"), 4, "in", 3000)
        self.assertEqual(lost(fates), [])
        held = [place for place, (_, delay) in enumerate(fates) if delay > 0.0]
        self.assertTrue(held)
        first = held[0]
        # each packet of a stall waits twenty milliseconds less than the one
        # before it: they leave together
        self.assertAlmostEqual(fates[first][1] - fates[first + 1][1], shaper.PACKET_MS, delta=0.001)

    def test_a_hold_is_one_stall_at_its_own_time(self):
        fates = shaper.draw(shaper.parse("hold 8s 300ms"), 4, "in", 3000)
        self.assertEqual(lost(fates), [])
        held = [place for place, (_, delay) in enumerate(fates) if delay > 0.0]
        self.assertEqual(held, list(range(400, 415)))
        self.assertAlmostEqual(fates[400][1], 300.0, delta=0.001)
        self.assertAlmostEqual(fates[414][1], 20.0, delta=0.001)

    def test_a_hold_draws_nothing_so_the_rest_of_the_list_is_what_it_was(self):
        plain = shaper.draw(shaper.parse(LOSSY), 7, "in", 3000)
        with_hold = shaper.draw(shaper.parse(LOSSY + " hold 8s 300ms"), 7, "in", 3000)
        self.assertEqual(lost(plain), lost(with_hold))
        self.assertEqual(plain[:400], with_hold[:400])
        self.assertEqual(plain[415:], with_hold[415:])


class Pictures(unittest.TestCase):
    def test_a_picture_beside_the_sound_changes_nothing_of_the_sound(self):
        spec = shaper.parse(LOSSY + " burst 2500ms 60ms 200ms")
        alone = shaper.Link(spec, 7, 3000)
        beside = shaper.Link(spec, 7, 3000, [96])
        for place in range(1000):
            at = place * 20_000_000
            sound = rtp(place)
            for each in range(3):
                beside.fate("in", rtp(9000 + 3 * place + each, 0x99, 96), at)
            self.assertEqual(alone.fate("in", sound, at)[:2], beside.fate("in", sound, at)[:2])
        self.assertEqual(beside.counts["in"]["video"], 3000)

    def test_a_picture_meets_the_outage_the_sound_meets(self):
        link = shaper.Link(shaper.parse("outage 4s 3s"), 1, 500, [96, 97])
        gone = [at for at in range(0, 10_000, 5)
                if link.fate("out", rtp(at // 5, 0x99, 97), 5_000_000 + at * 1_000_000)[0]]
        self.assertEqual(gone, list(range(4000, 7000, 5)))

    def test_a_packet_that_goes_again_has_another_fate(self):
        link = shaper.Link(shaper.parse("loss 50%"), 1, 500, [96])
        fates = {link.fate("in", rtp(5, 0x99, 96), at)[0] for at in range(40)}
        self.assertEqual(fates, {True, False})

    def test_a_marker_does_not_hide_the_payload_type(self):
        self.assertEqual(shaper.classify(rtp(1, payload_type=0x80 | 96), {96})[0], "video")
        self.assertEqual(shaper.classify(rtp(1), {96})[0], "rtp")


class Changing(unittest.TestCase):
    WALK = "every 2s: | loss 100% | delay 300ms"

    def test_a_call_is_carried_from_link_to_link(self):
        spec = shaper.parse(self.WALK)
        fates = shaper.draw(spec, 3, "in", 1000)
        places = shaper.turns(spec, 3, 1000)
        self.assertEqual(len(places), 10)
        self.assertEqual(set(places), {0, 1, 2}, "ten stretches over three links see them all")
        for stretch, place in enumerate(places):
            there = fates[stretch * 100:(stretch + 1) * 100]
            self.assertEqual(set(there), {[(False, 0.0), (True, 0.0), (False, 300.0)][place]})

    def test_the_next_link_is_never_the_one_it_is_on(self):
        places = shaper.turns(shaper.parse(self.WALK), 5, 20_000)
        self.assertTrue(all(one != other for one, other in zip(places, places[1:])))

    def test_both_directions_change_link_together_and_keep_their_own_luck(self):
        spec = shaper.parse("every 2s: loss 30% | delay 40ms 20ms")
        inbound, outbound = (shaper.draw(spec, 9, way, 2000) for way in ("in", "out"))
        self.assertNotEqual(inbound, outbound)
        for stretch, place in enumerate(shaper.turns(spec, 9, 2000)):
            for fates in (inbound, outbound):
                there = fates[stretch * 100:(stretch + 1) * 100]
                self.assertEqual(any(delay > 0.0 for _, delay in there), place == 1)

    def test_a_longer_call_begins_as_the_shorter_one(self):
        spec = shaper.parse("every 2s: " + LOSSY + " | delay 5ms 3ms stall 2500ms 120ms 350ms")
        self.assertEqual(shaper.draw(spec, 7, "in", 1234), shaper.draw(spec, 7, "in", 5000)[:1234])

    def test_what_is_not_a_walk_is_refused(self):
        for text in ("every 2s loss 1%", "every: loss 1%", "every 5ms: loss 1%",
                     "every 2s: loss 1% | every 1s: delay 5ms | loss 2%", "every soon: loss 1%"):
            with self.assertRaises(shaper.SpecError, msg=text):
                shaper.parse(text)


class Describing(unittest.TestCase):
    def test_the_profiles_of_the_lab_are_read(self):
        spec = shaper.parse("delay 60ms 30ms distribution normal loss gemodel 2% 40% 60% 1%")
        self.assertEqual((spec["delay"], spec["jitter"], spec["normal"]), (60.0, 30.0, True))
        self.assertEqual(spec["loss"], ("gemodel", 0.02, 0.40, 0.60, 0.01))

    def test_an_empty_description_is_a_link_that_does_nothing(self):
        fates = shaper.draw(shaper.parse(""), 1, "in", 100)
        self.assertEqual(set(fates), {(False, 0.0)})

    def test_what_it_does_not_know_it_refuses(self):
        for text in ("corrupt 1%", "loss", "delay 40ms 5ms distribution pareto",
                     "stall 0ms 1ms 2ms", "burst 1s 200ms 60ms", "loss many%"):
            with self.assertRaises(shaper.SpecError, msg=text):
                shaper.parse(text)


class Reading(unittest.TestCase):
    def test_what_shares_the_port_is_told_apart(self):
        self.assertEqual(shaper.classify(rtp(5))[0], "rtp")
        self.assertEqual(shaper.classify(rtp(5, payload_type=200 & 0x7F))[0], "rtcp")
        self.assertEqual(shaper.classify(bytes([0, 1]) + bytes(18))[0], "stun")
        self.assertEqual(shaper.classify(bytes([22]) + bytes(12))[0], "dtls")
        self.assertEqual(shaper.classify(b"")[0], "other")

    def test_a_datagram_is_unwrapped(self):
        inner = rtp(9)
        header = bytes([0x45, 0]) + struct.pack("!H", 28 + len(inner)) + bytes(5) + bytes([17]) \
            + bytes(10)
        self.assertEqual(shaper.udp_payload(header + bytes(8) + inner), inner)
        tcp = bytearray(header)
        tcp[9] = 6
        self.assertIsNone(shaper.udp_payload(bytes(tcp) + bytes(8) + inner))
        later = bytearray(header)
        later[6:8] = struct.pack("!H", 185)
        self.assertIsNone(shaper.udp_payload(bytes(later) + bytes(8) + inner))


class Placing(unittest.TestCase):
    def test_a_packet_meets_the_fate_of_its_place_wherever_the_stream_starts(self):
        spec = shaper.parse("loss 20%")
        expected = lost(shaper.draw(spec, 7, "in", 300))
        for base in (0, 1000, 65500):
            link = shaper.Link(spec, 7, 300)
            gone = [place for place in range(300)
                    if link.fate("in", rtp((base + place) & 0xFFFF))[0]]
            self.assertEqual(gone, expected, msg=f"from {base}")

    def test_what_is_not_audio_does_not_move_the_list(self):
        spec = shaper.parse("delay 40ms loss 20%")
        expected = lost(shaper.draw(spec, 7, "in", 300))
        link = shaper.Link(spec, 7, 300)
        gone = []
        for place in range(300):
            report = rtp(0, payload_type=200 & 0x7F)
            self.assertEqual(link.fate("in", report)[:2], (False, 40_000_000))
            if link.fate("in", rtp(place))[0]:
                gone.append(place)
        self.assertEqual(gone, expected)
        self.assertEqual(link.counts["in"], {"rtp": 300, "lost": len(expected), "other": 300})

    def test_two_streams_each_count_from_their_own_first_packet(self):
        spec = shaper.parse("loss 20%")
        expected = lost(shaper.draw(spec, 7, "in", 100))
        link = shaper.Link(spec, 7, 100)
        for ssrc, base in ((1, 10), (2, 4000)):
            gone = [place for place in range(100)
                    if link.fate("in", rtp(base + place, ssrc=ssrc))[0]]
            self.assertEqual(gone, expected)

    def test_past_the_end_of_the_list_the_link_does_nothing(self):
        link = shaper.Link(shaper.parse("loss 100%"), 7, 10)
        self.assertTrue(link.fate("in", rtp(0))[0])
        self.assertEqual(link.fate("in", rtp(10))[:2], (False, 0))


if __name__ == "__main__":
    unittest.main()

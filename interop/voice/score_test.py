# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""interop/voice/score.py against recordings and logs written here sample by
sample, where the delay and the clock are known. It needs numpy and scipy,
so it is not found by the gate's discovery: `lab.py selftest` runs it in the
image that scores."""

import pathlib
import struct
import tempfile
import unittest

import numpy as np

import score


def speech_like(seconds, seed=3):
    """Noise that comes and goes, so no stretch of it is like another."""
    rng = np.random.default_rng(seed)
    count = int(seconds * score.RATE)
    swell = 0.5 + 0.5 * np.sin(np.arange(count) * 2 * np.pi * 3.1 / score.RATE)
    return rng.normal(0.0, 4000.0, count) * swell


def frames_written(clock_s, rate, frames, frame_s=0.020):
    """`(when_ns, size)` rows of a writer that puts every frame in the file
    as it is handed over, the first at `clock_s`."""
    octets = int(rate * frame_s) * 2
    return [(int((clock_s + index * frame_s) * 1e9), 44 + (index + 1) * octets)
            for index in range(frames)]


def buffered(rows, chunk):
    """The same writer behind a buffer of `chunk` octets, emptied as it
    fills and once more when the file is closed."""
    kept, flushed = [], 0
    for when, size in rows:
        while size - flushed >= chunk:
            flushed += chunk
            kept.append((when, flushed))
    kept.append((rows[-1][0] + 2_000_000_000, rows[-1][1]))
    return kept


class Decoding(unittest.TestCase):
    def test_mu_law_is_the_recommendations(self):
        samples = score.mu_law(bytes([0xFF, 0x7F, 0x80, 0x00, 0xEF, 0x6F]))
        self.assertEqual(list(samples), [0, 0, 32124, -32124, 132, -132])

    def test_a_file_never_finished_reads_whole(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "open.wav"
            body = struct.pack("<4h", 1, -2, 3, -4)
            header = b"RIFF" + bytes(4) + b"WAVEfmt " + struct.pack(
                "<IHHIIHH", 16, 1, 1, 8000, 16000, 2, 16) + b"data" + bytes(4)
            path.write_bytes(header + body)
            rate, samples, offset, width = score.read_wav(path)
            self.assertEqual((rate, list(samples), offset, width), (8000, [1, -2, 3, -4], 44, 2))

    def test_of_two_channels_the_first_is_read(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "stereo.wav"
            body = struct.pack("<6h", 1, 100, 2, 200, 3, 300)
            header = b"RIFF" + struct.pack("<I", 36 + len(body)) + b"WAVEfmt " + struct.pack(
                "<IHHIIHH", 16, 1, 2, 48000, 192000, 4, 16) + b"data" + struct.pack("<I", len(body))
            path.write_bytes(header + body)
            rate, samples, _, width = score.read_wav(path)
            self.assertEqual((rate, list(samples), width), (48000, [1, 2, 3], 4))


class LiningUp(unittest.TestCase):
    def test_a_recording_that_starts_late_is_found_where_it_starts(self):
        said = speech_like(4.0)
        late = int(0.137 * score.RATE)
        heard = np.concatenate((np.zeros(late), said, np.zeros(800)))
        self.assertEqual(score.whole_lag(said, heard), late)
        windows = score.window_lags(said, heard, late)
        self.assertGreater(len(windows), 15)
        for start, where, alike in windows:
            self.assertEqual(where - start, late)
            self.assertGreater(alike, 0.99)

    def test_sound_moved_in_the_middle_is_followed(self):
        said = speech_like(4.0)
        middle = 2 * score.RATE
        more = int(0.060 * score.RATE)
        heard = np.concatenate((said[:middle], np.zeros(more), said[middle:]))
        windows = score.window_lags(said, heard, 0)
        early = [where - start for start, where, _ in windows if start + score.WINDOW < middle]
        late = [where - start for start, where, _ in windows if start > middle]
        self.assertEqual(set(early), {0})
        self.assertEqual(set(late), {more})

    def test_a_window_that_was_never_played_is_not_found(self):
        said = speech_like(3.0)
        heard = np.concatenate((said[:score.RATE], np.zeros(score.RATE), said[2 * score.RATE:]))
        lost = [alike for start, _, alike in score.window_lags(said, heard, 0)
                if score.RATE <= start and start + score.WINDOW <= 2 * score.RATE]
        self.assertTrue(lost)
        self.assertLess(max(lost), score.FOUND)


class Clock(unittest.TestCase):
    def test_a_frame_at_a_time_gives_the_clock_itself(self):
        rows = frames_written(100.0, 8000, 500)
        ear = score.Earpiece.from_writes(rows, 8000, 44)
        for place in (0.0, 0.013, 4.2, 9.99):
            clock, left_open = ear.clock(place)
            self.assertAlmostEqual(clock, 100.0, places=6)
            self.assertEqual(left_open, 0.0)
            self.assertAlmostEqual(ear.at(place), 100.0 + place, places=6)

    def test_a_late_write_does_not_move_it(self):
        rows = frames_written(100.0, 8000, 500)
        rows[0] = (rows[0][0] + 8_600_000, rows[0][1])
        rows[200] = (rows[200][0] + 3_000_000, rows[200][1])
        ear = score.Earpiece.from_writes(rows, 8000, 44)
        self.assertAlmostEqual(ear.clock(0.1)[0], 100.0, places=6)
        self.assertAlmostEqual(ear.clock(4.0)[0], 100.0, places=6)

    def test_six_frames_at_a_time_give_it_too(self):
        # a writer that keeps whole frames and writes six of them when the
        # sixth is handed over: the write is a tenth of a second after the
        # first of them was, and the clock is still the first frame's
        rows = frames_written(50.0, 16000, 600)[5::6]
        ear = score.Earpiece.from_writes(rows, 16000, 44)
        self.assertAlmostEqual(ear.clock(3.0)[0], 50.0, places=6)
        self.assertAlmostEqual(ear.at(3.0), 53.0, places=6)

    def test_a_buffer_brackets_it(self):
        for rate, width in ((8000, 2), (16000, 2), (48000, 2), (48000, 4)):
            rows = [(when, 44 + (size - 44) * width // 2)
                    for when, size in frames_written(20.0, rate, 600)]
            ear = score.Earpiece.from_writes(buffered(rows, 4096), rate, 44, width)
            clock, left_open = ear.clock(6.0)
            self.assertLessEqual(abs(clock - 20.0), left_open + 1e-9, msg=f"{rate} Hz")
            self.assertLess(left_open, 0.0025, msg=f"{rate} Hz")

    def test_the_write_that_closes_the_file_is_not_a_frame(self):
        rows = buffered(frames_written(20.0, 8000, 600), 4096)
        ear = score.Earpiece.from_writes(rows, 8000, 44)
        self.assertLess(ear.lengths[-1], 600 * 0.020 - 0.01)
        self.assertIsNone(ear.clock(600 * 0.020))

    def test_a_clock_that_moves_is_followed(self):
        # a client that stopped handing frames over for 60 ms mid-call
        rows = frames_written(10.0, 8000, 250) + [
            (when + 60_000_000 + 250 * 20_000_000, size + 250 * 320)
            for when, size in frames_written(10.0, 8000, 250)]
        ear = score.Earpiece.from_writes(rows, 8000, 44)
        self.assertAlmostEqual(ear.clock(1.0)[0], 10.0, places=6)
        self.assertAlmostEqual(ear.clock(9.0)[0], 10.060, places=6)

    def test_marks_the_client_made_are_taken_at_their_word(self):
        # a browser's output asking for ten milliseconds at a time, now and
        # then kept waiting
        rows = [(int((7.0 + index * 0.010 + (0.004 if index % 9 == 4 else 0.0)) * 1e9), index * 480)
                for index in range(900)]
        ear = score.Earpiece.from_marks(rows, 48000)
        clock, left_open = ear.clock(4.0)
        self.assertAlmostEqual(clock, 7.0, places=6)
        self.assertEqual(left_open, 0.0)
        self.assertIsNone(ear.clock(9.5))

    def test_a_file_started_over_is_read_from_its_new_start(self):
        rows = frames_written(5.0, 8000, 20) + frames_written(30.0, 8000, 100)
        ear = score.Earpiece.from_writes(rows, 8000, 44)
        self.assertAlmostEqual(ear.clock(1.0)[0], 30.0, places=6)


class Link(unittest.TestCase):
    def test_the_log_gives_arrivals_loss_and_the_list(self):
        with tempfile.TemporaryDirectory() as folder:
            log = pathlib.Path(folder) / "shaper.log"
            log.write_text(
                '# {"spec": "loss 50%", "seed": 1, "latest_verdict_ms": 0.4, "counts": {}}\n'
                "in rtp 7 100 0 0 1000000000 1040000000 0 172 1\n"
                "in rtp 7 101 160 1 1020000000 -1 0 172 2\n"
                "in rtcp 0 0 0 -1 1021000000 1021000000 0 60 3\n"
                "out rtp 9 5 0 0 1005000000 1005000000 0 172 4\n")
            arrivals, loss, sent, summary = score.read_link(log)
            self.assertEqual(arrivals, {0: 1.0, 1: 1.02})
            self.assertEqual(loss, 50.0)
            self.assertEqual(sent, {0: 1.005})
            self.assertEqual(summary["latest_verdict_ms"], 0.4)
            again = score.read_link(log)[3]["lost_list"]
            self.assertEqual(summary["lost_list"], again)


class FirstFrame(unittest.TestCase):
    def test_the_packet_that_carried_the_first_frame_is_found(self):
        rng = np.random.default_rng(5)
        octets = bytes(160) + rng.integers(0, 256, 160 * 60, dtype=np.uint8).tobytes() + bytes(320)
        import zlib
        frames = [zlib.crc32(octets[index:index + 160]) for index in range(0, len(octets), 160)]
        on_time = dict(enumerate(frames))
        self.assertEqual(score.first_frame(octets, on_time), 0)
        three_late = {place + 3: total for place, total in on_time.items()}
        self.assertEqual(score.first_frame(octets, three_late), 3)
        # what was encrypted on the way is like nothing in the file
        self.assertIsNone(score.first_frame(octets, {place: total ^ 1 for place, total in on_time.items()}))
        # and silence alone says nothing of where it is
        self.assertIsNone(score.first_frame(bytes(160 * 50), {place: zlib.crc32(bytes(160)) for place in range(50)}))


class Figures(unittest.TestCase):
    def test_calls_made_one_run_after_another_are_told_from_calls_made_beside(self):
        def calls(at_s):
            return {seed: {"made_ns": int((at + seed * 40.0) * 1e9)} for seed, at in enumerate(at_s)}
        beside = score.apart_s(calls([0.0, 1.0, 2.0]), calls([12.0, 9.0, 30.0]))
        self.assertLess(beside, score.BESIDE_S)
        self.assertAlmostEqual(beside, 12.0)
        later = score.apart_s(calls([0.0, 1.0, 2.0]), calls([7200.0, 7201.0, 7300.0]))
        self.assertGreater(later, score.BESIDE_S)
        # a recording scored before calls said when they were made says nothing
        self.assertIsNone(score.apart_s({1: {"made_ns": None}}, calls([0.0, 1.0])))

    def test_the_interval_is_the_usual_one(self):
        mean, interval = score.mean_and_interval([1.0, 2.0, 3.0, 4.0])
        self.assertAlmostEqual(mean, 2.5)
        self.assertAlmostEqual(interval, 1.96 * np.std([1, 2, 3, 4], ddof=1) / 2)


if __name__ == "__main__":
    unittest.main()

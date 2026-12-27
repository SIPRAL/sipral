# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""The parts of interop/voice/lab.py that decide what is run and what is
kept, which need no Docker to be wrong."""

import unittest

import lab
import shaper


class Choosing(unittest.TestCase):
    def test_seeds_are_ranges_and_single_numbers(self):
        self.assertEqual(lab.seeds("1-3,7,10-11"), [1, 2, 3, 7, 10, 11])

    def test_a_name_says_which_program_and_which_run_of_it(self):
        self.assertEqual((lab.program("pjsua-loop@again"), lab.variant("pjsua-loop@again")),
                         ("pjsua", "pjsua-loop"))
        self.assertEqual((lab.program("sipral"), lab.variant("sipral")), ("sipral", "sipral"))

    def test_every_client_has_a_program_the_lab_starts(self):
        for client in lab.CLIENTS:
            self.assertIn(lab.program(client),
                          ("sipral", "pjsua", "baresip", "linphone", "chrome", "harness"))

    def test_a_browser_registers_as_the_web_line_of_its_codec(self):
        self.assertEqual(lab.line("chrome", "opus"), "voice-web-opus")
        self.assertEqual(lab.line("chrome@again", "g711"), "voice-web-g711")
        self.assertEqual(lab.line("pjsua-loop", "g711"), "voice-g711")

    def test_a_call_that_looks_for_its_path_has_a_line_that_does(self):
        self.assertEqual(lab.line("sipral-ice", "g711"), "voice-ice-g711")
        self.assertEqual(lab.line("baresip-dtls@again", "opus"), "voice-dtls2-opus")
        self.assertEqual(lab.line("sipral-dtls", "opus"), "voice-dtls-opus")
        self.assertEqual(lab.line("sipral-echo", "opus"), "voice-opus")

    def test_a_placed_call_offers_the_codec_measured(self):
        self.assertEqual(set(lab.OFFERED), set(lab.CODECS))
        self.assertTrue(lab.places("sipral-dtls-placed@cookie"))
        self.assertFalse(lab.places("sipral-dtls"))

    def test_every_line_a_client_registers_as_is_one_asterisk_has(self):
        lines = (lab.HERE / "asterisk" / "pjsip.conf").read_text(encoding="utf-8")
        for client in lab.CLIENTS:
            # the interop harness is built without Opus
            for codec in ("g711", "g722" if lab.program(client) == "harness" else "opus"):
                self.assertIn(f"[{lab.line(client, codec)}](secret)", lines)

    def test_every_link_is_one_the_shaper_reads(self):
        for name in list(lab.LINKS) + list(lab.NETEM_PROFILES) + ["changing"]:
            shaper.parse(lab.link_spec(name))

    def test_a_call_that_changes_link_goes_through_the_links_the_lab_has(self):
        length, links = shaper.parse(lab.link_spec("changing"))["turns"]
        self.assertEqual(length, 15_000.0)
        self.assertEqual(links, [shaper.parse(lab.link_spec(name)) for name in lab.CHANGING])

    def test_the_profiles_are_the_ones_the_rest_of_the_lab_uses(self):
        self.assertEqual(lab.link_spec("lossy"),
                         "delay 40ms 15ms loss gemodel 4% 40% 60% 2% reorder 1% 30%")

    def test_a_link_nobody_described_is_refused(self):
        with self.assertRaises(SystemExit):
            lab.link_spec("tin-cans")

    def test_every_sample_is_a_different_reader(self):
        readers = [name.split("-")[0] for name in lab.SAMPLES + [lab.MICROPHONE]]
        self.assertEqual(len(set(readers)), len(readers))


class Keeping(unittest.TestCase):
    QUIET = {"load1": 0.5, "cores": 24, "cpu": 0.1, "io": 0.0, "memory": 0.0}

    def test_a_call_on_a_quiet_host_is_kept(self):
        self.assertFalse(lab.disturbed(
            {"before": self.QUIET, "after": self.QUIET, "link_late_ms": 1.2}))

    def test_a_call_made_while_the_host_waited_is_made_again(self):
        busy = dict(self.QUIET, io=14.0)
        self.assertTrue(lab.disturbed({"before": self.QUIET, "after": busy, "link_late_ms": 0.4}))

    def test_a_call_the_link_was_late_for_is_made_again(self):
        self.assertTrue(lab.disturbed(
            {"before": self.QUIET, "after": self.QUIET, "link_late_ms": 7.5}))

    def test_a_host_that_does_not_say_is_taken_as_quiet(self):
        silent = dict(self.QUIET, cpu=None, io=None, memory=None)
        self.assertFalse(lab.disturbed({"before": silent, "after": silent, "link_late_ms": None}))


class Remaking(unittest.TestCase):
    def test_a_call_is_kept_until_it_is_asked_to_be_remade(self):
        import json
        import pathlib
        import tempfile
        job = {"client": "sipral", "codec": "g711", "link": "lossy", "seed": 3}
        quiet = Keeping.QUIET
        with tempfile.TemporaryDirectory() as folder:
            before, lab.WORK = lab.WORK, pathlib.Path(folder)
            try:
                self.assertFalse(lab.kept(job, False))
                lab.run_folder(job).mkdir(parents=True)
                note = {"before": quiet, "after": dict(quiet, cpu=40.0), "link_late_ms": 1.0}
                (lab.run_folder(job) / "run.json").write_text(json.dumps(note))
                self.assertTrue(lab.kept(job, False))
                self.assertFalse(lab.kept(job, True))
                note["after"] = quiet
                (lab.run_folder(job) / "run.json").write_text(json.dumps(note))
                self.assertTrue(lab.kept(job, True))
                # a client that failed is not the host's doing: not remade
                note = dict(note, failed="never registered", after=dict(quiet, cpu=40.0))
                (lab.run_folder(job) / "run.json").write_text(json.dumps(note))
                self.assertTrue(lab.kept(job, True))
            finally:
                lab.WORK = before


if __name__ == "__main__":
    unittest.main()

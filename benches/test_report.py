"""Run with: python3 -m unittest discover benches"""

import tempfile
import unittest
from pathlib import Path

import report

SIZES = """id,name,library,public_key_bytes,signature_bytes,auth_bytes
ecdsa,ECDSA,lib 1,20,65,65
big,Big & slow,"lib 2, fork",40,960,1000
"""


class ReportTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.results = self.root / "results"
        self.results.mkdir()
        (self.results / "sizes.csv").write_text(SIZES)
        rows = ["scheme,case,cycles,ghz"]
        for scheme, scale in (("ecdsa", 1), ("big", 4)):
            for case in report.CASES:
                cycles = {"tampered": 150_000, "truncated": 300}.get(case, 120_000) * scale
                rows += [f"{scheme},{case},{cycles},1.38"] * 19 + [f"{scheme},{case},{cycles * 3},2.25"]
        (self.results / "samples.csv").write_text("\n".join(rows) + "\n")

    def run_report(self):
        report.write(self.results, machine={"CPU": "test"})

    def test_summary_uses_the_slowest_junk(self):
        ecdsa, big = report.summarise(*report.load(self.results))
        self.assertEqual((ecdsa["worst_case"], ecdsa["worst"], ecdsa["ratio"]), ("tampered", 150_000, 1))
        self.assertEqual((big["worst"], big["ratio"]), (600_000, 4))
        # 600,000 cycles at 3 GHz is 200 us, so one core rejects 5,000 a second,
        # and 5,000 x 1,000 bytes is 40 Mbit/s.
        self.assertEqual((big["junk_per_second"], big["junk_mbit"]), (5000, 40))

    def test_writes_every_output(self):
        self.run_report()
        names = {path.name for path in self.results.iterdir()}
        self.assertEqual(names, {"samples.csv", "sizes.csv", "verify.md", "verify.svg"})
        svg = (self.results / "verify.svg").read_text()
        self.assertIn("Big &amp; slow", svg)
        self.assertIn("| Big & slow |", (self.results / "verify.md").read_text())
        self.assertIn("1.38 to 2.25 GHz", (self.results / "verify.md").read_text())

    def test_missing_measurement_stops_before_writing(self):
        samples = self.results / "samples.csv"
        kept = [line for line in samples.read_text().splitlines() if not line.startswith("big,random")]
        samples.write_text("\n".join(kept) + "\n")
        with self.assertRaisesRegex(SystemExit, "big/random"):
            self.run_report()
        self.assertEqual({path.name for path in self.results.iterdir()}, {"samples.csv", "sizes.csv"})

    def test_missing_files_explain_themselves(self):
        for name in ("sizes.csv", "samples.csv"):
            (self.results / name).unlink()
            with self.assertRaisesRegex(SystemExit, name):
                self.run_report()
            (self.results / name).write_text(SIZES)


if __name__ == "__main__":
    unittest.main()

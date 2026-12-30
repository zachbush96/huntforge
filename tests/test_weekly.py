import hashlib
import io
import json
import unittest
from datetime import date, timedelta
from zipfile import ZipFile

from pipeline.sources import ROOT
from pipeline.weekly import ANCHOR, package, period


class WeeklyTests(unittest.TestCase):
    def test_week_boundary(self):
        self.assertEqual(period(ANCHOR), ("2026-12-24", "2026-12-30"))
        self.assertEqual(period(ANCHOR + timedelta(days=6)), period(ANCHOR))
        self.assertEqual(period(ANCHOR + timedelta(days=7)), ("2026-12-31", "2027-01-06"))

    def test_empty_week_refuses_publication(self):
        data = {"window": {"through": ANCHOR.isoformat()}, "records": []}
        with self.assertRaisesRegex(ValueError, "No current hunts"):
            package(data, [], {}, ANCHOR, {})

    def test_frozen_package(self):
        data = (ROOT / "website/weekly.zip").read_bytes()
        info = json.loads((ROOT / "website/weekly.js").read_text().split(" = ")[1].strip().rstrip(";"))
        self.assertEqual(info["sha256"], hashlib.sha256(data).hexdigest())
        with ZipFile(io.BytesIO(data)) as z:
            self.assertIsNone(z.testzip())
            index = json.loads(z.read("manifest.json"))
            self.assertEqual(period(date.fromisoformat(info["through"])), (index["from"], index["through"]))
            self.assertEqual(info["count"], len(index["hunts"]))
            self.assertGreater(info["count"], 0)
            ids = {h["id"] for h in index["hunts"]}
            self.assertEqual(len(ids), info["count"])
            for row in index["coverage"]:
                self.assertTrue(index["from"] <= row["published"] <= index["through"])
                self.assertTrue(row["hunts"] or row["gap"])
                self.assertTrue(set(row["hunts"]) <= ids)
            for h in index["hunts"]:
                self.assertTrue(index["from"] <= h["source_published"] <= index["through"])
                self.assertTrue(h["files"])
                for f in h["files"]:
                    tactic, folder, name = f["path"].split("/")
                    self.assertEqual(tactic, h["tactic"])
                    self.assertTrue(folder.startswith(h["id"]))
                    self.assertEqual(name, f["profile"] + ".txt")
                    content = z.read(f["path"])
                    self.assertEqual(f["sha256"], hashlib.sha256(content).hexdigest())
                    self.assertIn(b"// Interpretation:", content)
                    self.assertIn(b" > ago(7d)", content)

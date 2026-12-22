"""The worksheet must open without extra columns or orphaned findings."""
import csv
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Worksheet(unittest.TestCase):
    def read_sheet(self, name, width):
        with (ROOT / name).open(encoding="utf-8", newline="") as stream:
            header, *rows = csv.reader(stream, strict=True)
        self.assertEqual(len(header), width)
        self.assertEqual(len(set(header)), width)
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(len(row), width, name)
        return [dict(zip(header, row)) for row in rows]

    def test_example_import(self):
        routes = self.read_sheet("route-register.csv", 6)
        findings = self.read_sheet("finding-log.csv", 9)
        ids = {r["route_id"] for r in routes}
        self.assertNotIn("", ids)
        self.assertEqual(len(ids), len(routes))
        for finding in findings:
            self.assertIn(finding["route_id"], ids)

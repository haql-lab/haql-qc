"""The report must not disclose the operator's home directory.

An audit report travels — to a partner, a filing, a reviewer on another machine.
An absolute path is not evidence to them, it is a disclosure: the account name
and the directory layout of whoever ran the tool. These tests pin the default
(basename plus content hash) and prove the old behaviour is reachable only
through the explicit ``--full-paths`` opt-in.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from haql_qc import cli
from haql_qc.ingest import load_any
from haql_qc.paths import display_path

HOME = str(Path.home())

CSV = "well_id,date,bore_oil_vol\nA,2014-01-01,100\nA,2014-01-02,120\n"


class TestNoHomeDirectoryLeak(unittest.TestCase):
    """The input is placed *under* $HOME, so a regression that writes the
    absolute path is guaranteed to embed $HOME rather than just a temp path."""

    def setUp(self) -> None:
        self._dirs: list[TemporaryDirectory] = []

    def tearDown(self) -> None:
        for td in self._dirs:
            td.cleanup()

    def _input_under_home(self) -> Path:
        td = TemporaryDirectory(dir=HOME, prefix="haql_home_test_")
        self._dirs.append(td)
        p = Path(td.name) / "production.csv"
        p.write_text(CSV, encoding="utf-8")
        # Guard the test's own premise: if the file is not under $HOME the test
        # would pass for the wrong reason.
        self.assertTrue(str(p.resolve()).startswith(HOME))
        return p

    def test_library_report_does_not_contain_home(self):
        report = load_any(self._input_under_home())[2]
        self.assertNotIn(HOME, report.to_json())

    def test_cli_report_does_not_contain_home(self):
        p = self._input_under_home()
        out = p.parent / "audit.json"
        rc = cli.main(["--ingest", "-i", str(p), "-r", str(out)])
        self.assertEqual(rc, 0)
        self.assertNotIn(HOME, out.read_text(encoding="utf-8"))

    def test_full_paths_is_the_only_way_home_appears(self):
        p = self._input_under_home()
        report = load_any(p, full_paths=True)[2]
        self.assertIn(HOME, report.to_json())


class TestDisplayPath(unittest.TestCase):
    def test_default_is_basename(self):
        self.assertEqual(
            display_path("/home/someone/data/production.csv"), "production.csv"
        )

    def test_full_paths_resolves_to_absolute(self):
        p = Path.cwd() / "x.csv"
        self.assertEqual(display_path(p, full_paths=True), str(p.resolve()))

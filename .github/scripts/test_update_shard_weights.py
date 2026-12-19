import importlib.util
import io
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location(
    "update_shard_weights",
    pathlib.Path(__file__).with_name("update-shard-weights.py"),
)
usw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(usw)

FIXTURES = pathlib.Path(__file__).with_name("fixtures")


def _trx(results) -> str:
    """Build a minimal TRX document. results: [(class, start_s, end_s)] with offsets from 2026-12-01T08:00:00Z."""
    rows, defs = [], []
    for i, (cls, a, b) in enumerate(results):
        def ts(sec):
            return f"2026-12-01T08:{int(sec) // 60:02d}:{int(sec) % 60:02d}.0000000+00:00"
        rows.append(
            f'<UnitTestResult executionId="e{i}" testId="t{i}" testName="Autheris.Tests.Integration.{cls}.M{i}" '
            f'duration="00:00:00.1000000" startTime="{ts(a)}" endTime="{ts(b)}" outcome="Passed" />'
        )
        defs.append(
            f'<UnitTest name="M{i}" id="t{i}"><TestMethod className="Autheris.Tests.Integration.{cls}" name="M{i}" /></UnitTest>'
        )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
        f"<Results>{''.join(rows)}</Results><TestDefinitions>{''.join(defs)}</TestDefinitions></TestRun>"
    )


def _write(dir_: pathlib.Path, name: str, results) -> pathlib.Path:
    path = dir_ / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_trx(results), encoding="utf-8")
    return path



class UpdateShardWeightsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name)

    def test_weight_is_gap_attributed_median_across_runs(self):
        # Serial timeline: A 0-10 (charged 10), B 12-14 (charged 14-10 = 4, includes the 2 s setup gap).
        # Runs: A=10/20/30 -> median 20; B=4/6/101 -> median 6 (a slow runner does not move the median).
        runs = [
            _write(self.tmp, "r1.trx", [("A", 0, 10), ("B", 12, 14)]),
            _write(self.tmp, "r2.trx", [("A", 0, 20), ("B", 22, 26)]),
            _write(self.tmp, "r3.trx", [("A", 0, 30), ("B", 31, 131)]),
        ]
        weights = usw.compute_weights(runs)
        self.assertEqual({"A": 20, "B": 6}, weights)
        self.assertIsInstance(weights["A"], int)

    def test_setup_gap_is_charged_to_next_class(self):
        trx = _write(self.tmp, "a.trx", [("A", 0, 5), ("B", 9, 10)])
        spans = usw.parse_trx_file(trx)
        self.assertAlmostEqual(5.0, spans["A"])
        self.assertAlmostEqual(5.0, spans["B"])

    def test_serial_run_weights_sum_to_wall_time(self):
        trx = _write(self.tmp, "a.trx", [("A", 1, 4), ("B", 6, 7), ("A", 8, 20), ("C", 21, 30)])
        spans = usw.parse_trx_file(trx)
        self.assertAlmostEqual(29.0, sum(spans.values()))

    def test_parallel_run_uses_per_lane_timelines(self):
        # X and Y overlap in time; each lane is its own timeline so neither steals the other's seconds.
        trx = _write(self.tmp, "p.trx", [("X", 0, 10), ("Y", 0, 6), ("Y", 8, 12), ("X", 10, 20)])
        spans = usw.parse_trx_file(trx, lanes={"X": "laneX", "Y": "laneY"})
        self.assertAlmostEqual(20.0, spans["X"])
        self.assertAlmostEqual(12.0, spans["Y"])

    def test_parallel_lane_first_test_charged_own_duration(self):
        trx = _write(self.tmp, "p.trx", [("Z", 0, 30), ("X", 20, 25), ("X", 25, 28)])
        spans = usw.parse_trx_file(trx, lanes={"Z": "laneZ", "X": "laneX"})
        self.assertAlmostEqual(8.0, spans["X"])

    def test_unknown_class_falls_into_default_lane(self):
        trx = _write(self.tmp, "p.trx", [("U1", 0, 10), ("U2", 5, 12), ("K", 0, 4)])
        spans = usw.parse_trx_file(trx, lanes={"K": "laneK"})
        # U1 and U2 share the default lane: 10 then 12-10.
        self.assertAlmostEqual(10.0, spans["U1"])
        self.assertAlmostEqual(2.0, spans["U2"])
        self.assertAlmostEqual(4.0, spans["K"])

    def test_prune_drops_classes_not_in_source(self):
        trx = _write(self.tmp, "a.trx", [("Keep", 0, 5), ("Gone", 5, 9)])
        self.assertEqual({"Keep": 5}, usw.compute_weights([trx], known_classes={"Keep", "Other"}))

    def test_main_keeps_only_test_classes_of_the_shared_discovery(self):
        isf = usw._load_shard_filter()
        helper = "Governance.GovernanceSqlServerCollection"
        test_class = isf.classes()[0]
        self.assertIn(helper, isf.declared_classes(), "self-check: the helper exists in the sources")
        self.assertNotIn(helper, isf.classes())
        trx = _write(self.tmp, "a.trx", [(test_class, 0, 5), (helper, 5, 9)])
        out = self.tmp / "weights.json"
        self.assertEqual(0, usw.main(["--output", str(out), str(trx)]))
        self.assertEqual({test_class: 5}, json.loads(out.read_text(encoding="utf-8")))

    def test_malformed_trx_is_skipped_with_warning(self):
        good = _write(self.tmp, "good.trx", [("A", 0, 5)])
        bad = self.tmp / "bad.trx"
        bad.write_text("<TestRun><Results>", encoding="utf-8")
        err = io.StringIO()
        self.assertEqual({"A": 5}, usw.compute_weights([good, bad], warn_stream=err))
        self.assertIn("::warning::", err.getvalue())

    def test_output_is_sorted_and_stable(self):
        run1 = FIXTURES / "shard-run-1.trx"
        run2 = FIXTURES / "shard-run-2.trx"
        with tempfile.TemporaryDirectory() as d:
            out_a = pathlib.Path(d) / "a.json"
            out_b = pathlib.Path(d) / "b.json"
            usw.update_weights([run2, run1], out_a)
            usw.update_weights([ FIXTURES ], out_b)

            text_a = out_a.read_text(encoding="utf-8")
            text_b = out_b.read_text(encoding="utf-8")
            self.assertEqual(text_a, text_b)
            parsed = json.loads(text_a)
            self.assertEqual(list(parsed.keys()), sorted(parsed.keys()))


class FakeGh:
    """Injectable runner for subprocess.run that records argv lists and fabricates gh output."""

    def __init__(self, runs, trx_files=6, results=None):
        self.runs = runs
        self.calls = []
        self.trx_files = trx_files
        self.results = results or {}

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        assert isinstance(argv, list), "argv must be a list"
        assert not kwargs.get("shell"), "shell=True is forbidden"
        if argv[:3] == ["gh", "run", "list"]:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([{"databaseId": r} for r in self.runs]), stderr="")
        if argv[:3] == ["gh", "run", "download"]:
            run_id = argv[3]
            dest = pathlib.Path(argv[argv.index("-D") + 1])
            results = self.results.get(int(run_id), [("A", 0, 10), ("B", 11, 20)])
            for i in range(self.trx_files):
                _write(dest, f"test-results-integration-{i + 1}/{i}.trx", results)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected command {argv}")


class FromRunTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name)

    def test_from_run_latest_selects_successful_main_push_runs(self):
        gh = FakeGh([105, 104, 103, 102, 101])
        paths = usw.fetch_run_trx("latest", 3, self.tmp, run_cmd=gh, err=io.StringIO())
        listing = gh.calls[0][0]
        for token in ("ci.yml", "main", "push", "success"):
            self.assertIn(token, listing)
        self.assertEqual(3, len(paths))
        self.assertEqual({"105", "104", "103"}, {p.name for p in paths})

    def test_from_run_skips_incomplete_or_security_only_runs(self):
        full = [("A", i, i + 1) for i in range(0, 40, 2)]
        gh = FakeGh([4, 3, 2, 1], results={3: [("A", 0, 1)]})
        gh.results = {4: full, 3: [("A", 0, 1)], 2: full, 1: full}
        err = io.StringIO()
        paths = usw.fetch_run_trx("latest", 2, self.tmp, run_cmd=gh, err=err)
        self.assertEqual({"4", "2"}, {p.name for p in paths})
        self.assertIn("3", err.getvalue())

        short = FakeGh([9], trx_files=5)
        with self.assertRaises(SystemExit):
            usw.fetch_run_trx("latest", 1, self.tmp / "short", run_cmd=short, err=io.StringIO())

    def test_from_run_rejects_non_numeric_run_id(self):
        gh = FakeGh([1])
        for bad in ("12;rm -rf /", "$(id)", "latest ", "-1", "1 2", ""):
            with self.assertRaises(SystemExit, msg=bad):
                usw.fetch_run_trx(bad, 1, self.tmp, run_cmd=gh, err=io.StringIO())
        self.assertEqual([], gh.calls, "no gh call may happen for a rejected id")

    def test_from_run_uses_argv_without_shell(self):
        gh = FakeGh([7, 6])
        usw.fetch_run_trx("latest", 1, self.tmp, run_cmd=gh, err=io.StringIO())
        self.assertGreaterEqual(len(gh.calls), 2)
        for argv, kwargs in gh.calls:
            self.assertIsInstance(argv, list)
            self.assertTrue(all(isinstance(a, str) for a in argv))
            self.assertFalse(kwargs.get("shell", False))
            self.assertEqual("gh", argv[0])

    def test_from_run_explicit_id_must_be_a_main_push_run(self):
        gh = FakeGh([50, 51])
        with self.assertRaises(SystemExit):
            usw.fetch_run_trx("999", 4, self.tmp, run_cmd=gh, err=io.StringIO())
        paths = usw.fetch_run_trx("51", 4, self.tmp / "ok", run_cmd=gh, err=io.StringIO())
        self.assertEqual({"51"}, {p.name for p in paths})

    def test_from_run_no_qualifying_run_leaves_file_untouched(self):
        out = self.tmp / "weights.json"
        out.write_text('{"Keep": 1}\n', encoding="utf-8")
        gh = FakeGh([1], trx_files=2)
        code = usw.main(["--from-run", "latest", "--output", str(out)], run_cmd=gh)
        self.assertNotEqual(0, code)
        self.assertEqual('{"Keep": 1}\n', out.read_text(encoding="utf-8"))

    def test_from_run_and_positional_inputs_are_exclusive(self):
        with self.assertRaises(SystemExit):
            usw.main(["--from-run", "latest", str(self.tmp)], run_cmd=FakeGh([1]))


class ShardReportTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name)

    def _report(self, results, weights):
        _write(self.tmp, "x.trx", results)
        out, err = io.StringIO(), io.StringIO()
        code = usw.shard_report(
            0, 1, self.tmp, names=sorted(weights), weights=weights, lanes={}, serial=frozenset(), threads=1, out=out, err=err
        )
        return code, out.getvalue(), err.getvalue()

    def test_shard_report_warns_above_threshold(self):
        code, out, err = self._report([("A", 0, 100)], {"A": 50})
        self.assertEqual(0, code)
        self.assertIn("::warning::", err)
        self.assertIn("| predicted", out.lower().replace("**", ""))

    def test_shard_report_silent_within_threshold(self):
        code, out, err = self._report([("A", 0, 55)], {"A": 50})
        self.assertEqual(0, code)
        self.assertEqual("", err)
        self.assertIn("A", out)

    def test_shard_report_warns_below_threshold(self):
        _, _, err = self._report([("A", 0, 10)], {"A": 50})
        self.assertIn("::warning::", err)

    def test_shard_report_lists_unweighted_classes(self):
        _write(self.tmp, "x.trx", [("A", 0, 10), ("New", 10, 20)])
        out = io.StringIO()
        usw.shard_report(0, 1, self.tmp, names=["A", "New"], weights={"A": 10}, lanes={}, serial=frozenset(), threads=1, out=out, err=io.StringIO())
        self.assertIn("New", out.getvalue())

    def test_shard_report_prediction_is_the_planner_estimate(self):
        isf = usw._load_shard_filter()
        names = ["A", "B", "C", "D"]
        weights = {"A": 100, "B": 60, "C": 50, "D": 10}
        lanes = {"A": "L1", "B": "L2", "C": "L1", "D": "S"}
        serial = frozenset({"S"})
        shards = isf.assign(names, weights, 2, lanes=lanes, serial_lanes=serial, threads=4)
        expected = isf.shard_estimate(shards[0], weights, lanes, serial, 4, isf.default_weight(weights, names))
        _write(self.tmp, "x.trx", [("A", 0, 30)])
        out = io.StringIO()
        usw.shard_report(0, 2, self.tmp, names=names, weights=weights, lanes=lanes, serial=serial, threads=4, out=out, err=io.StringIO())
        self.assertIn(f"| {expected:.0f} | 30 |", out.getvalue())

    def test_shard_report_without_trx_exits_zero(self):
        out, err = io.StringIO(), io.StringIO()
        code = usw.shard_report(0, 1, self.tmp, names=["A"], weights={"A": 1}, lanes={}, serial=frozenset(), threads=1, out=out, err=err)
        self.assertEqual(0, code)
        self.assertNotEqual("", out.getvalue())

    def test_shard_report_never_raises_on_garbage(self):
        (self.tmp / "bad.trx").write_text("not xml", encoding="utf-8")
        code = usw.shard_report(0, 1, self.tmp, names=["A"], weights={"A": 1}, lanes={}, serial=frozenset(), threads=1, out=io.StringIO(), err=io.StringIO())
        self.assertEqual(0, code)


if __name__ == "__main__":
    unittest.main()

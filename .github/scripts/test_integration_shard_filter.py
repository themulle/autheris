import importlib.util
import io
import json
import math
import pathlib
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location(
    "integration_shard_filter",
    pathlib.Path(__file__).with_name("integration-shard-filter.py"),
)
isf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(isf)


class IntegrationShardFilterTests(unittest.TestCase):
    def test_every_class_in_exactly_one_shard_for_4_and_6(self):
        weights = json.loads((isf.project / "ci-shard-weights.json").read_text(encoding="utf-8"))
        discovered = isf.classes()
        self.assertGreater(len(discovered), 50)

        for count in (4, 6):
            shards = isf.assign(discovered, weights, count)
            self.assertEqual(count, len(shards))
            filters = [isf.shard_filter(shards, i) for i in range(count)]

            assigned = [name for shard in shards for name in shard]
            self.assertEqual(sorted(discovered), sorted(assigned))

            for cls in discovered:
                fqn = f"{isf.NAMESPACE}{cls}.SampleTestMethod"
                matching = [i for i, f in enumerate(filters) if isf.matches_shard_filter(f, fqn)]
                self.assertEqual(1, len(matching), f"{cls} matched shards {matching} for count={count}")

    def test_last_shard_is_exact_complement(self):
        names = ["AlphaTests", "BetaTests", "GammaTests", "DeltaTests", "EpsilonTests", "ZetaTests"]
        weights = {"AlphaTests": 50.0, "BetaTests": 40.0, "GammaTests": 30.0, "DeltaTests": 20.0}
        shards = isf.assign(names, weights, 6)
        last_filter = isf.shard_filter(shards, 5)

        first_five = {n for s in shards[:-1] for n in s}
        for name in first_five:
            self.assertIn(f"FullyQualifiedName!~{isf.NAMESPACE}{name}.", last_filter)
            self.assertFalse(isf.matches_shard_filter(last_filter, f"{isf.NAMESPACE}{name}.Run"))

        for name in shards[-1]:
            self.assertNotIn(f"FullyQualifiedName!~{isf.NAMESPACE}{name}.", last_filter)
            self.assertTrue(isf.matches_shard_filter(last_filter, f"{isf.NAMESPACE}{name}.Run"))

    def test_unknown_class_lands_in_last_shard(self):
        names = ["AlphaTests", "BetaTests", "GammaTests", "DeltaTests", "EpsilonTests", "ZetaTests"]
        weights = {n: float((i + 1) * 10) for i, n in enumerate(names)}
        shards = isf.assign(names, weights, 6)
        filters = [isf.shard_filter(shards, i) for i in range(6)]

        unknown_fqn = f"{isf.NAMESPACE}BrandNewUnrecognizedClassTests.MyTest"
        matching = [i for i, f in enumerate(filters) if isf.matches_shard_filter(f, unknown_fqn)]
        self.assertEqual([5], matching)

    def test_default_weight_is_mean_of_file(self):
        weights = {"A": 10.0, "B": 20.0, "C": 60.0}
        self.assertAlmostEqual(30.0, isf.default_weight(weights))

        # An unweighted class "U" receives the mean weight (30.0), so it sorts ahead of "B" (20.0) and "A" (10.0).
        shards = isf.assign(["A", "B", "C", "U"], weights, 2)
        # Greedy order: C (60) -> shard 0; U (30) -> shard 1; B (20) -> shard 1 (load 50 vs 60); A (10) -> shard 1 (load 60 vs 60)
        self.assertIn("C", shards[0])
        self.assertIn("U", shards[1])

    def test_warning_when_unweighted_share_above_10_percent(self):
        weights = {f"C{i}": 20.0 for i in range(8)}
        # 2 unweighted out of 10 classes with equal mean weight = 20% > 10%
        names_over = [f"C{i}" for i in range(10)]
        buf = io.StringIO()
        isf.assign(names_over, weights, 4, warn_stream=buf)
        self.assertIn("::warning::", buf.getvalue())
        self.assertIn("20.0%", buf.getvalue())

        # 1 unweighted out of 20 classes with equal mean weight = 5% <= 10%
        weights_20 = {f"C{i}": 20.0 for i in range(19)}
        names_under = [f"C{i}" for i in range(20)]
        buf_under = io.StringIO()
        isf.assign(names_under, weights_20, 4, warn_stream=buf_under)
        self.assertEqual("", buf_under.getvalue())

    def test_security_always_selected(self):
        # SEC-OI-522-2: BASE_FILTER keeps all non-Spark/Parity Security tests in PR shards, even when tagged Oracle or Stress.
        for cats in (
            {"Security"},
            {"Security", "Oracle"},
            {"Security", "Stress"},
            {"Security", "Oracle", "Stress"},
            {"Security", "DatabricksContract"},
        ):
            self.assertTrue(isf.matches_category_filter(isf.BASE_FILTER, cats), f"Expected BASE_FILTER to select {cats}")

        # Non-security Oracle, Stress, Spark, and Parity tests are excluded from the PR shard filter.
        for excluded_cats in ({"Oracle"}, {"Stress"}, {"Oracle", "Stress"}, {"Spark"}, {"Parity"}):
            self.assertFalse(isf.matches_category_filter(isf.BASE_FILTER, excluded_cats), f"Expected BASE_FILTER to exclude {excluded_cats}")

        # Across 6 shards, every Security-tagged test method is selected by at least one PR job (shard filter or Spark job).
        weights = json.loads((isf.project / "ci-shard-weights.json").read_text(encoding="utf-8"))
        discovered = isf.classes()
        shards = isf.assign(discovered, weights, 6)
        shard_filters = [isf.shard_filter(shards, i) for i in range(6)]
        for cls in ("Federation.FederationSecurityTests", "OracleGatewayPathTests", "QueryDefenseStressTests"):
            fqn = f"{isf.NAMESPACE}{cls}.SampleSecurityTest"
            for extra in ((), ("Oracle",), ("Stress",)):
                cats = {"Security", *extra}
                matched = [i for i, f in enumerate(shard_filters) if isf.matches_shard_filter(f, fqn, cats)]
                self.assertEqual(1, len(matched), f"{fqn} with {cats} matched shards {matched}")

    def test_unknown_changes_output_runs_jobs(self):
        # SEC-OI-522-3: ci-changes.py fails closed on unknown/empty/error inputs, and ci.yml uses != 'false' for oracle-smoke and spark-integration-tests.
        ci_spec = importlib.util.spec_from_file_location(
            "ci_changes",
            pathlib.Path(__file__).with_name("ci-changes.py"),
        )
        ci_mod = importlib.util.module_from_spec(ci_spec)
        ci_spec.loader.exec_module(ci_mod)

        for event in ("push", "schedule", "workflow_dispatch", "unknown", ""):
            self.assertEqual({"dotnet": True, "oracle": True, "spark": True}, ci_mod.decide_all(event, "", ""))

        self.assertEqual(
            {"dotnet": True, "oracle": True, "spark": True},
            ci_mod.decide_all("pull_request", "a" * 40, "b" * 40, diff=lambda *a: None),
        )
        self.assertEqual(
            {"dotnet": True, "oracle": True, "spark": True},
            ci_mod.decide_all("pull_request", "a" * 40, "b" * 40, diff=lambda *a: []),
        )

        ci_yml = (isf.root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn(
            "if: ${{ !cancelled() && !(github.event_name == 'pull_request' && github.event.pull_request.draft == true) "
            "&& needs.changes.outputs.oracle != 'false' }}",
            ci_yml,
        )
        self.assertIn(
            "if: ${{ !cancelled() && !(github.event_name == 'pull_request' && github.event.pull_request.draft == true) "
            "&& needs.changes.outputs.spark != 'false' }}",
            ci_yml,
        )


def _write_lane_sources(dir_: pathlib.Path) -> None:
    (dir_ / "Defs.cs").write_text(
        """namespace Autheris.Tests.Integration;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class SerialThing
{
    public const string Name = "SerialThingName";
}

[CollectionDefinition(Name)]
public sealed class ParallelThing : ICollectionFixture<ParallelFixture>
{
    public const string Name = "ParallelThingName";
}
""",
        encoding="utf-8",
    )
    (dir_ / "Classes.cs").write_text(
        """namespace Autheris.Tests.Integration;

[Collection(SerialThing.Name)]
public sealed class SerialTests { }

/// <summary>doc</summary>
[Trait("Category", "Security")]
[Collection(ParallelThing.Name)]
public sealed class ParaTests { }

[Collection("ParallelThingName")]
public sealed class LiteralResolvedTests { }

[Collection("Parallel.Own")]
public sealed class OwnLaneTests { }

public sealed class PlainTests { }
""",
        encoding="utf-8",
    )


class LaneAwareAssignmentTests(unittest.TestCase):
    def test_class_lanes_parses_name_const_literal_and_serial_definitions(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            _write_lane_sources(d)
            lanes, serial = isf.class_lanes(d)
        self.assertEqual("SerialThing", lanes["SerialTests"])
        self.assertEqual("ParallelThing", lanes["ParaTests"])
        self.assertEqual("ParallelThing", lanes["LiteralResolvedTests"])
        self.assertEqual("Parallel.Own", lanes["OwnLaneTests"])
        self.assertEqual("default", lanes["PlainTests"])
        self.assertEqual(frozenset({"SerialThing"}), serial)

    def test_runner_threads_reads_xunit_runner_json(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            self.assertEqual(1, isf.runner_threads(d))
            (d / "xunit.runner.json").write_text('{"parallelizeTestCollections": true, "maxParallelThreads": 2}', encoding="utf-8")
            self.assertEqual(2, isf.runner_threads(d))
            (d / "xunit.runner.json").write_text('{"parallelizeTestCollections": false, "maxParallelThreads": 4}', encoding="utf-8")
            self.assertEqual(1, isf.runner_threads(d))
            (d / "xunit.runner.json").write_text("{broken", encoding="utf-8")
            self.assertEqual(1, isf.runner_threads(d))

    def test_runner_threads_capped_until_parallel_lanes_measured(self):
        self.assertEqual(2, isf.MODELLED_THREAD_CAP)
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "xunit.runner.json").write_text('{"parallelizeTestCollections": true, "maxParallelThreads": 4}', encoding="utf-8")
            self.assertEqual(isf.MODELLED_THREAD_CAP, isf.runner_threads(d))
            (d / "xunit.runner.json").write_text('{"parallelizeTestCollections": true, "maxParallelThreads": 64}', encoding="utf-8")
            self.assertEqual(isf.MODELLED_THREAD_CAP, isf.runner_threads(d))

    def test_estimate_makespan_formula(self):
        loads = {"S": 100.0, "a": 60.0, "b": 40.0, "c": 20.0}
        serial = frozenset({"S"})
        # serial 100 + max(max lane 60, parallel sum 120 / 4 = 30) = 160
        self.assertAlmostEqual(160.0, isf.estimate(loads, serial, 4))
        # threads 1: plain total
        self.assertAlmostEqual(220.0, isf.estimate(loads, serial, 1))
        # threads 2: 100 + max(60, 60) = 160
        self.assertAlmostEqual(160.0, isf.estimate(loads, serial, 2))
        self.assertEqual(0.0, isf.estimate({}, serial, 4))

    def test_assign_with_one_thread_matches_plain_lpt(self):
        weights = json.loads((isf.project / "ci-shard-weights.json").read_text(encoding="utf-8"))
        names = isf.classes()
        lanes = {n: ("L" + str(i % 7)) for i, n in enumerate(names)}
        plain = isf.assign(names, weights, 6)
        lane_aware = isf.assign(names, weights, 6, lanes=lanes, serial_lanes=frozenset({"L0"}), threads=1)
        self.assertEqual(plain, lane_aware)

    def test_assign_spreads_a_lane_across_shards(self):
        names = [f"G{i}" for i in range(6)] + ["Solo1", "Solo2", "Solo3"]
        weights = {n: 100.0 for n in names}
        lanes = {f"G{i}": "Gov" for i in range(6)}
        shards = isf.assign(names, weights, 3, lanes=lanes, serial_lanes=frozenset(), threads=4)
        per_shard = [sum(1 for n in s if n.startswith("G")) for s in shards]
        # The shared lane must not pile onto one shard even though the plain LPT would be indifferent.
        self.assertEqual([2, 2, 2], per_shard)

    def test_last_shard_remains_exact_complement_with_lanes(self):
        names = [f"C{i}" for i in range(30)] + ["NoWeightNoLane"]
        weights = {f"C{i}": float(i + 1) for i in range(25)}
        lanes = {f"C{i}": f"L{i % 3}" for i in range(20)}
        shards = isf.assign(names, weights, 6, lanes=lanes, serial_lanes=frozenset({"L1"}), threads=4)
        self.assertEqual(sorted(names), sorted(n for s in shards for n in s))
        filters = [isf.shard_filter(shards, i) for i in range(6)]
        for n in names:
            fqn = f"{isf.NAMESPACE}{n}.T"
            self.assertEqual(1, len([i for i, f in enumerate(filters) if isf.matches_shard_filter(f, fqn)]), n)

    def test_union_of_shards_is_all_classes_for_adversarial_weights(self):
        names = [f"C{i}" for i in range(40)]
        adversarial = {
            "nan": {"C0": float("nan"), "C1": 5.0},
            "inf": {"C0": float("inf"), "C1": float("-inf")},
            "negative": {f"C{i}": -10.0 for i in range(10)},
            "zero": {n: 0 for n in names},
            "empty": {},
            "unknown": {"DoesNotExist": 1e9},
            "huge": {"C0": 1e308, "C1": 1e308},
        }
        for label, weights in adversarial.items():
            for count in (1, 2, 6):
                shards = isf.assign(names, weights, count, lanes={"C0": "x", "C1": "x"}, serial_lanes=frozenset({"x"}), threads=4)
                self.assertEqual(sorted(names), sorted(n for s in shards for n in s), f"{label}/{count}")
                filters = [isf.shard_filter(shards, i) for i in range(count)]
                for n in names:
                    fqn = f"{isf.NAMESPACE}{n}.T"
                    matched = [i for i, f in enumerate(filters) if isf.matches_shard_filter(f, fqn)]
                    self.assertEqual(1, len(matched), f"{label}/{count}/{n}")

    def test_default_weight_ignores_non_finite_and_negative_entries(self):
        self.assertTrue(math.isfinite(isf.default_weight({"A": float("nan"), "B": 10.0, "C": -4.0})))

    def test_malformed_weights_file_exits_nonzero(self):
        for content in ("{broken", "[1, 2]", "", '{"A": "x"}', '"text"'):
            with tempfile.TemporaryDirectory() as d:
                d = pathlib.Path(d)
                (d / "Some.cs").write_text("namespace Autheris.Tests.Integration;\npublic sealed class SomeTests { }\n", encoding="utf-8")
                (d / "ci-shard-weights.json").write_text(content, encoding="utf-8")
                buf = io.StringIO()
                with self.assertRaises(SystemExit) as ctx:
                    isf.main(["0", "6"], project_dir=d, out=buf)
                self.assertNotIn(ctx.exception.code, (0, None), content)
                self.assertEqual("", buf.getvalue(), "no filter may be printed for a malformed weights file")

    def test_missing_weights_file_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit) as ctx:
                isf.main(["0", "6"], project_dir=pathlib.Path(d), out=io.StringIO())
            self.assertNotIn(ctx.exception.code, (0, None))

    def test_main_prints_filter_for_valid_weights(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "Some.cs").write_text("namespace Autheris.Tests.Integration;\npublic sealed class SomeTests { }\n", encoding="utf-8")
            (d / "ci-shard-weights.json").write_text('{"SomeTests": 3}', encoding="utf-8")
            buf = io.StringIO()
            isf.main(["0", "1"], project_dir=d, out=buf)
            self.assertEqual(isf.BASE_FILTER, buf.getvalue().strip())


if __name__ == "__main__":
    unittest.main()

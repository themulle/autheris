#!/usr/bin/env python3
"""Update tests/Autheris.Tests.Integration/ci-shard-weights.json from TRX test results (WP-OI-CI-2 #519, #1696).

Usage:
  update-shard-weights.py [--output <path>] <trx-file-or-dir> [<trx-file-or-dir> ...]
  update-shard-weights.py [--output <path>] --from-run latest|<run-id> [--runs N]
  update-shard-weights.py --shard-report <index> <count> <trx-dir>

Weights are gap-attributed: the results of a timeline are sorted by (start, end) and each is charged `end - previous end`
(the first one `end - start`), so in a serial run the class weights sum to the shard wall time including fixture and
collection start. TRX `duration` is never used (it excludes per-test async setup). A TRX whose results overlap (parallel
collections) is split into one timeline per lane (xUnit collection from the test sources). The weight of a class is the median
across the supplied runs, rounded to 0.1 s (integers for whole seconds), restricted to the test classes of the sources. Class
discovery, lanes and the shard model are shared with integration-shard-filter.py (`scan`, `classes`, `class_lanes`,
`planned_classes`, `shard_estimate`), so the weights, the plan and the report see the same classes.

`--from-run` is a local maintenance mode: it asks `gh` (argv list, no shell) for successful `ci.yml` push runs on `main` and
downloads their integration TRX artifacts. `--shard-report` prints a Markdown predicted-vs-measured table for one shard and
always exits 0 (it runs as a non-blocking CI step).
"""
import argparse
from collections import defaultdict
from datetime import datetime
import importlib.util
import json
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile
from typing import Iterable
import xml.etree.ElementTree as ET

NAMESPACE = "Autheris.Tests.Integration."
root = pathlib.Path(__file__).resolve().parents[2]
default_output = root / "tests" / "Autheris.Tests.Integration" / "ci-shard-weights.json"
RUN_ID = re.compile(r"\d+")
SHARD_COUNT = 6
MIN_RESULT_SHARE = 0.9
REPORT_WARN_HIGH = 1.6
REPORT_WARN_LOW = 0.6


def _load_shard_filter():
    """Load the sibling filter script by path (`python -I` keeps the script directory off sys.path)."""
    spec = importlib.util.spec_from_file_location(
        "integration_shard_filter", pathlib.Path(__file__).with_name("integration-shard-filter.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _normalize_class_name(raw_class: str) -> str:
    cls = raw_class.strip()
    if cls.startswith(NAMESPACE):
        cls = cls[len(NAMESPACE) :]
    if "+" in cls:
        cls = cls.split("+", 1)[0]
    return cls


def _class_from_test_name(test_name: str) -> str | None:
    head = test_name.split("(", 1)[0].strip()
    if "." not in head:
        return None
    raw_class = head.rsplit(".", 1)[0]
    return _normalize_class_name(raw_class)


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.strip())


def read_results(trx_path: pathlib.Path) -> list[tuple[datetime, datetime, str]]:
    """Return [(start, end, class)] for every timed result of one TRX file."""
    root_el = ET.parse(trx_path).getroot()

    test_id_to_class: dict[str, str] = {}
    for elem in root_el.iter():
        if _local_name(elem.tag) == "UnitTest":
            test_id = elem.attrib.get("id")
            if not test_id:
                continue
            for child in elem:
                if _local_name(child.tag) == "TestMethod":
                    cls_attr = child.attrib.get("className")
                    if cls_attr:
                        test_id_to_class[test_id] = _normalize_class_name(cls_attr)

    results: list[tuple[datetime, datetime, str]] = []
    for elem in root_el.iter():
        if _local_name(elem.tag) != "UnitTestResult":
            continue
        cls_name = test_id_to_class.get(elem.attrib.get("testId", "")) or _class_from_test_name(elem.attrib.get("testName", ""))
        start_str = elem.attrib.get("startTime")
        end_str = elem.attrib.get("endTime")
        if cls_name and start_str and end_str:
            results.append((_parse_iso(start_str), _parse_iso(end_str), cls_name))
    return results


def _has_overlap(ordered: list[tuple[datetime, datetime, str]]) -> bool:
    latest_end = None
    for start, end, _ in ordered:
        if latest_end is not None and start < latest_end:
            return True
        latest_end = end if latest_end is None or end > latest_end else latest_end
    return False


def _attribute(timeline: list[tuple[datetime, datetime, str]], into: dict[str, float]) -> None:
    prev_end = None
    for start, end, cls_name in timeline:
        charged_from = start if prev_end is None else prev_end
        if prev_end is None or end > prev_end:
            into[cls_name] += max(0.0, (end - charged_from).total_seconds())
            prev_end = end


def attribute_results(
    results: list[tuple[datetime, datetime, str]], lanes: dict[str, str] | None = None
) -> dict[str, float]:
    """Gap attribution: one global timeline for serial runs, one timeline per lane when results overlap."""
    ordered = sorted(results, key=lambda r: (r[0], r[1]))
    weights: dict[str, float] = defaultdict(float)
    if not _has_overlap(ordered):
        _attribute(ordered, weights)
        return dict(weights)
    lanes = lanes or {}
    by_lane: dict[str, list[tuple[datetime, datetime, str]]] = defaultdict(list)
    for item in ordered:
        by_lane[lanes.get(item[2], "default")].append(item)
    for timeline in by_lane.values():
        _attribute(timeline, weights)
    return dict(weights)


def parse_trx_file(trx_path: pathlib.Path, lanes: dict[str, str] | None = None) -> dict[str, float]:
    """Return {class_name: gap-attributed seconds} for one TRX file."""
    return attribute_results(read_results(trx_path), lanes)


def collect_trx_files(paths: Iterable[pathlib.Path]) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for p in paths:
        if p.is_file() and p.suffix.lower() == ".trx":
            found.append(p)
        elif p.is_dir():
            found.extend(sorted(p.rglob("*.trx")))
    return sorted(set(found))


def _round_weight(val: float) -> int | float:
    r = round(val, 1)
    return int(r) if r.is_integer() else r


def compute_weights(
    trx_paths: Iterable[pathlib.Path],
    lanes: dict[str, str] | None = None,
    known_classes: Iterable[str] | None = None,
    warn_stream=None,
) -> dict[str, int | float]:
    files = collect_trx_files(trx_paths)
    if not files:
        raise ValueError("No .trx files found in the provided paths.")
    warn_stream = sys.stderr if warn_stream is None else warn_stream

    per_class_runs: dict[str, list[float]] = defaultdict(list)
    parsed = 0
    for trx in files:
        try:
            spans = parse_trx_file(trx, lanes)
        except (ET.ParseError, ValueError, OSError) as exc:
            print(f"::warning::skipping unreadable TRX {trx.name}: {exc}", file=warn_stream)
            continue
        parsed += 1
        for cls_name, span in spans.items():
            per_class_runs[cls_name].append(span)
    if parsed == 0:
        raise ValueError("No readable .trx files found in the provided paths.")

    known = None if known_classes is None else set(known_classes)
    weights: dict[str, int | float] = {}
    for cls_name in sorted(per_class_runs):
        if known is not None and cls_name not in known:
            continue
        weights[cls_name] = _round_weight(statistics.median(per_class_runs[cls_name]))
    return weights


def format_weights_json(weights: dict[str, int | float]) -> str:
    ordered = {k: weights[k] for k in sorted(weights)}
    return json.dumps(ordered, indent=2) + "\n"


def update_weights(
    trx_paths: Iterable[pathlib.Path],
    output_path: pathlib.Path = default_output,
    lanes: dict[str, str] | None = None,
    known_classes: Iterable[str] | None = None,
) -> dict[str, int | float]:
    weights = compute_weights(trx_paths, lanes, known_classes)
    output_path.write_text(format_weights_json(weights), encoding="utf-8")
    return weights


def _count_results(trx_files: list[pathlib.Path]) -> int:
    total = 0
    for trx in trx_files:
        try:
            total += len(read_results(trx))
        except (ET.ParseError, ValueError, OSError):
            continue
    return total


def fetch_run_trx(
    spec: str,
    runs: int,
    work_dir: pathlib.Path,
    run_cmd=subprocess.run,
    err=None,
) -> list[pathlib.Path]:
    """Download integration TRX artifacts of green `ci.yml` push runs on main; returns one directory per qualifying run."""
    err = sys.stderr if err is None else err
    if spec != "latest" and not RUN_ID.fullmatch(spec):
        sys.exit(f"--from-run expects 'latest' or a numeric run id, got {spec!r}")
    if runs < 1:
        sys.exit("--runs must be >= 1")

    listing = run_cmd(
        [
            "gh", "run", "list", "--workflow", "ci.yml", "--branch", "main", "--event", "push",
            "--status", "success", "--limit", "10" if spec == "latest" else "100", "--json", "databaseId",
        ],
        capture_output=True, text=True, check=True,
    )
    ids = [str(item["databaseId"]) for item in json.loads(listing.stdout) if RUN_ID.fullmatch(str(item.get("databaseId", "")))]
    if spec == "latest":
        candidates = ids
    elif spec in ids:
        candidates = [spec]
    else:
        sys.exit(f"run {spec} is not a successful ci.yml push run on main")

    downloaded: list[tuple[str, pathlib.Path, list[pathlib.Path], int]] = []
    for run_id in candidates:
        dest = work_dir / run_id
        try:
            run_cmd(
                ["gh", "run", "download", run_id, "-p", "test-results-integration-*", "-D", str(dest)],
                capture_output=True, text=True, check=True,
            )
        except (subprocess.CalledProcessError, OSError) as exc:
            print(f"skipping run {run_id}: download failed ({exc})", file=err)
            continue
        files = collect_trx_files([dest])
        downloaded.append((run_id, dest, files, _count_results(files)))

    largest = max((count for *_, count in downloaded), default=0)
    selected: list[pathlib.Path] = []
    for run_id, dest, files, count in downloaded:
        if len(files) < SHARD_COUNT or count < MIN_RESULT_SHARE * largest:
            print(f"skipping run {run_id}: {len(files)} TRX files, {count} results (incomplete or security-only run)", file=err)
            continue
        if len(selected) < runs:
            selected.append(dest)
    if not selected:
        sys.exit("no qualifying run found; weights file left untouched")
    return selected


def shard_report(
    index: int,
    count: int,
    trx_dir: pathlib.Path,
    *,
    names: list[str],
    weights: dict[str, float],
    lanes: dict[str, str],
    serial: frozenset[str],
    threads: int,
    out=None,
    err=None,
) -> int:
    """Write a Markdown predicted-vs-measured table for one shard. Never fails the caller."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    try:
        files = collect_trx_files([trx_dir])
        results: list[tuple[datetime, datetime, str]] = []
        for trx in files:
            try:
                results.extend(read_results(trx))
            except (ET.ParseError, ValueError, OSError):
                continue
        print(f"### Shard timing report (shard {index + 1}/{count})\n", file=out)
        if not results:
            print("No TRX results found for this shard; nothing to report.", file=out)
            return 0

        isf = _load_shard_filter()
        shards = isf.assign(names, weights, count, lanes=lanes, serial_lanes=serial, threads=threads)
        members = shards[index]
        predicted = isf.shard_estimate(members, weights, lanes, serial, threads, isf.default_weight(weights, names))
        measured = (max(r[1] for r in results) - min(r[0] for r in results)).total_seconds()
        ratio = measured / predicted if predicted > 0 else float("inf")
        unweighted = sorted(n for n in members if n not in weights)

        print("| predicted (s) | measured (s) | ratio | unweighted classes |", file=out)
        print("|---:|---:|---:|---|", file=out)
        print(f"| {predicted:.0f} | {measured:.0f} | {ratio:.2f} | {', '.join(unweighted) or '-'} |\n", file=out)

        attributed = attribute_results(results, lanes if threads > 1 else None)
        top = sorted(attributed.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        print("| top classes by measured time | measured (s) | weight (s) |", file=out)
        print("|---|---:|---:|", file=out)
        for name, seconds in top:
            weight = weights.get(name)
            print(f"| {name} | {seconds:.0f} | {'-' if weight is None else weight} |", file=out)

        if ratio > REPORT_WARN_HIGH or ratio < REPORT_WARN_LOW:
            print(
                f"::warning::Shard {index + 1} measured {measured:.0f}s vs predicted {predicted:.0f}s (ratio {ratio:.2f}); "
                "consider regenerating ci-shard-weights.json (docs/endpoints-and-testing.md, section 2.4)",
                file=err,
            )
    except Exception as exc:  # the report must never fail the job
        print(f"Shard timing report unavailable: {type(exc).__name__}", file=out)
    return 0


def main(argv: list[str] | None = None, run_cmd=subprocess.run) -> int:
    parser = argparse.ArgumentParser(description="Update ci-shard-weights.json from TRX files.")
    parser.add_argument("-o", "--output", type=pathlib.Path, default=default_output, help="Path to ci-shard-weights.json")
    parser.add_argument("--from-run", metavar="latest|ID", help="download TRX artifacts of green main push runs via gh")
    parser.add_argument("--runs", type=int, default=4, help="runs to aggregate with --from-run (default 4)")
    parser.add_argument("--shard-report", nargs=3, metavar=("INDEX", "COUNT", "TRX_DIR"), help="print a timing report for one shard")
    parser.add_argument("inputs", nargs="*", type=pathlib.Path, help="TRX files or directories containing TRX files")
    args = parser.parse_args(argv)

    modes = sum(bool(x) for x in (args.from_run, args.shard_report, args.inputs))
    if modes != 1:
        parser.error("choose exactly one of: positional TRX inputs, --from-run, --shard-report")

    if args.shard_report:
        try:
            index, count, trx_dir = int(args.shard_report[0]), int(args.shard_report[1]), pathlib.Path(args.shard_report[2])
            isf = _load_shard_filter()
            scanned = isf.scan()
            lanes, serial = isf.class_lanes(scanned=scanned)
            weights = isf.load_weights(isf.project / "ci-shard-weights.json")
            return shard_report(
                index,
                count,
                trx_dir,
                names=isf.planned_classes(weights, scanned=scanned),
                weights=weights,
                lanes=lanes,
                serial=serial,
                threads=isf.runner_threads(),
            )
        except (Exception, SystemExit) as exc:  # non-blocking by contract
            print(f"Shard timing report unavailable: {type(exc).__name__}")
            return 0

    isf = _load_shard_filter()
    scanned = isf.scan()
    lanes, _ = isf.class_lanes(scanned=scanned)
    known = isf.classes(scanned=scanned)
    if args.from_run:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                dirs = fetch_run_trx(args.from_run, args.runs, pathlib.Path(tmp), run_cmd=run_cmd)
            except subprocess.CalledProcessError as exc:
                print(f"gh failed: {exc}", file=sys.stderr)
                return 1
            except SystemExit as exc:
                print(exc.code, file=sys.stderr)
                return 1
            weights = compute_weights(dirs, lanes, known)
    else:
        weights = compute_weights(args.inputs, lanes, known)
    args.output.write_text(format_weights_json(weights), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Print the `dotnet test --filter` expression for one CI shard of Autheris.Tests.Integration (WP-TS-02, WP-OI-CI-2 #519).

Usage: integration-shard-filter.py <shard-index> <shard-count>

Test classes are read from the test sources and assigned greedily (longest first) by the measured wall times in
tests/Autheris.Tests.Integration/ci-shard-weights.json; a class without a measurement weighs the mean measured weight of the
weights file (or FALLBACK_WEIGHT when the file is empty). When unweighted classes exceed 10% of the total weight, a
GitHub Actions `::warning::` is emitted to stderr.
The assignment is collection-aware: classes sharing an xUnit collection run on one lane, and with parallel test collections
(xunit.runner.json) the lanes of a shard overlap. Each class goes to the shard with the lowest estimated makespan
(`estimate`); with one runner thread this is exactly the plain longest-first balance.
A malformed or missing weights file exits non-zero before any filter is printed (the CI step then fails; it never selects
nothing or everything silently).
Shards 0..n-2 select their classes explicitly. The last shard is the exact complement of the others, so every test runs in
exactly one shard, including tests in classes this script does not recognise.
"""
import json
import math
import pathlib
import re
import sys

NAMESPACE = "Autheris.Tests.Integration."
FALLBACK_WEIGHT = 10.0
UNWEIGHTED_WARN_THRESHOLD = 0.10
# Upper bound for the concurrency the assignment models until the parallel lanes are measured on CI.
MODELLED_THREAD_CAP = 2
EMPTY_SHARD_PREDICATE = "FullyQualifiedName~--no-such-test-class--"
BASE_FILTER = "Category!=Spark&Category!=Parity&((Category!=Oracle&Category!=Stress)|Category=Security)"

root = pathlib.Path(__file__).resolve().parents[2]
project = root / "tests" / "Autheris.Tests.Integration"


def classes(project_dir: pathlib.Path = project) -> list[str]:
    ns_pattern = re.compile(r"^\s*namespace\s+([A-Za-z0-9_.]+)", re.MULTILINE)
    cls_pattern = re.compile(r"^\s*public\s+(?:sealed\s+|partial\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
    found = set()
    for path in project_dir.rglob("*.cs"):
        if any(part in ("bin", "obj") for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8-sig")
        ns_match = ns_pattern.search(text)
        ns = ns_match.group(1) if ns_match else NAMESPACE.rstrip(".")
        prefix = f"{ns[len(NAMESPACE):]}." if ns.startswith(NAMESPACE) else ""
        for name in cls_pattern.findall(text):
            if name.endswith("Fixture"):
                continue
            found.add(f"{prefix}{name}")
    return sorted(found)


def _valid_weight(value) -> float | None:
    """A usable weight is a finite, non-negative number; anything else is treated as missing (never raises)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) and number >= 0.0 else None


def default_weight(weights: dict[str, float]) -> float:
    usable = [w for w in (_valid_weight(v) for v in weights.values()) if w is not None]
    if not usable:
        return FALLBACK_WEIGHT
    return sum(usable) / len(usable)


def class_weight(name: str, weights: dict[str, float], fallback: float) -> float:
    weight = _valid_weight(weights.get(name))
    return fallback if weight is None else weight


def unweighted_warning(names: list[str], weights: dict[str, float]) -> str | None:
    if not names:
        return None
    fallback = default_weight(weights)
    unweighted = [n for n in names if _valid_weight(weights.get(n)) is None]
    if not unweighted:
        return None
    unweighted_total = len(unweighted) * fallback
    total = sum(class_weight(n, weights, fallback) for n in names)
    if total > 0.0 and (unweighted_total / total) > UNWEIGHTED_WARN_THRESHOLD:
        share = unweighted_total / total
        return (
            f"::warning::Unweighted integration test classes ({len(unweighted)}/{len(names)}) "
            f"account for {share:.1%} of total shard weight (> 10%); "
            "run .github/scripts/update-shard-weights.py"
        )
    return None


_ATTR_PREFIXES = ("[", "///", "//")


def _attribute_block(lines: list[str], decl_line: int) -> str:
    """Attribute and comment lines directly above a declaration."""
    block: list[str] = []
    i = decl_line - 1
    while i >= 0 and (not lines[i].strip() or lines[i].strip().startswith(_ATTR_PREFIXES)):
        block.append(lines[i])
        i -= 1
    return "\n".join(reversed(block))


def class_lanes(project_dir: pathlib.Path = project) -> tuple[dict[str, str], frozenset[str]]:
    """Map each test class to the lane (xUnit collection) it runs on, plus the lanes that run alone.

    `[Collection(X.Name)]` -> lane `X`; a literal equal to a definition's `Name` const -> that definition; any other literal ->
    the literal itself; no attribute -> `default`. Lanes whose `[CollectionDefinition(..., DisableParallelization = true)]`
    is set are serial.
    """
    ns_pattern = re.compile(r"^\s*namespace\s+([A-Za-z0-9_.]+)", re.MULTILINE)
    cls_pattern = re.compile(r"^\s*public\s+(?:sealed\s+|partial\s+|abstract\s+|static\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
    name_const = re.compile(r'const\s+string\s+Name\s*=\s*"([^"]+)"')
    collection_attr = re.compile(r"\[Collection\(\s*([^)]*?)\s*\)\]")
    serial_attr = re.compile(r"\[CollectionDefinition\([^)]*DisableParallelization\s*=\s*true", re.DOTALL)

    declared: list[tuple[str, str, str, str]] = []  # (class key, bare name, attribute block, body)
    for path in sorted(project_dir.rglob("*.cs")):
        if any(part in ("bin", "obj") for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8-sig")
        ns_match = ns_pattern.search(text)
        ns = ns_match.group(1) if ns_match else NAMESPACE.rstrip(".")
        prefix = f"{ns[len(NAMESPACE):]}." if ns.startswith(NAMESPACE) else ""
        lines = text.split("\n")
        matches = list(cls_pattern.finditer(text))
        for i, match in enumerate(matches):
            decl_line = text.count("\n", 0, match.start()) + (1 if text[match.start()] == "\n" else 0)
            body_end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            declared.append(
                (f"{prefix}{match.group(1)}", match.group(1), _attribute_block(lines, decl_line), text[match.end():body_end])
            )

    definitions: dict[str, str] = {}  # collection name literal -> definition class
    serial: set[str] = set()
    for _, bare, attrs, body in declared:
        if "CollectionDefinition" not in attrs:
            continue
        const = name_const.search(body)
        if const:
            definitions[const.group(1)] = bare
        if serial_attr.search(attrs):
            serial.add(bare)

    # Classes without [Collection] all run in one serial assembly collection (CollectionBehavior.CollectionPerAssembly),
    # so they form a single "default" lane rather than one lane per class.
    lanes: dict[str, str] = {}
    for key, bare, attrs, _ in declared:
        if bare.endswith("Fixture"):
            continue
        attr = collection_attr.findall(attrs)
        if not attr:
            lanes[key] = "default"
            continue
        arg = attr[-1].strip()
        literal = re.fullmatch(r'"([^"]*)"', arg)
        if literal:
            lanes[key] = definitions.get(literal.group(1), literal.group(1))
        else:
            lanes[key] = arg[: -len(".Name")] if arg.endswith(".Name") else arg
    return lanes, frozenset(serial)


def runner_threads(project_dir: pathlib.Path = project) -> int:
    """Concurrent collection lanes per run; 1 whenever the runner config is absent, unreadable or serial (conservative)."""
    try:
        config = json.loads((project_dir / "xunit.runner.json").read_text(encoding="utf-8"))
        if config.get("parallelizeTestCollections") is True:
            threads = config.get("maxParallelThreads")
            if isinstance(threads, int) and not isinstance(threads, bool) and threads >= 1:
                return min(threads, MODELLED_THREAD_CAP)
    except (OSError, ValueError, AttributeError):
        pass
    return 1


def estimate(lane_loads: dict[str, float], serial: frozenset[str], threads: int) -> float:
    """Estimated shard makespan: serial lanes run alone, the other lanes share `threads` workers (never faster than the longest lane)."""
    serial_total = sum(load for lane, load in lane_loads.items() if lane in serial)
    parallel = [load for lane, load in lane_loads.items() if lane not in serial]
    if not parallel:
        return serial_total
    return serial_total + max(max(parallel), sum(parallel) / max(threads, 1))


def assign(
    names: list[str],
    weights: dict[str, float],
    count: int,
    warn_stream=None,
    lanes: dict[str, str] | None = None,
    serial_lanes: frozenset[str] = frozenset(),
    threads: int = 1,
) -> list[list[str]]:
    if count < 1:
        raise ValueError(f"count must be >= 1, got {count}")
    fallback = default_weight(weights)
    if warn_stream is not None:
        warning = unweighted_warning(names, weights)
        if warning is not None:
            print(warning, file=warn_stream)

    shards: list[list[str]] = [[] for _ in range(count)]
    ordered = sorted(names, key=lambda n: (-class_weight(n, weights, fallback), n))
    if threads <= 1 or not lanes:
        loads = [0.0] * count
        for name in ordered:
            target = loads.index(min(loads))
            shards[target].append(name)
            loads[target] += class_weight(name, weights, fallback)
        return shards

    lane_loads: list[dict[str, float]] = [{} for _ in range(count)]
    for name in ordered:
        weight = class_weight(name, weights, fallback)
        lane = lanes.get(name, "default")
        best, best_value = 0, math.inf
        for index in range(count):
            trial = dict(lane_loads[index])
            trial[lane] = trial.get(lane, 0.0) + weight
            value = estimate(trial, serial_lanes, threads)
            if value < best_value:
                best, best_value = index, value
        shards[best].append(name)
        lane_loads[best][lane] = lane_loads[best].get(lane, 0.0) + weight
    return shards


def shard_filter(shards: list[list[str]], index: int, base_filter: str = BASE_FILTER) -> str:
    count = len(shards)
    if count < 1 or not 0 <= index < count:
        raise ValueError(f"invalid shard {index}/{count}")
    if count == 1:
        return base_filter
    if index < count - 1:
        selected = "|".join(f"FullyQualifiedName~{NAMESPACE}{name}." for name in sorted(shards[index]))
        # An empty shard must select nothing; falling back to base_filter would run every test in this shard too.
        return f"{base_filter}&({selected})" if selected else f"{base_filter}&{EMPTY_SHARD_PREDICATE}"
    others = sorted(name for shard in shards[:-1] for name in shard)
    excluded = "&".join(f"FullyQualifiedName!~{NAMESPACE}{name}." for name in others)
    return f"{base_filter}&{excluded}" if excluded else base_filter


def _tokenize_filter(expr: str) -> list[str]:
    return [t for t in re.findall(r"\(|\)|&|\||[^()&|\s]+", expr) if t]


def _eval_tokens(tokens: list[str], pos: int, fqn: str, cats: set[str]) -> tuple[bool, int]:
    """Recursive-descent evaluator for `dotnet test --filter` expressions (`|`, `&`, `(...)`)."""
    lhs, pos = _eval_and(tokens, pos, fqn, cats)
    while pos < len(tokens) and tokens[pos] == "|":
        rhs, pos = _eval_and(tokens, pos + 1, fqn, cats)
        lhs = lhs or rhs
    return lhs, pos


def _eval_and(tokens: list[str], pos: int, fqn: str, cats: set[str]) -> tuple[bool, int]:
    lhs, pos = _eval_atom(tokens, pos, fqn, cats)
    while pos < len(tokens) and tokens[pos] == "&":
        rhs, pos = _eval_atom(tokens, pos + 1, fqn, cats)
        lhs = lhs and rhs
    return lhs, pos


def _eval_atom(tokens: list[str], pos: int, fqn: str, cats: set[str]) -> tuple[bool, int]:
    if pos >= len(tokens):
        raise ValueError("unexpected end of filter expression")
    tok = tokens[pos]
    if tok == "(":
        val, pos = _eval_tokens(tokens, pos + 1, fqn, cats)
        if pos >= len(tokens) or tokens[pos] != ")":
            raise ValueError("unclosed '(' in filter expression")
        return val, pos + 1
    if tok.startswith("Category!="):
        return (tok[len("Category!="):] not in cats), pos + 1
    if tok.startswith("Category="):
        return (tok[len("Category="):] in cats), pos + 1
    if tok.startswith("FullyQualifiedName!~"):
        needle = tok[len("FullyQualifiedName!~"):]
        return ((needle not in fqn) if fqn else True), pos + 1
    if tok.startswith("FullyQualifiedName~"):
        needle = tok[len("FullyQualifiedName~"):]
        return ((needle in fqn) if fqn else True), pos + 1
    raise ValueError(f"unsupported filter predicate: {tok}")


def matches_category_filter(filter_expr: str, categories=()) -> bool:
    """Evaluate a filter expression against a set of Category traits."""
    tokens = _tokenize_filter(filter_expr)
    val, pos = _eval_tokens(tokens, 0, "", set(categories))
    if pos != len(tokens):
        raise ValueError(f"trailing tokens at {pos}: {tokens[pos:]}")
    return val


def matches_shard_filter(filter_expr: str, fqn: str, categories=()) -> bool:
    """Evaluate a shard filter expression against a test method FullyQualifiedName and Category traits."""
    tokens = _tokenize_filter(filter_expr)
    val, pos = _eval_tokens(tokens, 0, fqn, set(categories))
    if pos != len(tokens):
        raise ValueError(f"trailing tokens at {pos}: {tokens[pos:]}")
    return val


def load_weights(path: pathlib.Path) -> dict[str, float]:
    """Read the weights file; any problem is fatal so the shard job fails instead of silently mis-filtering."""
    try:
        weights = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        sys.exit(f"::error::cannot read {path.name}: {exc}")
    if not isinstance(weights, dict) or any(
        not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, (int, float)) for k, v in weights.items()
    ):
        sys.exit(f"::error::{path.name} must be a JSON object mapping class names to numbers")
    return weights


def main(argv: list[str] | None = None, project_dir: pathlib.Path = project, out=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    out = sys.stdout if out is None else out
    try:
        index, count = int(argv[0]), int(argv[1])
    except (IndexError, ValueError):
        sys.exit("usage: integration-shard-filter.py <shard-index> <shard-count>")
    if count < 1 or not 0 <= index < count:
        sys.exit(f"invalid shard {index}/{count}")

    weights = load_weights(project_dir / "ci-shard-weights.json")
    lanes, serial_lanes = class_lanes(project_dir)
    shards = assign(
        classes(project_dir),
        weights,
        count,
        warn_stream=sys.stderr,
        lanes=lanes,
        serial_lanes=serial_lanes,
        threads=runner_threads(project_dir),
    )
    print(shard_filter(shards, index), file=out)


if __name__ == "__main__":
    main()

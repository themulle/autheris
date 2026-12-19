#!/usr/bin/env python3
"""Print the `dotnet test --filter` expression for one CI shard of Autheris.Tests.Integration (WP-TS-02, WP-OI-CI-2 #519, #1988).

Usage: integration-shard-filter.py <shard-index> <shard-count>

Class discovery (`scan`, shared with update-shard-weights.py) reads the test sources. Only test classes are planned: public,
top-level, non-abstract classes with a test method (`[Fact]`, `[Theory]`, any `*Fact`/`*Theory` attribute or a project
attribute derived from one), declared directly or inherited from a base class in the sources, that the CI base filter can
select (class-level `Category` traits). Helpers (collection definitions, attributes, `*Database`, `*Host`, fixtures, nested
types) and classes the base filter never selects carry no weight and are not planned, but they are never dropped from the run:
the last shard is the exact complement of the others, so every test runs in exactly one shard, including tests in classes
this script does not recognise. A class with a measured weight is always planned.
Planned classes are assigned greedily (longest first) by the measured wall times in
tests/Autheris.Tests.Integration/ci-shard-weights.json; a class without a measurement weighs the mean measured weight of the
planned classes (or FALLBACK_WEIGHT when nothing is measured). When unweighted classes exceed 10% of the total weight, a
GitHub Actions `::warning::` is emitted to stderr.
The assignment is collection-aware: classes sharing an xUnit collection run on one lane, and with parallel test collections
the lanes of a shard overlap on as many workers as xunit.runner.json allows (`runner_threads`). Each class goes to the shard
with the lowest estimated makespan (`estimate`); with one runner thread this is exactly the plain longest-first balance.
A malformed or missing weights file exits non-zero before any filter is printed (the CI step then fails; it never selects
nothing or everything silently).
"""
from dataclasses import dataclass
import json
import math
import pathlib
import re
import sys

NAMESPACE = "Autheris.Tests.Integration."
FALLBACK_WEIGHT = 10.0
UNWEIGHTED_WARN_THRESHOLD = 0.10
EMPTY_SHARD_PREDICATE = "FullyQualifiedName~--no-such-test-class--"
BASE_FILTER = "Category!=Spark&Category!=Parity&((Category!=Oracle&Category!=Stress)|Category=Security)"

root = pathlib.Path(__file__).resolve().parents[2]
project = root / "tests" / "Autheris.Tests.Integration"

_NS_PATTERN = re.compile(r"^\s*namespace\s+([A-Za-z0-9_.]+)", re.MULTILINE)
_DECL_PATTERN = re.compile(
    r"^(?P<indent>[ \t]*)(?P<mods>(?:(?:public|internal|private|protected|sealed|partial|abstract|static|file|unsafe|new)\s+)*)"
    r"class\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
_ATTR_NAME = re.compile(r"(?:^|[\[,])\s*(?:[A-Za-z_]\w*\.)*(?P<name>[A-Za-z_]\w*?)(?:Attribute)?\s*(?=[(\],])")
_CATEGORY_TRAIT = re.compile(r'\bTrait\(\s*"Category"\s*,\s*"(?P<value>[^"]*)"\s*\)')
_TEST_ATTRIBUTE_SUFFIXES = ("Fact", "Theory")
_ATTR_PREFIXES = ("[", "///", "//")


@dataclass(frozen=True)
class SourceClass:
    """One class of the test sources; partial declarations are merged."""

    key: str  # name relative to NAMESPACE as the shard filters use it, e.g. "Governance.FooTests"; nested: "Outer+Inner"
    name: str
    runnable: bool  # public, top-level, neither abstract nor static: xUnit can run it as a test class
    attributes: str  # attribute and comment lines directly above the declaration(s)
    bases: tuple[str, ...]  # bare names of the base types
    member_attributes: frozenset[str]  # attribute names used inside the body (methods, properties, nested types)
    member_categories: bool  # a member sets its own Category trait
    body: str


def _attribute_block_start(lines: list[str], decl_line: int) -> int:
    """First line of the attribute and comment lines directly above a declaration."""
    i = decl_line
    while i > 0 and (not lines[i - 1].strip() or lines[i - 1].strip().startswith(_ATTR_PREFIXES)):
        i -= 1
    return i


def _split_top_level(text: str) -> list[str]:
    parts, depth, current = [], 0, []
    for ch in text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


def _base_names(header: str) -> tuple[str, ...]:
    """Bare base type names from a declaration header (`<T>(ctor args) : Base<T>(x), IFoo where T : ...`)."""
    depth, colon = 0, -1
    for i, ch in enumerate(header):
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        elif ch == ":" and depth == 0:
            colon = i
            break
    if colon < 0:
        return ()
    names = []
    for part in _split_top_level(re.split(r"\bwhere\b", header[colon + 1 :], maxsplit=1)[0]):
        bare = re.sub(r"[<(].*", "", part.strip(), flags=re.DOTALL).strip().rsplit(".", 1)[-1]
        if re.fullmatch(r"[A-Za-z_]\w*", bare):
            names.append(bare)
    return tuple(names)


def _member_attribute_names(body: str) -> set[str]:
    names: set[str] = set()
    for line in body.split("\n"):
        stripped = line.strip()
        if stripped.startswith("[") and not stripped.startswith("[]"):
            names.update(m.group("name") for m in _ATTR_NAME.finditer(stripped))
    return names


def _indent(match: re.Match) -> int:
    return len(match.group("indent").expandtabs(4))


def _linked_sources(project_dir: pathlib.Path) -> list[pathlib.Path]:
    """C# files the project compiles from elsewhere (`<Compile Include="..\\Other\\File.cs" Link=... />`), e.g. shared contract bases."""
    linked: list[pathlib.Path] = []
    for csproj in sorted(project_dir.glob("*.csproj")):
        try:
            text = csproj.read_text(encoding="utf-8-sig")
        except OSError:
            continue
        for include in re.findall(r'<Compile\s+Include="([^"*?]+\.cs)"', text):
            path = (project_dir / include.replace("\\", "/")).resolve()
            if path.is_file() and not path.is_relative_to(project_dir.resolve()):
                linked.append(path)
    return sorted(set(linked))


def scan(project_dir: pathlib.Path = project) -> dict[str, SourceClass]:
    """Parse every class declaration of the test sources (shared by the filter and update-shard-weights.py).

    The body of a declaration runs to the next declaration at the same or a lower indentation, so nested types stay inside
    their outer class. Nested classes are keyed `Outer+Inner` and are never runnable on their own key; classes of linked
    compile items (`_linked_sources`) are keyed by their full namespace and only serve as base classes.
    """
    parts: dict[str, list[tuple[str, str, str, str, str, bool]]] = {}  # key -> [(name, mods, attrs, header, body, nested or linked)]
    sources = [(p, False) for p in sorted(project_dir.rglob("*.cs")) if not {"bin", "obj"} & set(p.relative_to(project_dir).parts)]
    sources += [(p, True) for p in _linked_sources(project_dir)]
    for path, linked in sources:
        text = path.read_text(encoding="utf-8-sig")
        matches = list(_DECL_PATTERN.finditer(text))
        if not matches:
            continue
        ns_match = _NS_PATTERN.search(text)
        ns = ns_match.group(1) if ns_match else NAMESPACE.rstrip(".")
        if linked:  # full namespace: linked classes only serve as base classes, never as shard keys
            prefix = f"{ns}."
        else:
            prefix = f"{ns[len(NAMESPACE):]}." if ns.startswith(NAMESPACE) else ""
        lines = text.split("\n")
        line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
        decl_lines = [text.count("\n", 0, m.start()) for m in matches]
        block_lines = [_attribute_block_start(lines, n) for n in decl_lines]
        top_indent = min(_indent(m) for m in matches)
        outer = ""
        for i, match in enumerate(matches):
            indent = _indent(match)
            nested = indent > top_indent
            # The body ends where the attributes of the next declaration at the same or a lower indentation begin.
            end = next(
                (line_starts[block_lines[j]] for j in range(i + 1, len(matches)) if _indent(matches[j]) <= indent), len(text)
            )
            header_end = min([x for x in (text.find("{", match.end(), end), text.find(";", match.end(), end)) if x >= 0] or [end])
            name = match.group("name")
            if not nested:
                outer = name
            key = f"{prefix}{outer}+{name}" if nested else f"{prefix}{name}"
            parts.setdefault(key, []).append(
                (
                    name,
                    match.group("mods"),
                    "\n".join(lines[block_lines[i] : decl_lines[i]]),
                    text[match.end() : header_end],
                    text[header_end:end],
                    nested or linked,
                )
            )

    scanned: dict[str, SourceClass] = {}
    for key, decls in parts.items():
        mods = " ".join(d[1] for d in decls).split()
        body = "\n".join(d[4] for d in decls)
        scanned[key] = SourceClass(
            key=key,
            name=decls[0][0],
            runnable="public" in mods and "abstract" not in mods and "static" not in mods and not decls[0][5],
            attributes="\n".join(d[2] for d in decls),
            bases=tuple(dict.fromkeys(b for d in decls for b in _base_names(d[3]))),
            member_attributes=frozenset(_member_attribute_names(body)),
            member_categories=bool(_CATEGORY_TRAIT.search(body)),
            body=body,
        )
    return scanned


def _is_test_attribute_name(name: str) -> bool:
    return name.endswith(_TEST_ATTRIBUTE_SUFFIXES)


def find_test_classes(scanned: dict[str, SourceClass]) -> set[str]:
    """Keys of the classes that declare or inherit at least one test method.

    A test method carries `[Fact]`, `[Theory]`, any `*Fact` / `*Theory` attribute, or a project attribute that derives
    (transitively) from one of those.
    """
    by_name: dict[str, list[SourceClass]] = {}
    for c in scanned.values():
        by_name.setdefault(c.name, []).append(c)

    test_attributes: set[str] = set()
    pending = [c for c in scanned.values() if c.name.endswith("Attribute")]
    changed = True
    while changed:
        changed = False
        for c in pending:
            short = c.name.removesuffix("Attribute")
            if short in test_attributes:
                continue
            if any(_is_test_attribute_name(b.removesuffix("Attribute")) or b.removesuffix("Attribute") in test_attributes for b in c.bases):
                test_attributes.add(short)
                changed = True

    memo: dict[str, bool] = {}

    def has_tests(c: SourceClass, seen: frozenset[str]) -> bool:
        if c.key not in memo:
            memo[c.key] = any(_is_test_attribute_name(a) or a in test_attributes for a in c.member_attributes) or any(
                has_tests(base, seen | {c.key}) for b in c.bases for base in by_name.get(b, []) if base.key not in seen | {c.key}
            )
        return memo[c.key]

    return {c.key for c in scanned.values() if has_tests(c, frozenset())}


def class_categories(c: SourceClass) -> set[str]:
    return {m.group("value") for m in _CATEGORY_TRAIT.finditer(c.attributes)}


def base_filter_selects(c: SourceClass, base_filter: str = BASE_FILTER) -> bool:
    """False only when the class-level Category traits exclude the class and no member sets its own Category."""
    return c.member_categories or matches_category_filter(base_filter, class_categories(c))


def declared_classes(project_dir: pathlib.Path = project, scanned: dict[str, SourceClass] | None = None) -> list[str]:
    """Every runnable class, helpers included: the universe the shard filters must cover exactly once."""
    scanned = scan(project_dir) if scanned is None else scanned
    return sorted(k for k, c in scanned.items() if c.runnable)


def classes(project_dir: pathlib.Path = project, scanned: dict[str, SourceClass] | None = None) -> list[str]:
    """Runnable test classes; helpers without test methods are left out."""
    scanned = scan(project_dir) if scanned is None else scanned
    tests = find_test_classes(scanned)
    return sorted(k for k, c in scanned.items() if c.runnable and k in tests)


def planned_classes(
    weights: dict[str, float],
    project_dir: pathlib.Path = project,
    scanned: dict[str, SourceClass] | None = None,
) -> list[str]:
    """The classes the planner weighs and assigns: test classes the CI base filter selects, plus every measured class."""
    scanned = scan(project_dir) if scanned is None else scanned
    tests = find_test_classes(scanned)
    return sorted(
        k
        for k, c in scanned.items()
        if c.runnable and ((k in tests and base_filter_selects(c)) or _valid_weight(weights.get(k)) is not None)
    )


def _valid_weight(value) -> float | None:
    """A usable weight is a finite, non-negative number; anything else is treated as missing (never raises)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) and number >= 0.0 else None


def default_weight(weights: dict[str, float], names: list[str] | None = None) -> float:
    """Mean usable weight of the measured `names` (of the whole file when None or none is measured), else FALLBACK_WEIGHT."""
    if names is not None:
        usable = [w for w in (_valid_weight(weights.get(n)) for n in names) if w is not None]
        if usable:
            return sum(usable) / len(usable)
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
    fallback = default_weight(weights, names)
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


def class_lanes(
    project_dir: pathlib.Path = project, scanned: dict[str, SourceClass] | None = None
) -> tuple[dict[str, str], frozenset[str]]:
    """Map each top-level class to the lane (xUnit collection) it runs on, plus the lanes that run alone.

    `[Collection(X.Name)]` -> lane `X`; a literal equal to a definition's `Name` const -> that definition; any other literal ->
    the literal itself; no attribute -> `default`. Lanes whose `[CollectionDefinition(..., DisableParallelization = true)]`
    is set are serial.
    """
    scanned = scan(project_dir) if scanned is None else scanned
    name_const = re.compile(r'const\s+string\s+Name\s*=\s*"([^"]+)"')
    collection_attr = re.compile(r"\[Collection\(\s*([^)]*?)\s*\)\]")
    serial_attr = re.compile(r"\[CollectionDefinition\([^)]*DisableParallelization\s*=\s*true", re.DOTALL)

    top_level = [c for c in scanned.values() if "+" not in c.key]
    definitions: dict[str, str] = {}  # collection name literal -> definition class
    serial: set[str] = set()
    for c in top_level:
        if "CollectionDefinition" not in c.attributes:
            continue
        const = name_const.search(c.body)
        if const:
            definitions[const.group(1)] = c.name
        if serial_attr.search(c.attributes):
            serial.add(c.name)

    # Classes without [Collection] all run in one serial assembly collection (CollectionBehavior.CollectionPerAssembly),
    # so they form a single "default" lane rather than one lane per class.
    lanes: dict[str, str] = {}
    for c in top_level:
        attr = collection_attr.findall(c.attributes)
        if not attr:
            lanes[c.key] = "default"
            continue
        arg = attr[-1].strip()
        literal = re.fullmatch(r'"([^"]*)"', arg)
        if literal:
            lanes[c.key] = definitions.get(literal.group(1), literal.group(1))
        else:
            lanes[c.key] = arg[: -len(".Name")] if arg.endswith(".Name") else arg
    return lanes, frozenset(serial)


def runner_threads(project_dir: pathlib.Path = project) -> int:
    """Concurrent collection lanes per run: `maxParallelThreads` of xunit.runner.json when collections run in parallel.

    1 (the plain longest-first balance) whenever the runner config is absent, unreadable, serial or not a positive integer.
    """
    try:
        config = json.loads((project_dir / "xunit.runner.json").read_text(encoding="utf-8"))
        if config.get("parallelizeTestCollections") is True:
            threads = config.get("maxParallelThreads")
            if isinstance(threads, int) and not isinstance(threads, bool) and threads >= 1:
                return threads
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


def shard_estimate(
    members: list[str],
    weights: dict[str, float],
    lanes: dict[str, str],
    serial: frozenset[str],
    threads: int,
    fallback: float,
) -> float:
    """Estimated makespan of one shard's classes: the value the assignment balances."""
    lane_loads: dict[str, float] = {}
    for name in members:
        lane = lanes.get(name, "default")
        lane_loads[lane] = lane_loads.get(lane, 0.0) + class_weight(name, weights, fallback)
    return estimate(lane_loads, serial, threads)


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
    fallback = default_weight(weights, names)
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
    scanned = scan(project_dir)
    lanes, serial_lanes = class_lanes(project_dir, scanned)
    shards = assign(
        planned_classes(weights, project_dir, scanned),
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

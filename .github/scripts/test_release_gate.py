import ast
import importlib.util
import os
import pathlib
import re
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlparse

SCRIPT = pathlib.Path(__file__).with_name("release-gate.py")


def load():
    spec = importlib.util.spec_from_file_location("release_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load()

SHA = "6009e5a4c0f4ea2f6a1cd4d0b1f3d6a7e8b9c0d1"
OTHER_SHA = "1" * 40
REPO = "owner/autheris"

CI_JOBS = ["Build & Test All Suites", "SQL Compiler Gate"] + [f"Integration Tests (shard {n}/6)" for n in range(1, 7)]
PARITY_JOBS = ["Parity (PostgreSQL container)"]


def sql_jobs(profile):
    return [f"SQL Compiler Gate ({profile})", f"SQL Compiler Gate G7 aggregate ({profile})"]


def run(run_id, workflow, *, event, sha=SHA, branch="main", repo=REPO, conclusion="success", status="completed", started=None):
    return {
        "run_started_at": started,
        "created_at": started,
        "id": run_id,
        "name": "CI Build & Test" if workflow == "ci.yml" else workflow,
        "head_sha": sha,
        "head_branch": branch,
        "status": status,
        "conclusion": conclusion,
        "event": event,
        "path": f".github/workflows/{workflow}@refs/heads/main",
        "head_repository": {"full_name": repo},
    }


def jobs(names, conclusion="success"):
    return [{"name": n, "conclusion": conclusion} for n in names]


class FakeApi:
    """Serves the two endpoints the gate uses, honouring page/per_page. `raise_on` makes every call fail."""

    def __init__(self, runs=None, jobs_by_run=None, total_runs=None, total_jobs=None):
        self.runs = runs or {}
        self.jobs_by_run = jobs_by_run or {}
        self.total_runs = total_runs or {}
        self.total_jobs = total_jobs or {}
        self.calls = []

    def __call__(self, path):
        self.calls.append(path)
        parsed = urlparse(path)
        query = parse_qs(parsed.query)
        page = int(query.get("page", ["1"])[0])
        per_page = int(query.get("per_page", ["30"])[0])
        m = re.fullmatch(r"repos/[^/]+/[^/]+/actions/workflows/([^/]+)/runs", parsed.path)
        if m:
            items = self.runs.get(m.group(1), [])
            total = self.total_runs.get(m.group(1), len(items))
            return {"total_count": total, "workflow_runs": items[(page - 1) * per_page: page * per_page]}
        m = re.fullmatch(r"repos/[^/]+/[^/]+/actions/runs/(\d+)/jobs", parsed.path)
        if m:
            rid = int(m.group(1))
            assert query.get("filter") == ["latest"], "jobs must be fetched with filter=latest"
            items = self.jobs_by_run.get(rid, [])
            total = self.total_jobs.get(rid, len(items))
            return {"total_count": total, "jobs": items[(page - 1) * per_page: page * per_page]}
        raise AssertionError(f"unexpected api path {path}")


def green_main_ci_api(**overrides):
    runs = {"ci.yml": [run(1, "ci.yml", event="push")]}
    jobs_by_run = {1: jobs(CI_JOBS)}
    runs.update(overrides.pop("runs", {}))
    jobs_by_run.update(overrides.pop("jobs_by_run", {}))
    return FakeApi(runs, jobs_by_run, **overrides)


def green_nightly_api(profile="cutover", **overrides):
    runs = {
        "parity-nightly.yml": [run(10, "parity-nightly.yml", event="schedule")],
        "sql-compiler-gate-nightly.yml": [run(20, "sql-compiler-gate-nightly.yml", event="workflow_dispatch")],
    }
    jobs_by_run = {10: jobs(PARITY_JOBS), 20: jobs(sql_jobs(profile))}
    runs.update(overrides.pop("runs", {}))
    jobs_by_run.update(overrides.pop("jobs_by_run", {}))
    return FakeApi(runs, jobs_by_run, **overrides)


class MainCiGateTests(unittest.TestCase):
    def check(self, api):
        return gate.check_main_ci(SHA, api, repo=REPO)

    def assertRejected(self, api):
        with self.assertRaises(gate.GateError):
            self.check(api)

    def test_pass_all_conditions(self):
        self.check(green_main_ci_api())
        gate.check_nightlies(SHA, green_nightly_api(), repo=REPO)

    def test_rejects_same_sha_other_branch(self):
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event="push", branch="feature/x")]}))

    def test_rejects_fork_head_repository(self):
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event="push", repo="attacker/autheris")]}))

    def test_rejects_pull_request_event(self):
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event="pull_request")]}))

    def test_rejects_workflow_run_event(self):
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event="workflow_run")]}))
        for event in ("pull_request_target", "schedule", "workflow_dispatch"):
            self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event=event)]}))

    def test_rejects_wrong_head_sha(self):
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event="push", sha=OTHER_SHA)]}))

    def test_rejects_wrong_workflow_name(self):
        bad = run(1, "ci.yml", event="push")
        bad["name"] = "Something else"
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [bad]}))

    def test_rejects_wrong_workflow_path(self):
        bad = run(1, "ci.yml", event="push")
        bad["path"] = ".github/workflows/evil.yml@refs/heads/main"
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [bad]}))

    def test_rejects_latest_attempt_failed_after_earlier_success(self):
        # The runs endpoint reports the latest attempt: a failed re-run supersedes an earlier success.
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event="push", conclusion="failure")]}))
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [run(1, "ci.yml", event="push", status="in_progress", conclusion=None)]}))

    def test_rejects_job_skipped(self):
        names = list(CI_JOBS)
        api = green_main_ci_api(jobs_by_run={1: jobs(names[:-1]) + [{"name": names[-1], "conclusion": "skipped"}]})
        self.assertRejected(api)

    def test_rejects_job_cancelled(self):
        for conclusion in ("cancelled", "neutral", "failure", "timed_out", None):
            api = green_main_ci_api(jobs_by_run={1: jobs(CI_JOBS[:-1]) + [{"name": CI_JOBS[-1], "conclusion": conclusion}]})
            self.assertRejected(api)

    def test_rejects_job_missing_each_required(self):
        for missing in CI_JOBS:
            with self.subTest(missing=missing):
                self.assertRejected(green_main_ci_api(jobs_by_run={1: jobs([n for n in CI_JOBS if n != missing])}))

    def test_rejects_run_success_but_other_job_failed(self):
        failing = jobs(CI_JOBS) + [{"name": "Some other job", "conclusion": "failure"}]
        # Run-level conclusion is checked in addition to the job set.
        bad_run = run(1, "ci.yml", event="push", conclusion="failure")
        self.assertRejected(green_main_ci_api(runs={"ci.yml": [bad_run]}, jobs_by_run={1: failing}))

    def test_rejects_empty_run_list(self):
        self.assertRejected(green_main_ci_api(runs={"ci.yml": []}))

    def test_rejects_truncated_runs_without_hit(self):
        noise = [run(100 + i, "ci.yml", event="pull_request") for i in range(100)]
        api = green_main_ci_api(runs={"ci.yml": noise}, total_runs={"ci.yml": 150})
        self.assertRejected(api)

    def test_rejects_truncated_jobs_without_hit(self):
        api = green_main_ci_api(jobs_by_run={1: jobs([f"filler {i}" for i in range(100)])}, total_jobs={1: 150})
        self.assertRejected(api)

    def test_paginates_and_finds_hit_on_page_two(self):
        noise = [run(100 + i, "ci.yml", event="pull_request") for i in range(100)]
        api = green_main_ci_api(runs={"ci.yml": noise + [run(1, "ci.yml", event="push")]})
        self.check(api)
        self.assertTrue(any("page=2" in c for c in api.calls))
        self.assertTrue(all("per_page=100" in c for c in api.calls))

    def test_api_error_fails_closed(self):
        def api(path):
            raise RuntimeError("network down")

        self.assertRejected(api)
        with self.assertRaises(gate.GateError):
            gate.check_nightlies(SHA, api, repo=REPO)

    def test_non_json_fails_closed(self):
        completed = mock.Mock(returncode=0, stdout="<html>not json</html>", stderr="")
        with mock.patch.object(gate.subprocess, "run", return_value=completed):
            with self.assertRaises(gate.GateError):
                gate.gh_api("repos/o/r/actions/workflows/ci.yml/runs")
        failed = mock.Mock(returncode=1, stdout="", stderr="HTTP 500 secret-ish body")
        with mock.patch.object(gate.subprocess, "run", return_value=failed):
            with self.assertRaises(gate.GateError) as ctx:
                gate.gh_api("repos/o/r/actions/workflows/ci.yml/runs")
        self.assertNotIn("secret-ish", str(ctx.exception))
        wrong_type = mock.Mock(returncode=0, stdout="[1, 2]", stderr="")
        with mock.patch.object(gate.subprocess, "run", return_value=wrong_type):
            with self.assertRaises(gate.GateError):
                gate.gh_api("repos/o/r/actions/workflows/ci.yml/runs")

    def test_gh_api_uses_list_args_without_shell(self):
        completed = mock.Mock(returncode=0, stdout="{}", stderr="")
        with mock.patch.object(gate.subprocess, "run", return_value=completed) as runner:
            gate.gh_api("repos/o/r/x")
        args, kwargs = runner.call_args
        self.assertIsInstance(args[0], list)
        self.assertEqual(args[0][:2], ["gh", "api"])
        self.assertFalse(kwargs.get("shell", False))

    def test_invalid_sha_rejected(self):
        for bad in ("", "abc", SHA.upper(), SHA[:-1], SHA + "0", "main", f"{SHA[:-3]}; x", "../" + SHA[3:]):
            with self.subTest(sha=bad):
                with self.assertRaises(gate.GateError):
                    gate.check_main_ci(bad, green_main_ci_api(), repo=REPO)
                with self.assertRaises(gate.GateError):
                    gate.check_nightlies(bad, green_nightly_api(), repo=REPO)

    def test_invalid_repo_rejected(self):
        with self.assertRaises(gate.GateError):
            gate.check_main_ci(SHA, green_main_ci_api(), repo="not a repo")


class NightlyGateTests(unittest.TestCase):
    def assertRejected(self, api):
        with self.assertRaises(gate.GateError):
            gate.check_nightlies(SHA, api, repo=REPO)

    def test_rejects_sql_gate_pr_profile(self):
        self.assertRejected(green_nightly_api(profile="pr"))

    def test_rejects_sql_gate_nightly_when_not_accepted(self):
        self.assertNotIn("nightly", gate.ACCEPTED_SQLGATE_PROFILES)
        self.assertRejected(green_nightly_api(profile="nightly"))

    def test_rejects_sql_gate_mixed_profiles(self):
        mixed = jobs(["SQL Compiler Gate (cutover)", "SQL Compiler Gate G7 aggregate (nightly)"])
        self.assertRejected(green_nightly_api(jobs_by_run={20: mixed}))

    def test_rejects_sql_gate_without_g7_aggregate(self):
        self.assertRejected(green_nightly_api(jobs_by_run={20: jobs(["SQL Compiler Gate (cutover)"])}))
        self.assertRejected(green_nightly_api(jobs_by_run={20: jobs(["SQL Compiler Gate G7 aggregate (cutover)"])}))

    def test_rejects_parity_filtered_job_name(self):
        self.assertRejected(green_nightly_api(jobs_by_run={10: jobs(["Parity (PostgreSQL container), filtered"])}))

    def test_rejects_missing_workflow_run(self):
        self.assertRejected(green_nightly_api(runs={"parity-nightly.yml": []}))
        self.assertRejected(green_nightly_api(runs={"sql-compiler-gate-nightly.yml": []}))

    def test_rejects_nightly_pull_request_event_and_other_branch(self):
        self.assertRejected(green_nightly_api(runs={"parity-nightly.yml": [run(10, "parity-nightly.yml", event="pull_request")]}))
        self.assertRejected(green_nightly_api(runs={"parity-nightly.yml": [run(10, "parity-nightly.yml", event="schedule", branch="dev")]}))

    def test_accepts_scheduled_or_dispatched_runs(self):
        for event in ("schedule", "workflow_dispatch"):
            api = green_nightly_api(runs={"parity-nightly.yml": [run(10, "parity-nightly.yml", event=event)]})
            gate.check_nightlies(SHA, api, repo=REPO)

    def test_older_cutover_run_decides_when_newer_run_has_other_profile(self):
        runs = {"sql-compiler-gate-nightly.yml": [
            run(21, "sql-compiler-gate-nightly.yml", event="schedule"),
            run(20, "sql-compiler-gate-nightly.yml", event="workflow_dispatch"),
        ]}
        api = green_nightly_api(runs=runs, jobs_by_run={21: jobs(sql_jobs("nightly")), 20: jobs(sql_jobs("cutover"))})
        gate.check_nightlies(SHA, api, repo=REPO)

    def test_rejects_older_success_masked_by_newer_failure_same_class(self):
        wf = "sql-compiler-gate-nightly.yml"
        runs = {wf: [
            run(22, wf, event="workflow_dispatch", conclusion="failure", started="2026-12-07T10:00:00Z"),
            run(20, wf, event="workflow_dispatch", started="2026-12-06T20:00:00Z"),
        ]}
        self.assertRejected(green_nightly_api(runs=runs, jobs_by_run={22: jobs(sql_jobs("cutover"), "failure"), 20: jobs(sql_jobs("cutover"))}))
        # API order must not matter: the newest start time decides.
        runs[wf].reverse()
        self.assertRejected(green_nightly_api(runs=runs, jobs_by_run={22: jobs(sql_jobs("cutover"), "failure"), 20: jobs(sql_jobs("cutover"))}))
        # Same for ci.yml: a newer failed push run on the same SHA supersedes an older green one.
        ci_runs = {"ci.yml": [
            run(2, "ci.yml", event="push", conclusion="failure", started="2026-12-07T10:00:00Z"),
            run(1, "ci.yml", event="push", started="2026-12-07T09:00:00Z"),
        ]}
        with self.assertRaises(gate.GateError):
            gate.check_main_ci(SHA, green_main_ci_api(runs=ci_runs, jobs_by_run={2: jobs(CI_JOBS, "failure")}), repo=REPO)

    def test_ignores_newer_run_of_non_accepted_sqlgate_profile(self):
        wf = "sql-compiler-gate-nightly.yml"
        for other in ("nightly", "pr"):
            for conclusion in ("failure", "success"):
                with self.subTest(profile=other, conclusion=conclusion):
                    runs = {wf: [
                        run(21, wf, event="schedule", conclusion=conclusion, started="2026-12-07T10:09:00Z"),
                        run(20, wf, event="workflow_dispatch", started="2026-12-06T20:00:00Z"),
                    ]}
                    api = green_nightly_api(runs=runs, jobs_by_run={21: jobs(sql_jobs(other), conclusion), 20: jobs(sql_jobs("cutover"))})
                    gate.check_nightlies(SHA, api, repo=REPO)

    def test_rejects_newer_in_progress_qualifying_run(self):
        wf = "parity-nightly.yml"
        runs = {wf: [
            run(11, wf, event="schedule", status="in_progress", conclusion=None, started="2026-12-07T10:00:00Z"),
            run(10, wf, event="schedule", started="2026-12-06T02:00:00Z"),
        ]}
        with self.assertRaises(gate.GateError) as ctx:
            gate.check_nightlies(SHA, green_nightly_api(runs=runs, jobs_by_run={11: jobs(PARITY_JOBS, None)}), repo=REPO)
        self.assertIn("not completed", str(ctx.exception))

    def test_rejects_newer_failed_unfiltered_parity_after_green(self):
        wf = "parity-nightly.yml"
        for jobs_of_failed in ([], jobs(PARITY_JOBS, "failure")):
            with self.subTest(jobs=len(jobs_of_failed)):
                runs = {wf: [
                    run(11, wf, event="schedule", conclusion="failure", started="2026-12-07T10:00:00Z"),
                    run(10, wf, event="workflow_dispatch", started="2026-12-06T02:00:00Z"),
                ]}
                self.assertRejectedNightly(green_nightly_api(runs=runs, jobs_by_run={11: jobs_of_failed}))

    def test_newer_failed_filtered_parity_does_not_block_older_green_unfiltered(self):
        wf = "parity-nightly.yml"
        runs = {wf: [
            run(11, wf, event="workflow_dispatch", conclusion="failure", started="2026-12-07T10:00:00Z"),
            run(10, wf, event="schedule", started="2026-12-06T02:00:00Z"),
        ]}
        gate.check_nightlies(SHA, green_nightly_api(runs=runs, jobs_by_run={11: jobs(["Parity (PostgreSQL container), filtered"], "failure")}), repo=REPO)

    def assertRejectedNightly(self, api):
        with self.assertRaises(gate.GateError):
            gate.check_nightlies(SHA, api, repo=REPO)

    def test_accepted_profiles_tuple_is_pinned_and_nonempty(self):
        self.assertEqual(gate.ACCEPTED_SQLGATE_PROFILES, ("cutover",))
        self.assertIsInstance(gate.ACCEPTED_SQLGATE_PROFILES, tuple)
        for profile in gate.ACCEPTED_SQLGATE_PROFILES:
            self.assertIn(profile, ("cutover", "nightly"))


class ScriptHardeningTests(unittest.TestCase):
    def test_required_sets_not_overridable_by_env_or_argv(self):
        env = {
            "RELEASE_GATE_REQUIRED_JOBS": "x",
            "RELEASE_GATE_PROFILES": "pr",
            "ACCEPTED_SQLGATE_PROFILES": "pr",
            "GH_REPO": REPO,
        }
        with mock.patch.dict(os.environ, env):
            fresh = load()
        self.assertEqual(fresh.ACCEPTED_SQLGATE_PROFILES, ("cutover",))
        self.assertEqual(set(fresh.CI_REQUIRED_JOBS), set(CI_JOBS))
        for extra in (["--require", "x"], ["--profile", "pr"], ["--job", "x"], ["--repo", "a/b"]):
            with self.subTest(extra=extra):
                with mock.patch.dict(os.environ, {"GH_REPO": REPO}):
                    with self.assertRaises(SystemExit) as ctx:
                        gate.main(["main-ci", "--sha", SHA] + extra)
                self.assertNotEqual(ctx.exception.code, 0)

    def test_main_exits_one_without_token_success_paths(self):
        with mock.patch.dict(os.environ, {"GH_REPO": REPO}), mock.patch.object(gate, "gh_api", side_effect=RuntimeError("x")):
            self.assertEqual(gate.main(["main-ci", "--sha", SHA]), 1)
            self.assertEqual(gate.main(["nightly", "--sha", SHA]), 1)
        env = {k: v for k, v in os.environ.items() if k != "GH_REPO"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(gate.main(["main-ci", "--sha", SHA]), 1)

    def test_main_passes_with_green_api(self):
        with mock.patch.dict(os.environ, {"GH_REPO": REPO}), mock.patch.object(gate, "gh_api", green_main_ci_api()):
            self.assertEqual(gate.main(["main-ci", "--sha", SHA]), 0)

    def test_error_output_has_no_token(self):
        token = "ghs_SUPERSECRETTOKEN"
        with mock.patch.dict(os.environ, {"GH_REPO": REPO, "GH_TOKEN": token}), mock.patch.object(gate, "gh_api", side_effect=RuntimeError(token)):
            with mock.patch("builtins.print") as printer:
                gate.main(["main-ci", "--sha", SHA])
        for call in printer.call_args_list:
            self.assertNotIn(token, " ".join(str(a) for a in call.args))

    def test_no_write_calls_in_script(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("shell=True", source)
        self.assertNotIn("dispatches", source)
        self.assertNotIn("workflow run", source)
        self.assertNotIn("--method", source)
        self.assertNotIn("POST", source)
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "rerun" in node.value:
                # `gh run rerun` may only appear as hint text inside a message, never as an argv element.
                self.assertIn("gh run rerun", node.value)
                self.assertGreater(len(node.value.split()), 3)
        imports = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
        imports |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        stdlib = set(__import__("sys").stdlib_module_names)
        self.assertLessEqual(imports, stdlib, "release-gate.py must be stdlib only")


if __name__ == "__main__":
    unittest.main()

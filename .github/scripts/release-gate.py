#!/usr/bin/env python3
"""Release gate: require green runs of the exact commit instead of re-running the suites.

Subcommands (run with `python3 -I`, token from GH_TOKEN, repository from GH_REPO, nothing else is configurable):
  main-ci --sha S   a green push run of ci.yml on main for S with every required job green
  nightly --sha S   green parity and SQL compiler gate runs on main for S (scheduled or dispatched)

Lookup only: the script performs read-only GET calls through `gh api` and never starts, re-runs or cancels a run.
Every error, truncation or surprise is a failure (exit 1); no handler turns a failure into a pass.
"""
import argparse
import json
import os
import re
import subprocess
import sys

CI_WORKFLOW_FILE = "ci.yml"
CI_WORKFLOW_NAME = "CI Build & Test"
CI_SHARDS = 6
CI_REQUIRED_JOBS = (
    "Build & Test All Suites",
    "SQL Compiler Gate",
) + tuple(f"Integration Tests (shard {n}/{CI_SHARDS})" for n in range(1, CI_SHARDS + 1))
CI_EVENTS = ("push",)

PARITY_WORKFLOW_FILE = "parity-nightly.yml"
# A filtered dispatch renders "Parity (PostgreSQL container), filtered" and therefore never matches this exact name.
PARITY_REQUIRED_JOBS = ("Parity (PostgreSQL container)",)
SQLGATE_WORKFLOW_FILE = "sql-compiler-gate-nightly.yml"
# `nightly` may only be added together with the cutover precondition being enforced for it (owner decision pending).
ACCEPTED_SQLGATE_PROFILES = ("cutover",)
NIGHTLY_EVENTS = ("schedule", "workflow_dispatch")

BRANCH = "main"
PER_PAGE = 100
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
REPO_PATTERN = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
RUNBOOK = "deploy/README.md section 10"


class GateError(Exception):
    """A gate condition is not met or could not be verified."""


def gh_api(path):
    """GET `path` through the GitHub CLI; any failure or unexpected payload raises GateError."""
    try:
        completed = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=False, timeout=120)
    except (OSError, subprocess.SubprocessError):
        raise GateError(f"GitHub API call failed for '{path.split('?')[0]}'")
    if completed.returncode != 0:
        raise GateError(f"GitHub API call failed for '{path.split('?')[0]}' (exit code {completed.returncode})")
    try:
        payload = json.loads(completed.stdout)
    except ValueError:
        raise GateError(f"GitHub API returned a non-JSON response for '{path.split('?')[0]}'")
    if not isinstance(payload, dict):
        raise GateError(f"GitHub API returned an unexpected payload for '{path.split('?')[0]}'")
    return payload


def _validate(sha, repo):
    if not isinstance(sha, str) or not SHA_PATTERN.fullmatch(sha):
        raise GateError("the commit SHA must be 40 lowercase hex characters")
    if not isinstance(repo, str) or not REPO_PATTERN.fullmatch(repo):
        raise GateError("GH_REPO must look like owner/name")


def _get(api, path):
    try:
        data = api(path)
    except GateError:
        raise
    except Exception:
        raise GateError(f"GitHub API call failed for '{path.split('?')[0]}'")
    return data


def _paged(api, path, key):
    """Yield every item of a paginated list; raise when the list is truncated (fewer items than total_count)."""
    seen = 0
    page = 1
    while True:
        data = _get(api, f"{path}&per_page={PER_PAGE}&page={page}")
        items = data.get(key)
        total = data.get("total_count")
        if not isinstance(items, list) or not isinstance(total, int):
            raise GateError(f"unexpected API response shape for '{key}'")
        for item in items:
            if not isinstance(item, dict):
                raise GateError(f"unexpected API item in '{key}'")
            yield item
        seen += len(items)
        if seen >= total:
            return
        if not items:
            raise GateError(f"the API list '{key}' was truncated ({seen} of {total} entries)")
        page += 1


def run_qualifies(run, *, sha, repo, workflow_file, events):
    """Run identity (conclusion, branch, repository, workflow path, event); never a PR, fork or other-branch run."""
    repository = run.get("head_repository")
    path = run.get("path")
    return (
        run.get("head_sha") == sha
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and run.get("head_branch") == BRANCH
        and isinstance(repository, dict)
        and repository.get("full_name") == repo
        and isinstance(path, str)
        and path.split("@")[0] == f".github/workflows/{workflow_file}"
        and run.get("event") in events
    )


def select_run(runs, *, sha, repo, workflow_file, events):
    return [r for r in runs if run_qualifies(r, sha=sha, repo=repo, workflow_file=workflow_file, events=events)]


def jobs_satisfy(jobs, required):
    """Every required job name must be present and every job of that name must have concluded with success."""
    for name in required:
        conclusions = [j.get("conclusion") for j in jobs if j.get("name") == name]
        if not conclusions:
            return False, f"required job '{name}' is missing"
        if any(c != "success" for c in conclusions):
            return False, f"required job '{name}' did not conclude with success"
    return True, ""


def _latest_jobs(api, repo, run_id):
    return list(_paged(api, f"repos/{repo}/actions/runs/{run_id}/jobs?filter=latest", "jobs"))


def _qualifying_runs(api, *, sha, repo, workflow_file, events):
    path = f"repos/{repo}/actions/workflows/{workflow_file}/runs?head_sha={sha}&branch={BRANCH}&status=success"
    for run in _paged(api, path, "workflow_runs"):
        if run_qualifies(run, sha=sha, repo=repo, workflow_file=workflow_file, events=events):
            yield run


def _find_green_run(api, *, sha, repo, workflow_file, events, job_sets, run_name=None):
    """Return the id of the first qualifying run whose latest-attempt jobs satisfy one of the alternative job sets."""
    reasons = []
    for run in _qualifying_runs(api, sha=sha, repo=repo, workflow_file=workflow_file, events=events):
        if run_name is not None and run.get("name") != run_name:
            reasons.append(f"run {run.get('id')}: unexpected workflow name")
            continue
        jobs = _latest_jobs(api, repo, run.get("id"))
        for required in job_sets:
            ok, reason = jobs_satisfy(jobs, required)
            if ok:
                return run.get("id")
            reasons.append(f"run {run.get('id')}: {reason}")
    detail = "; ".join(reasons) if reasons else "no qualifying run"
    raise GateError(f"{workflow_file} has no successful {'/'.join(events)} run on {BRANCH} with all required jobs for commit {sha} ({detail})")


def check_main_ci(sha, api, *, repo):
    _validate(sha, repo)
    run_id = _find_green_run(
        api, sha=sha, repo=repo, workflow_file=CI_WORKFLOW_FILE, events=CI_EVENTS,
        job_sets=(CI_REQUIRED_JOBS,), run_name=CI_WORKFLOW_NAME,
    )
    return {"ci": run_id}


def _sqlgate_job_sets():
    return tuple(
        (f"SQL Compiler Gate ({profile})", f"SQL Compiler Gate G7 aggregate ({profile})")
        for profile in ACCEPTED_SQLGATE_PROFILES
    )


def check_nightlies(sha, api, *, repo):
    _validate(sha, repo)
    parity = _find_green_run(
        api, sha=sha, repo=repo, workflow_file=PARITY_WORKFLOW_FILE, events=NIGHTLY_EVENTS,
        job_sets=(PARITY_REQUIRED_JOBS,),
    )
    sqlgate = _find_green_run(
        api, sha=sha, repo=repo, workflow_file=SQLGATE_WORKFLOW_FILE, events=NIGHTLY_EVENTS,
        job_sets=_sqlgate_job_sets(),
    )
    return {"parity": parity, "sqlgate": sqlgate}


def _remedy(command):
    if command == "main-ci":
        return "Wait for the main CI run of that commit or re-run it with gh run rerun <id>, then re-run this release."
    return (
        "Wait for the nightly runs of that commit to complete, re-run a failed one with gh run rerun <id>, "
        f"or start the missing one for the frozen main commit as described in {RUNBOOK}; then re-run this release."
    )


def _fail(command, message):
    print(f"::error::Release gate '{command}' failed: {message}", file=sys.stderr)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="release-gate.py", description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("main-ci", "nightly"))
    parser.add_argument("--sha", required=True)
    args = parser.parse_args(argv)
    repo = os.environ.get("GH_REPO", "")
    try:
        checker = check_main_ci if args.command == "main-ci" else check_nightlies
        runs = checker(args.sha, gh_api, repo=repo)
    except GateError as error:
        return _fail(args.command, f"{error}. {_remedy(args.command)}")
    except Exception:
        return _fail(args.command, f"unexpected error while verifying commit {args.sha}.")
    print(f"Release gate '{args.command}' passed for {args.sha}: " + ", ".join(f"{k} run {v}" for k, v in runs.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())

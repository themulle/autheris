## Summary

<!-- Brief description of changes -->

## Linked issue

<!-- Closes #issue or Ref #issue -->

## Freeze checklist

- [ ] no new feature, endpoint, option, *Enabled flag or Application folder
- [ ] ratchet baselines only lowered
- [ ] net src lines <= 4000 or size-exception justified

## Labels

### freeze-exception
- Reserved for security fixes (SEC-SIMPL-70: GHSA id, Dependabot/Trivy alert, or Phase 3 condition) or owner-mandated work packages WP-SIMPL-38..47 (named with their OD and GitHub issue in the PR description).
- Allows raising ratchet baselines in the same PR and bypasses the PR size step.
- The baseline diff requires CODEOWNERS approval with neutral title (SEC-SIMPL-70/01).

### size-exception
- Requires a paragraph explaining why the change cannot be split + link to owner approval (SEC-SIMPL-72).
- Limited to max two per week across the repository.
- Deletion PRs of whole subsystems must list SEC-SIMPL-02 items.

## Regression

<!-- If this PR fixes a defect introduced by an earlier PR or issue, add the `regression` label and a line `Regression-of: #N` (PR or issue number) below. Used by benchmarks/scripts/fix-of-fix.sh. The line is data only; do not put secrets in PR bodies. If not applicable, leave this section empty. -->

## Workflow changes note

<!-- SEC-SIMPL-73: State any security gate or CI workflow added, modified, loosened, or removed. If none, state "None". -->

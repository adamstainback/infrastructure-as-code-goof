# Snyk IaC PR check

`.github/workflows/snyk-iac-pr-check.yml` runs the Snyk CLI (`snyk iac test`) on the
infrastructure-as-code a pull request changes and reports back on the pull request.

| Where it shows up | What it is |
|---|---|
| **Snyk IaC (required check)** | The job. This is the pass/fail gate. Require this one. |
| **Snyk IaC findings** | A check run with a summary and inline annotations on the Files changed tab. |
| A pull request comment | One comment, updated on every push. Only posted when there is something to report. |

A pull request that changes no IaC passes without needing the Snyk token.

## Set it up

1. Add the token and, if you use a non-default Snyk org, the org:

   ```bash
   gh secret set SNYK_TOKEN
   gh variable set SNYK_ORG --body "<your Snyk org slug or ID>"
   ```

2. Turn on **Infrastructure as Code** for that org in Snyk (Settings, then Snyk IaC).

3. To block merging, add a ruleset for the default branch that requires the status check
   named **Snyk IaC (required check)** (Settings, Rules, Rulesets). Required checks need a
   public repository or a paid GitHub plan.

## Settings

Set these as repository variables (Settings, Secrets and variables, Actions, Variables).
Each one is optional.

| Variable | Default | What it does |
|---|---|---|
| `SNYK_IAC_SEVERITY_THRESHOLD` | `high` | Findings at this severity or higher fail the check. `low`, `medium`, `high` or `critical`. |
| `SNYK_IAC_BLOCKING` | `true` | `false` reports findings but never fails the check. A good first week. |
| `SNYK_IAC_SCOPE` | `changed-files` | `changed-files` counts only findings in files the pull request changed. `scanned-paths` counts every finding in the folders that were scanned. |
| `SNYK_IAC_ROOTS` | `terraform cloudformation k8s` | Top-level folders that hold IaC. Only changes under these are scanned. |
| `SNYK_ORG` | the token's default org | Snyk org to test against. |
| `SNYK_CLI_VERSION` | pinned in the workflow | Snyk CLI version installed from npm. |

## What gets scanned

- **Terraform** (`.tf`, `.tfvars`, `.tf.json`): the whole folder of each changed file, because variables
  and resources live in sibling files.
- **CloudFormation and Kubernetes** (`.yml`, `.yaml`, `.json`): each changed file.
- Deleted files are skipped. Files Snyk cannot read as IaC are reported as skipped, not as failures.

## Things to know

- **A scan that cannot run fails the check.** A missing `SNYK_TOKEN`, an authentication error or a
  Snyk crash all fail it. Nothing passes unscanned.
- **Pull requests from forks are skipped.** They get no secrets, so they cannot be scanned. GitHub
  reports a skipped job as passing, so scan those yourself before merging.
- **`changed-files` scope can miss a cross-file effect.** Editing `variables.tf` so a resource in
  `main.tf` becomes non-compliant is not caught, because `main.tf` did not change. Use
  `scanned-paths` to catch it, at the cost of existing issues in the folder failing the check.
- **Helm templates are not scanned.** `snyk iac test` does not render Helm templates, so `helm/` is
  not in the default roots. To cover a chart, run `helm template` into a folder under one of the
  roots first.
- Raw results are kept as the `snyk-iac-results` artifact for 14 days.
- `main.yml` in this folder is the older upload-SARIF workflow. It is unchanged.

## Trying the scripts locally

```bash
BASE_SHA=$(git merge-base origin/master HEAD) HEAD_SHA=HEAD bash .github/scripts/snyk-iac/find-targets.sh
snyk iac test $(cat snyk-iac-out/targets.txt) --json-file-output=snyk-iac-out/results.json 2> snyk-iac-out/snyk.stderr
SCAN_EXIT=$? DRY_RUN=1 bash .github/scripts/snyk-iac/report.sh
```

`DRY_RUN=1` writes the check run, comment and annotations payloads into `snyk-iac-out/` and
calls nothing on GitHub.

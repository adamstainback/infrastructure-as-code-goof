#!/usr/bin/env bash
# Publishes a `snyk iac test` result to the pull request, then fails the step
# if the change should be blocked.
#
# It writes three things:
#   - a check run, "Snyk IaC findings", with a summary and inline annotations
#   - one sticky pull request comment (updated in place on every push)
#   - the job summary
#
# Environment in:
#   SCAN_EXIT            snyk's exit code; empty means the scan never ran
#   SEVERITY_THRESHOLD   low | medium | high | critical        (default: high)
#   BLOCKING             true: findings at the threshold fail   (default: true)
#   SCOPE                changed-files | scanned-paths          (default: changed-files)
#   HEAD_SHA, PR_NUMBER, REPO, RUN_URL, GH_TOKEN   set by the workflow
#   OUT_DIR              default: snyk-iac-out
#   DRY_RUN              1: write the payloads to OUT_DIR and call nothing on GitHub
set -euo pipefail

OUT_DIR="${OUT_DIR:-snyk-iac-out}"
SCAN_EXIT="${SCAN_EXIT:-}"
SEVERITY_THRESHOLD="${SEVERITY_THRESHOLD:-high}"
BLOCKING="${BLOCKING:-true}"
SCOPE="${SCOPE:-changed-files}"
DRY_RUN="${DRY_RUN:-0}"
MAX_ANNOTATIONS="${MAX_ANNOTATIONS:-250}"
HEAD_SHA="${HEAD_SHA:-}" PR_NUMBER="${PR_NUMBER:-}" REPO="${REPO:-}" RUN_URL="${RUN_URL:-}"
MARKER='<!-- snyk-iac-pr-check -->'
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "::error title=Snyk IaC::$*"; exit 1; }
warn() { echo "::warning title=Snyk IaC::$*"; }

# Bad settings fail loudly. A typo must not quietly turn the gate off.
case "$SEVERITY_THRESHOLD" in low | medium | high | critical) ;; *) die "SNYK_IAC_SEVERITY_THRESHOLD must be low, medium, high or critical (got '$SEVERITY_THRESHOLD')." ;; esac
case "$BLOCKING" in true | false) ;; *) die "SNYK_IAC_BLOCKING must be true or false (got '$BLOCKING')." ;; esac
case "$SCOPE" in changed-files | scanned-paths) ;; *) die "SNYK_IAC_SCOPE must be changed-files or scanned-paths (got '$SCOPE')." ;; esac

# --- Decide ------------------------------------------------------------------

results="$OUT_DIR/results.json"
[[ -s $results ]] || { results="$OUT_DIR/results.empty.json"; echo '[]' > "$results"; }
jq -R . "$OUT_DIR/changed-files.txt" | jq -s . > "$OUT_DIR/changed-files.json"
jq -R . "$OUT_DIR/targets.txt"       | jq -s . > "$OUT_DIR/targets.json"
tail -n 15 "$OUT_DIR/snyk.stderr" > "$OUT_DIR/errtail.txt" 2> /dev/null || : > "$OUT_DIR/errtail.txt"

jq -n \
  --slurpfile results "$results" \
  --slurpfile changed "$OUT_DIR/changed-files.json" \
  --slurpfile targets "$OUT_DIR/targets.json" \
  --rawfile errtail "$OUT_DIR/errtail.txt" \
  --arg rc "$SCAN_EXIT" \
  --arg threshold "$SEVERITY_THRESHOLD" \
  --argjson blocking "$BLOCKING" \
  --arg scope "$SCOPE" \
  --arg ws "$(pwd -P)" \
  --argjson max "$MAX_ANNOTATIONS" \
  -f "$here/evaluate.jq" > "$OUT_DIR/verdict.json"

conclusion=$(jq -r .conclusion "$OUT_DIR/verdict.json")
title=$(jq -r .title "$OUT_DIR/verdict.json")
echo "Verdict: $conclusion. $title"

jq -r .summary "$OUT_DIR/verdict.json" > "$OUT_DIR/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$OUT_DIR/summary.md" >> "$GITHUB_STEP_SUMMARY"
fi

# --- Publish -----------------------------------------------------------------

publish_check_run() {
  local response check_id total i
  jq -n --arg sha "$HEAD_SHA" --arg url "$RUN_URL" --slurpfile v "$OUT_DIR/verdict.json" '
    $v[0] as $v
    | { name: "Snyk IaC findings", head_sha: $sha, status: "completed",
        conclusion: $v.conclusion, details_url: $url,
        output: { title: $v.title, summary: $v.summary, annotations: $v.annotations[0:50] } }
  ' > "$OUT_DIR/check-run.json"

  if [[ $DRY_RUN == 1 ]]; then return 0; fi

  response=$(gh api --method POST "repos/$REPO/check-runs" --input "$OUT_DIR/check-run.json") \
    || { warn "Could not create the check run. The job needs 'checks: write'."; return 0; }
  check_id=$(jq -r .id <<< "$response")
  CHECK_URL=$(jq -r .html_url <<< "$response")

  # The API takes 50 annotations per request. Extra batches are appended.
  total=$(jq '.annotations | length' "$OUT_DIR/verdict.json")
  for ((i = 50; i < total; i += 50)); do
    jq -n --argjson i "$i" --slurpfile v "$OUT_DIR/verdict.json" '
      $v[0] as $v
      | { output: { title: $v.title, summary: $v.summary, annotations: $v.annotations[$i:$i + 50] } }
    ' | gh api --method PATCH "repos/$REPO/check-runs/$check_id" --input - > /dev/null \
      || { warn "Could not add annotations $i to $((i + 50))."; break; }
  done
}

upsert_comment() {
  local ids id body
  # Speak up only when there is something to say, or an old comment to correct.
  ids=""
  if [[ $DRY_RUN != 1 ]]; then
    ids=$(gh api --paginate "repos/$REPO/issues/$PR_NUMBER/comments" \
      --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | contains(\"$MARKER\"))) | .id") || ids=""
  fi
  id=${ids%%$'\n'*}
  if [[ -z $id && $(jq -r '(.findings > 0) or .broken' "$OUT_DIR/verdict.json") != true ]]; then
    return 0
  fi

  body="$MARKER"$'\n'"$(jq -r .comment "$OUT_DIR/verdict.json")"
  [[ -n ${CHECK_URL:-} ]] && body+=$'\n\n'"[Full results and inline annotations]($CHECK_URL)"
  jq -n --arg body "$body" '{body: $body}' > "$OUT_DIR/comment.json"

  if [[ $DRY_RUN == 1 ]]; then return 0; fi

  if [[ -n $id ]]; then
    gh api --method PATCH "repos/$REPO/issues/comments/$id" --input "$OUT_DIR/comment.json" > /dev/null \
      || warn "Could not update the pull request comment."
  else
    gh api --method POST "repos/$REPO/issues/$PR_NUMBER/comments" --input "$OUT_DIR/comment.json" > /dev/null \
      || warn "Could not post the pull request comment. The job needs 'pull-requests: write'."
  fi
}

CHECK_URL=""
if [[ $DRY_RUN != 1 ]]; then
  for name in HEAD_SHA PR_NUMBER REPO RUN_URL; do
    [[ -n ${!name} ]] || die "$name is not set."
  done
fi
publish_check_run
upsert_comment

# --- Gate --------------------------------------------------------------------

if [[ $conclusion == failure ]]; then
  die "$title"
fi

#!/usr/bin/env bash
# Works out which infrastructure-as-code a pull request changed and what to scan.
#
# Environment in:
#   BASE_SHA, HEAD_SHA   the pull request's base and head commits
#   IAC_ROOTS            space-separated top-level folders that hold IaC
#                        (default: "terraform cloudformation k8s")
#   OUT_DIR              where to write results (default: snyk-iac-out)
#
# Files out:
#   $OUT_DIR/changed-files.txt   changed IaC files that still exist
#   $OUT_DIR/targets.txt         the paths to hand to `snyk iac test`
# Also writes count=<number of targets> to $GITHUB_OUTPUT.
#
# Terraform files are scanned as their whole folder, because variables and
# resources live in sibling files. YAML and JSON files are scanned one by one.
set -euo pipefail

: "${BASE_SHA:?BASE_SHA is required}" "${HEAD_SHA:?HEAD_SHA is required}"
IAC_ROOTS="${IAC_ROOTS:-terraform cloudformation k8s}"
OUT_DIR="${OUT_DIR:-snyk-iac-out}"

mkdir -p "$OUT_DIR"
: > "$OUT_DIR/changed-files.txt"
: > "$OUT_DIR/targets.txt"

read -r -a roots <<< "$IAC_ROOTS"

in_a_root() {
  local file=$1 root
  for root in "${roots[@]}"; do
    [[ $file == "${root%/}"/* ]] && return 0
  done
  return 1
}

# -z keeps unusual file names intact. Deleted files are left out (nothing to scan).
while IFS= read -r -d '' file; do
  in_a_root "$file" || continue
  [[ -f $file ]] || continue

  case "$file" in
    *.tf | *.tfvars | *.tf.json) target=$(dirname "$file") ;;
    *.yml | *.yaml | *.json)     target=$file ;;
    *) continue ;;
  esac

  printf '%s\n' "$file"   >> "$OUT_DIR/changed-files.txt"
  printf '%s\n' "$target" >> "$OUT_DIR/targets.txt"
done < <(git diff --name-only -z --diff-filter=ACMRT "$BASE_SHA...$HEAD_SHA")

sort -u -o "$OUT_DIR/targets.txt" "$OUT_DIR/targets.txt"
sort -u -o "$OUT_DIR/changed-files.txt" "$OUT_DIR/changed-files.txt"

count=$(wc -l < "$OUT_DIR/targets.txt" | tr -d ' ')
echo "IaC roots: $IAC_ROOTS"
if [[ $count == 0 ]]; then
  echo "::notice title=Snyk IaC::No IaC files changed under: $IAC_ROOTS. Nothing to scan."
else
  echo "Scanning $count path(s):"
  sed 's/^/  /' "$OUT_DIR/targets.txt"
fi

if [[ -n ${GITHUB_OUTPUT:-} ]]; then
  echo "count=$count" >> "$GITHUB_OUTPUT"
fi

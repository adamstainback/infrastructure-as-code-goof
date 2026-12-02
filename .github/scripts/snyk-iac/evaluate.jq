# Turns `snyk iac test --json` output into a verdict, the markdown to show,
# and the inline annotations. report.sh publishes what this produces.
#
# Named inputs:
#   results    --slurpfile  the snyk JSON (an array, one object, or [])
#   changed    --slurpfile  repo-relative files the pull request changed
#   targets    --slurpfile  the paths that were scanned
#   errtail    --rawfile    the end of snyk's stderr
#   rc         --arg        snyk's exit code, or "" if the scan never ran
#   threshold  --arg        low | medium | high | critical
#   blocking   --argjson    true: findings at the threshold fail the check
#   scope      --arg        changed-files | scanned-paths
#   ws         --arg        absolute workspace path, stripped from file paths
#   max        --argjson    the most annotations to emit

def rank: ({"critical": 4, "high": 3, "medium": 2, "low": 1})[.] // 0;
def no_iac: (.error // "") | test("Could not find any valid IaC files");
def plural($n; $word): "\($n) \($word)\(if $n == 1 then "" else "s" end)";
def oneline: tostring | gsub("[\r\n]+"; " ");
def cell: oneline | gsub("\\|"; "\\|");
def code($max): oneline | gsub("`"; "'") | .[0:$max] | "`" + . + "`";
def paths_list: map(code(100)) | join(", ");

def rule_link:
  if .docs != "" then "[\(.title | cell)](\(.docs))" else (.title | cell) end;

def table($rows):
  if ($rows | length) == 0 then ""
  else "| Severity | Rule | Location | Resource |\n|---|---|---|---|\n"
    + ($rows | map("| \(.severity) | \(rule_link) | \("\(.file):\(.line)" | code(120)) | \(.resource | code(80)) |") | join("\n"))
    + "\n"
  end;

def annotation_level:
  if .blocks then "failure" elif (.severity | rank) >= 2 then "warning" else "notice" end;

(if ($results[0] | type) == "array" then $results[0] else [$results[0]] end) as $items
| ($items | map(select(.error == null))) as $scanned
| ($items | map(select(.error != null))) as $errors
| ($errors | map(select(no_iac)) | map(.path)) as $skipped
| ($errors | map(select(no_iac | not)) | map(.error)) as $failures

# Every finding snyk reported, with a repo-relative path.
| [ $scanned[]
    | ((.targetFilePath // ((.path // "") + "/" + (.targetFile // ""))) | ltrimstr($ws + "/")) as $file
    | (.infrastructureAsCodeIssues // [])[]
    | select((.isIgnored // false) | not)
    | { file: $file,
        line: ((.lineNumber // 1) | if . < 1 then 1 else . end),
        severity: .severity,
        title: (.title // .id // "IaC issue"),
        issue: (.issue // ""),
        resolve: (.resolve // ""),
        docs: (.documentation // ""),
        resource: (.msg // "") } ] as $all

# Which findings count: those in files this PR changed, or everything scanned.
| ($changed[0]) as $changed_files
| ($all | map(select($scope == "scanned-paths" or (.file as $f | $changed_files | index($f) != null)))) as $counted
| ($counted
    | map(. + { blocks: ($blocking and (.severity | rank) >= ($threshold | rank)) })
    | sort_by(-(.severity | rank), .file, .line)) as $findings
| ($findings | map(select(.blocks)) | length) as $blocks
| (($all | length) - ($counted | length)) as $outside
| (reduce $findings[] as $f ({critical: 0, high: 0, medium: 0, low: 0}; .[$f.severity] += 1)) as $counts

# The scan "broke" if snyk crashed, a target could not be read, or it claimed
# findings but gave us none. A scan that cannot run must not pass.
| (($rc | IN("0", "1", "3") | not)
    or ($failures | length) > 0
    or ($rc == "1" and ($items | length) == 0)) as $broken

| (if $broken then "failure"
   elif $rc == "3" then "neutral"
   elif $blocks > 0 then "failure"
   elif ($findings | length) > 0 then "neutral"
   else "success" end) as $conclusion

| (if $broken then "Snyk IaC scan did not complete"
   elif $rc == "3" then "No scannable IaC in this change"
   elif ($findings | length) == 0 then "No misconfigurations found"
   elif $blocks > 0 then "\(plural($blocks; "blocking misconfiguration")) (\($threshold) or higher)"
   else "\(plural($findings | length; "finding")), none blocking" end) as $title

| (if $broken then
     "Snyk did not finish, so this check fails rather than pass an unscanned change.\n\n"
     + (if $rc == "" then "The scan step did not run to completion.\n\n" else "snyk exited with code `\($rc)`.\n\n" end)
     + (if ($failures | length) > 0 then ($failures | map("- " + oneline) | join("\n")) + "\n\n" else "" end)
     + (if ($errtail | length) > 0 then "```\n" + ($errtail | gsub("```"; "'''")) + "\n```\n\n" else "" end)
   elif $rc == "3" then
     "Snyk found nothing it can scan in the changed files.\n\n"
   else
     "| Critical | High | Medium | Low |\n|---|---|---|---|\n| \($counts.critical) | \($counts.high) | \($counts.medium) | \($counts.low) |\n\n"
     + table($findings[0:50])
     + (if ($findings | length) > 50 then "\n_Showing 50 of \($findings | length). The full list is in the `snyk-iac-results` artifact._\n" else "" end)
   end) as $body

| ( "\nPolicy: "
    + (if $blocking then "**\($threshold)** or higher fails the check" else "report only, findings never fail the check" end)
    + ". Scope: "
    + (if $scope == "changed-files" then "files this pull request changed" else "everything in the scanned paths" end)
    + ".\n"
    + "\nScanned: " + ($targets[0] | paths_list) + "."
    + (if ($skipped | length) > 0 then "\nNo IaC found in: " + ($skipped | paths_list) + "." else "" end)
    + (if $scope == "changed-files" and $outside > 0
       then "\n\n\(plural($outside; "finding")) in the scanned folders sit in files this pull request did not change, so they are not counted here."
       else "" end)
  ) as $footer

| { conclusion: $conclusion,
    title: $title,
    broken: $broken,
    blocks: $blocks,
    findings: ($findings | length),
    outside: $outside,
    summary: ("## \($title)\n\n" + $body + $footer + "\n"),
    comment: ("### Snyk IaC: \($title)\n\n"
      + (if $broken or $rc == "3" then $body else
          "| Critical | High | Medium | Low |\n|---|---|---|---|\n| \($counts.critical) | \($counts.high) | \($counts.medium) | \($counts.low) |\n\n"
          + table($findings[0:10])
          + (if ($findings | length) > 10 then "\n_Showing 10 of \($findings | length)._\n" else "" end)
        end)),
    annotations: ($findings[0:$max] | map({
      path: .file,
      start_line: .line,
      end_line: .line,
      annotation_level: annotation_level,
      title: ("\(.severity | ascii_upcase): \(.title)" | .[0:250]),
      message: ([.issue, (if .resolve != "" then "Fix: \(.resolve)" else "" end), .docs]
                | map(select(. != "")) | join("\n\n") | .[0:3000])
    })) }

#!/bin/bash
# Posts the Assay Check run of a pull request. Inputs arrive only as environment variables (never
# interpolated into a script); the token is GH_TOKEN, read by `gh` itself and never printed. Reads
# one file and calls the GitHub REST API; nothing else. The head commit comes only from the
# workflow input, never from the file. Annotations go 50 per request (the API limit): the first
# 50 with POST, the rest with PATCH, and every page that fails is counted in the check summary.
# A write that fails with a 5xx or a rate limit is retried twice with a growing delay. The step
# fails visibly when the check cannot be created: a check that silently does not appear is worse.
set -euo pipefail

: "${GITHUB_WORKSPACE:?}"
REPO="${GITHUB_REPOSITORY:-}"
DELAY="${ASSAY_POST_DELAY:-1}"
PR="${ASSAY_PR_NUMBER:-}"
PAGE=50

die() {
  echo "::error::$*"
  exit 1
}

for tool in gh jq; do
  command -v "$tool" > /dev/null 2>&1 || die "post-check needs $tool on the runner"
done

scrub() { # never let the token reach a log line, nor a line that starts a workflow command
  local text="$1"
  if [ -n "${GH_TOKEN:-}" ]; then text="${text//"$GH_TOKEN"/***}"; fi
  text="$(printf '%s' "$text" | tr '\r\n' '  ')"
  printf '%s' "${text//::/: :}"
}

case "$PR" in
  "" | *[!0-9]*)
    echo "::notice::not a pull request event: nothing to post"
    exit 0
    ;;
esac
if ! [[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  die "GITHUB_REPOSITORY is not owner/name"
fi
if ! [[ "$DELAY" =~ ^[0-9]+$ ]]; then DELAY=1; fi

WS_REAL="$(cd "$GITHUB_WORKSPACE" && pwd -P)"

# The file is a regular file inside the workspace: relative, or absolute under it; no `..`, no
# control characters, no symlink (a pull request controls the workspace content).
resolve_file() { # path -> sets RESOLVED, empty when the input is empty or missing
  local raw="$1" full dir
  RESOLVED=""
  if [ -z "$raw" ]; then return 0; fi
  case "$raw" in
    *[[:cntrl:]]* | ".." | ../* | */.. | */../*) die "invalid check file: check-file has an unsafe path" ;;
  esac
  case "$raw" in
    "$GITHUB_WORKSPACE"/* | "$WS_REAL"/*) full="$raw" ;;
    /*) die "invalid check file: check-file is outside the workspace" ;;
    *) full="$GITHUB_WORKSPACE/$raw" ;;
  esac
  if [ ! -e "$full" ] && [ ! -L "$full" ]; then return 0; fi
  if [ -L "$full" ] || [ ! -f "$full" ]; then
    die "invalid check file: check-file is not a regular file"
  fi
  dir="$(cd "$(dirname "$full")" 2> /dev/null && pwd -P)" || die "invalid check file: check-file"
  case "$dir" in
    "$WS_REAL" | "$WS_REAL"/*) ;;
    *) die "invalid check file: check-file is outside the workspace" ;;
  esac
  RESOLVED="$full"
}

# A scan that ended with a usage error (2) or any exit other than 0, 1 and 3, or a check step that
# failed, leaves nothing a check may report: any file at the path is stale or written by the pull
# request, so it is ignored and the fixed note is posted instead.
IGNORE_FILE=0
case "${ASSAY_SCAN_EXIT:-}" in "" | 0 | 1 | 3) ;; *) IGNORE_FILE=1 ;; esac
CEXIT="${ASSAY_CHECK_EXIT:-}"
if [[ "$CEXIT" =~ ^[0-9]+$ ]] && [ "$CEXIT" != 0 ]; then IGNORE_FILE=1; fi
FILE=""
if [ "$IGNORE_FILE" = 0 ]; then
  resolve_file "${ASSAY_CHECK_FILE:-}"
  FILE="$RESOLVED"
fi

if [ -n "$FILE" ]; then
  size="$(wc -c < "$FILE" | tr -d ' ')"
  if [ "$size" -gt 8388608 ]; then die "invalid check file: check-file is over 8 MiB"; fi
  reason="$(jq -r '
    def ctl: explode | any(. == 0 or (. < 32 and . != 9 and . != 10 and . != 13) or . == 127);
    def ctl1: explode | any(. < 32 or . == 127);
    def int: type == "number" and . == floor and . >= 1 and . <= 10000000;
    if (type != "object") then "check-file is not an object"
    elif .v != 1 then "check-file v is not 1"
    elif .status != "completed" then "check-file status is not completed"
    elif ((.name | type) != "string")
      or ((.name | test("^[A-Za-z0-9][A-Za-z0-9 _./()-]{0,63}$")) | not)
      then "check-file name is not valid"
    elif ((.conclusion | type) != "string")
      or ((.conclusion | IN("success", "neutral", "failure")) | not)
      then "check-file conclusion is not success, neutral or failure"
    elif (.output | type) != "object" then "check-file output is not an object"
    elif ((.output.title | type) != "string") or (.output.title | length) > 255
      or (.output.title | ctl1)
      then "output.title is not a string of at most 255 characters without control characters"
    elif ((.output.summary | type) != "string") or (.output.summary | length) > 65535
      or (.output.summary | ctl)
      then "output.summary is not a string of at most 65535 characters without control characters"
    elif (.output.annotations | type) != "array" then "output.annotations is not a list"
    elif (.output.annotations | length) > 1000 then "check-file has more than 1000 annotations"
    else
      [ .output.annotations[]
        | if (type != "object") then "an annotation is not an object"
          elif ((.path | type) != "string") or (.path == "") or (.path | length) > 512
            or (.path | ctl1) or (.path | startswith("/")) or (.path | contains("\\"))
            or (.path | test("(^|/)(\\.\\.|\\.|)(/|$)"))
            then "an annotation has an invalid path"
          elif ((.start_line | int) | not) or ((.end_line | int) | not)
            then "an annotation line is not a positive integer of at most 10000000"
          elif .end_line < .start_line then "an annotation end_line is before its start_line"
          elif ((.annotation_level | type) != "string")
            or ((.annotation_level | IN("notice", "warning", "failure")) | not)
            then "an annotation level is not notice, warning or failure"
          elif ((.title | type) != "string") or (.title | length) > 255 or (.title | ctl1)
            then "an annotation title is not a string of at most 255 characters"
          elif ((.message | type) != "string") or (.message | length) > 64000 or (.message | ctl)
            then "an annotation message is not a string of at most 64000 characters"
          else empty end ] | first // ""
    end' "$FILE" 2> /dev/null)" || reason="check-file is not valid JSON"
  if [ -n "$reason" ]; then die "invalid check file: $reason"; fi
fi

# The name of the check comes only from the validated `name` input, never from the file: a file
# (even a stale or hostile one) cannot choose which check this is.
NAME="${ASSAY_CHECK_NAME:-Assay}"
if [ -z "$NAME" ]; then NAME=Assay; fi
if ! [[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9\ _./\(\)-]{0,63}$ ]]; then
  echo "::warning::the name input is not valid: using Assay"
  NAME=Assay
fi

# What to post when there is no file: a short fixed note when the check body could not be built
# (the scan or the check step ended with a usage error or another failure, or the scan was
# incomplete and wrote nothing), else nothing. It is neutral, or failure with blocking: true.
NOTE_TITLE=""
NOTE_SUMMARY=""
if [ -z "$FILE" ]; then
  if [ "$IGNORE_FILE" = 1 ] || [ "${ASSAY_SCAN_EXIT:-}" = 3 ]; then
    run_url="${GITHUB_SERVER_URL:-https://github.com}/$REPO/actions/runs/${GITHUB_RUN_ID:-0}"
    NOTE_TITLE="Assay: could not build the check"
    NOTE_SUMMARY="## Assay: could not build the check

Assay stopped before it could build the check (the scan or the check step failed, for example on a usage error), so there is no result to show for this commit. Details are in the [workflow run]($run_url)."
  else
    echo "::notice::no check file: nothing to post"
    exit 0
  fi
fi

# A fork pull request has a read-only token and no secrets: never call the API.
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
if [ -z "${ASSAY_HEAD_REPO:-}" ] || [ "$(lower "$ASSAY_HEAD_REPO")" != "$(lower "$REPO")" ]; then
  echo "::notice::fork pull request: the token is read-only, the check was not posted"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    if [ -n "$FILE" ]; then
      jq -r '.output.summary' "$FILE" | head -c 1048576 >> "$GITHUB_STEP_SUMMARY"
    else
      printf '%s\n' "$NOTE_SUMMARY" | head -c 1048576 >> "$GITHUB_STEP_SUMMARY"
    fi
  fi
  exit 0
fi

COMMIT="${ASSAY_COMMIT_ID:-}"
if ! [[ "$COMMIT" =~ ^[0-9a-f]{40,64}$ ]]; then die "invalid commit id: the check was not posted"; fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

api_once() { # runs `gh api`; sets API_ERR (scrubbed stderr) and API_CODE (the HTTP status in it)
  API_ERR=""
  API_CODE=""
  API_LIMIT=0
  if gh api "$@" > "$TMP/out" 2> "$TMP/err"; then return 0; fi
  API_ERR="$(scrub "$(head -c 2000 "$TMP/err")")"
  API_CODE="$(printf '%s' "$API_ERR" | sed -n 's/.*HTTP \([0-9][0-9][0-9]\).*/\1/p' | head -n 1)"
  # a 429, or a 403 whose message says rate limit (primary or secondary), is a limit, not a
  # missing permission
  if [ "$API_CODE" = 429 ] || { [ "$API_CODE" = 403 ] \
    && printf '%s' "$API_ERR" | grep -qi 'rate limit\|abuse detection'; }; then API_LIMIT=1; fi
  return 1
}

api() { # api_once, and for a POST or PATCH two retries with a growing delay on a 5xx or a limit
  local attempt=0
  while ! api_once "$@"; do
    case "$API_CODE" in 5[0-9][0-9]) ;; *) if [ "$API_LIMIT" != 1 ]; then return 1; fi ;; esac
    case " $* " in *" -X POST "* | *" -X PATCH "*) ;; *) return 1 ;; esac
    attempt=$((attempt + 1))
    if [ "$attempt" -gt 2 ]; then return 1; fi
    echo "::notice::GitHub API answered HTTP ${API_CODE:-?}: retry $attempt of 2"
    if [ "$DELAY" -gt 0 ]; then sleep $((DELAY * attempt)); fi
  done
}

if [ -z "$FILE" ]; then
  NOTE_CONCLUSION=neutral
  if [ "${ASSAY_BLOCKING:-}" = true ]; then NOTE_CONCLUSION=failure; fi
  jq -n --arg t "$NOTE_TITLE" --arg s "$NOTE_SUMMARY" --arg c "$NOTE_CONCLUSION" \
    '{v: 1, status: "completed", conclusion: $c,
      output: {title: $t, summary: $s, annotations: []}}' > "$TMP/check.json"
  FILE="$TMP/check.json"
fi

CONCLUSION="$(jq -r '.conclusion' "$FILE")"
if [ "$CONCLUSION" = failure ] && [ "${ASSAY_BLOCKING:-}" != true ]; then
  echo "::notice::conclusion failure is only posted with blocking: true; posting neutral"
  CONCLUSION=neutral
fi
TOTAL="$(jq '.output.annotations | length' "$FILE")"

jq --arg name "$NAME" --arg sha "$COMMIT" --arg c "$CONCLUSION" --argjson page "$PAGE" '
  {name: $name, head_sha: $sha, status: "completed", conclusion: $c,
   output: {title: .output.title, summary: .output.summary,
            annotations: .output.annotations[0:$page]}}' "$FILE" > "$TMP/create.json"
if ! api -X POST "repos/$REPO/check-runs" --input "$TMP/create.json"; then
  if [ "$API_LIMIT" = 1 ]; then die "post-check hit the GitHub API rate limit and gave up after 2 retries: the check was not posted ($API_ERR)"; fi
  if [ "$API_CODE" = 403 ]; then die "post-check needs checks: write ($API_ERR)"; fi
  die "creating the check run failed: $API_ERR"
fi
CHECK_ID="$(jq -r '.id // empty' "$TMP/out")"
[[ "$CHECK_ID" =~ ^[0-9]+$ ]] || die "creating the check run returned no id"
echo "check run created with $((TOTAL < PAGE ? TOTAL : PAGE)) of $TOTAL annotation(s)"

LOST=0
FAILED=0
start=$PAGE
while [ "$start" -lt "$TOTAL" ]; do
  if [ "$DELAY" -gt 0 ]; then sleep "$DELAY"; fi
  jq --argjson from "$start" --argjson page "$PAGE" '
    {output: {title: .output.title, summary: .output.summary,
              annotations: .output.annotations[$from:($from + $page)]}}' "$FILE" > "$TMP/page.json"
  size="$(jq '.output.annotations | length' "$TMP/page.json")"
  if api -X PATCH "repos/$REPO/check-runs/$CHECK_ID" --input "$TMP/page.json"; then
    echo "annotations $((start + 1)) to $((start + size)) of $TOTAL posted"
  else
    LOST=$((LOST + size))
    echo "::warning::annotations $((start + 1)) to $((start + size)) of $TOTAL were not posted (HTTP ${API_CODE:-?})"
    case "$API_CODE" in 403 | 422) ;; *) FAILED=1 ;; esac
  fi
  start=$((start + PAGE))
done

if [ "$LOST" -gt 0 ]; then # never a silent loss: the summary of the check says how many
  jq --argjson lost "$LOST" '
    {output: {title: .output.title,
              summary: (.output.summary + "\n\n**" + ($lost | tostring)
                + " annotation(s) could not be posted** (the API refused a page). The findings are in findings.json.")}}' \
    "$FILE" > "$TMP/note.json"
  api -X PATCH "repos/$REPO/check-runs/$CHECK_ID" --input "$TMP/note.json" \
    || echo "::warning::the summary of the check could not be updated: $API_ERR"
fi
if [ "$FAILED" = 1 ]; then die "some annotation pages failed with an error other than 403 or 422"; fi
exit 0

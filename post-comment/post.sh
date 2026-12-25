#!/bin/bash
# Posts the Assay pull request comment and inline comments. Inputs arrive only as environment
# variables (never interpolated into a script); the token is GH_TOKEN, read by `gh` itself and
# never printed. Reads two files and calls the GitHub REST API; nothing else.
set -euo pipefail

: "${GITHUB_WORKSPACE:?}"
REPO="${GITHUB_REPOSITORY:-}"
DELAY="${ASSAY_POST_DELAY:-1}"
BOT="${ASSAY_BOT_LOGIN:-github-actions[bot]}"
PR="${ASSAY_PR_NUMBER:-}"

die() {
  echo "::error::$*"
  exit 1
}

for tool in gh jq; do
  command -v "$tool" > /dev/null 2>&1 || die "post-comment needs $tool on the runner"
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

# A path is a regular file inside the workspace: relative, or absolute under it; no `..`, no
# control characters, no symlink (a pull request controls the workspace content).
resolve_file() { # label path -> sets RESOLVED to the path, empty when the input is empty or missing
  local label="$1" raw="$2" full dir
  RESOLVED=""
  if [ -z "$raw" ]; then return 0; fi
  case "$raw" in
    *[[:cntrl:]]* | ".." | ../* | */.. | */../*) die "invalid comment file: $label has an unsafe path" ;;
  esac
  case "$raw" in
    "$GITHUB_WORKSPACE"/* | "$WS_REAL"/*) full="$raw" ;;
    /*) die "invalid comment file: $label is outside the workspace" ;;
    *) full="$GITHUB_WORKSPACE/$raw" ;;
  esac
  if [ ! -e "$full" ] && [ ! -L "$full" ]; then return 0; fi
  if [ -L "$full" ] || [ ! -f "$full" ]; then
    die "invalid comment file: $label is not a regular file"
  fi
  dir="$(cd "$(dirname "$full")" 2> /dev/null && pwd -P)" || die "invalid comment file: $label"
  case "$dir" in
    "$WS_REAL" | "$WS_REAL"/*) ;;
    *) die "invalid comment file: $label is outside the workspace" ;;
  esac
  RESOLVED="$full"
}

# A scan that ended with a usage error (2) or any exit other than 0, 1 and 3, or a comment step
# that failed, leaves nothing a comment may report: any file at these paths is stale or written by
# the pull request, so both are ignored and the fixed note is posted instead.
IGNORE_FILES=0
case "${ASSAY_SCAN_EXIT:-}" in "" | 0 | 1 | 3) ;; *) IGNORE_FILES=1 ;; esac
CEXIT="${ASSAY_COMMENT_EXIT:-}"
if [[ "$CEXIT" =~ ^[0-9]+$ ]] && [ "$CEXIT" != 0 ]; then IGNORE_FILES=1; fi
COMMENT=""
REVIEW=""
if [ "$IGNORE_FILES" = 0 ]; then
  resolve_file comment-file "${ASSAY_COMMENT_FILE:-}"
  COMMENT="$RESOLVED"
  resolve_file review-file "${ASSAY_REVIEW_FILE:-}"
  REVIEW="$RESOLVED"
fi

MARKER=""
QUIET=0
if [ -n "$COMMENT" ]; then
  size="$(jq -Rs 'length' "$COMMENT")"
  if [ "$size" -gt 65536 ]; then die "invalid comment file: comment-file is over 65536 characters"; fi
  if [ "$(jq -Rs 'explode | any(. == 0 or (. < 32 and . != 9 and . != 10 and . != 13) or . == 127)' "$COMMENT")" = true ]; then
    die "invalid comment file: comment-file has a control character"
  fi
  first="$(head -n 1 "$COMMENT" | tr -d '\r')"
  if ! [[ "$first" =~ ^\<!--\ assay-pr-comment(:[a-z0-9][a-z0-9-]{0,31})?\ --\>$ ]]; then
    die "invalid comment file: the first line of comment-file is not the assay marker"
  fi
  MARKER="$first"
  second="$(sed -n 2p "$COMMENT" | tr -d '\r')"
  if [ "$second" = "<!-- assay-quiet -->" ]; then QUIET=1; fi
fi

if [ -n "$REVIEW" ]; then
  reason="$(jq -r '
    if (type != "object") then "review-file is not an object"
    elif .v != 1 then "review-file v is not 1"
    elif (.comments | type) != "array" then "review-file comments is not a list"
    elif (.comments | length) > 25 then "review-file has more than 25 comments"
    else
      [ .comments[]
        | if (type != "object") then "a comment is not an object"
          elif ((.id | type) != "string") or ((.id | test("^[A-Za-z0-9_-]{1,64}$")) | not)
            then "a comment has an invalid id"
          elif ((.path | type) != "string") or (.path == "") or (.path | explode | any(. < 32))
            or (.path | startswith("/")) or (.path | test("(^|/)\\.\\.(/|$)"))
            then "a comment has an invalid path"
          elif ((.line | type) != "number") or (.line != (.line | floor)) or (.line < 1)
            or (.line > 10000000)
            then "a comment line is not a positive integer of at most 10000000"
          elif .side != "RIGHT" then "a comment side is not RIGHT"
          elif ((.body | type) != "string") or (.body | length) > 65536
            or (.body | explode | any(. == 0 or (. < 32 and . != 9 and . != 10 and . != 13) or . == 127))
            then "a comment body is not a string of at most 65536 characters without control characters"
          elif ((.body | split("\n") | .[0] | rtrimstr("\r")) != ("<!-- assay-inline:" + .id + " -->"))
            then "a comment body does not start with the marker of its id"
          else empty end ] | first // ""
    end' "$REVIEW" 2> /dev/null)" || reason="review-file is not valid JSON"
  if [ -n "$reason" ]; then die "invalid comment file: $reason"; fi
fi

# What to post when there is no comment file: a short fixed note when the comment could not be
# built (the scan or the comment step ended with a usage error or another failure), else nothing.
# It replaces an earlier comment of the same marker, so a stale "passed" never survives a failure.
NOTE_BODY=""
if [ -z "$COMMENT" ]; then
  if [ "$IGNORE_FILES" = 1 ]; then
    id="${ASSAY_MARKER_ID:-assay}"
    [[ "$id" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || id=assay
    if [ "$id" = assay ]; then MARKER="<!-- assay-pr-comment -->"; else
      MARKER="<!-- assay-pr-comment:$id -->"
    fi
    run_url="${GITHUB_SERVER_URL:-https://github.com}/$REPO/actions/runs/${GITHUB_RUN_ID:-0}"
    NOTE_BODY="$MARKER
<!-- assay-quiet-note -->
## Assay: could not build the comment

Assay stopped before it could build the comment (the scan or the comment step failed, for example on a usage error), so there is no result to show for this commit. Details are in the [workflow run]($run_url)."
  elif [ -z "$REVIEW" ]; then
    echo "::notice::no comment file: nothing to post"
    exit 0
  fi
fi

# A fork pull request has a read-only token and no secrets: never call the API.
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
if [ -z "${ASSAY_HEAD_REPO:-}" ] || [ "$(lower "$ASSAY_HEAD_REPO")" != "$(lower "$REPO")" ]; then
  echo "::notice::fork pull request: the token is read-only, the comment was not posted"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    if [ -n "$COMMENT" ]; then
      head -c 1048576 "$COMMENT" >> "$GITHUB_STEP_SUMMARY"
    elif [ -n "$NOTE_BODY" ]; then
      printf '%s\n' "$NOTE_BODY" | head -c 1048576 >> "$GITHUB_STEP_SUMMARY"
    fi
  fi
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Runs `gh api` and sets API_ERR to its stderr (scrubbed) and API_CODE to the HTTP status found
# in it. Never prints the response of a write.
api() {
  local errfile="$TMP/err"
  API_ERR=""
  API_CODE=""
  if gh api "$@" > "$TMP/out" 2> "$errfile"; then return 0; fi
  API_ERR="$(scrub "$(head -c 2000 "$errfile")")"
  API_CODE="$(printf '%s' "$API_ERR" | sed -n 's/.*HTTP \([0-9][0-9][0-9]\).*/\1/p' | head -n 1)"
  return 1
}

list_all() { # path -> $TMP/list.json, one JSON array
  if ! api --paginate "$1?per_page=100"; then
    if [ "$API_CODE" = 403 ]; then die "post-comment needs pull-requests: write ($API_ERR)"; fi
    die "listing $1 failed: $API_ERR"
  fi
  jq -s 'add // []' "$TMP/out" > "$TMP/list.json" || die "listing $1 returned invalid JSON"
}

post_summary() {
  local bodyfile="$1" marker="$2" body_json existing
  list_all "repos/$REPO/issues/$PR/comments"
  existing="$(jq -c --arg m "$marker" --arg bot "$BOT" '
    [ .[] | select(.user.login == $bot)
      | select(((.body // "") | split("\n") | .[0] | rtrimstr("\r")) == $m) ] | first // empty' \
    "$TMP/list.json")"
  jq -n --rawfile body "$bodyfile" '{body: $body}' > "$TMP/body.json"
  if [ -n "$existing" ]; then
    id="$(printf '%s' "$existing" | jq -r '.id')"
    if [ "$(printf '%s' "$existing" | jq -r --rawfile b "$bodyfile" '(.body // "") == $b')" = true ]; then
      echo "summary comment is up to date"
      return 0
    fi
    api -X PATCH "repos/$REPO/issues/comments/$id" --input "$TMP/body.json" || summary_failed
    echo "summary comment updated"
  elif [ "$QUIET" = 1 ]; then
    echo "::notice::quiet comment: no existing Assay comment to update, none created"
  else
    api -X POST "repos/$REPO/issues/$PR/comments" --input "$TMP/body.json" || summary_failed
    echo "summary comment created"
  fi
}

summary_failed() {
  if [ "$API_CODE" = 403 ]; then die "post-comment needs pull-requests: write"; fi
  die "posting the summary comment failed: $API_ERR"
}

if [ -n "$COMMENT" ]; then
  post_summary "$COMMENT" "$MARKER"
elif [ -n "$NOTE_BODY" ]; then
  printf '%s\n' "$NOTE_BODY" > "$TMP/note.md"
  post_summary "$TMP/note.md" "$MARKER"
fi

# Inline comments: one request each, upsert by marker + bot login + path + line. Nothing is ever
# removed, hidden or answered.
FAILED=0
DENIED=0 # writes refused with HTTP 403
DONE=0 # writes that went through
if [ -n "$REVIEW" ] && [ "$(jq '.comments | length' "$REVIEW")" -gt 0 ]; then
  commit="${ASSAY_COMMIT_ID:-}"
  if [ -z "$commit" ]; then commit="$(jq -r '.commit_id // ""' "$REVIEW")"; fi
  if ! [[ "$commit" =~ ^[0-9a-f]{40,64}$ ]]; then
    echo "::warning::no valid commit id: the inline comments were not posted"
  else
    list_all "repos/$REPO/pulls/$PR/comments"
    count="$(jq '.comments | length' "$REVIEW")"
    writes=0
    for ((i = 0; i < count; i++)); do
      jq -c ".comments[$i]" "$REVIEW" > "$TMP/item.json"
      item_id="$(jq -r '.id' "$TMP/item.json")"
      marker="<!-- assay-inline:$item_id -->"
      state="$(jq -r --slurpfile it "$TMP/item.json" --arg m "$marker" --arg bot "$BOT" '
        ($it[0]) as $c
        | [ .[] | select(.user.login == $bot)
            | select(((.body // "") | split("\n") | .[0] | rtrimstr("\r")) == $m) ] as $mine
        | if any($mine[]; .body == $c.body and .path == $c.path and .line == $c.line) then "same"
          else ([ $mine[] | select(.path == $c.path and .line == $c.line) ] | first) as $hit
            | if $hit then "patch " + ($hit.id | tostring) else "post" end
          end' "$TMP/list.json")"
      if [ "$state" = same ]; then continue; fi
      if [ "$writes" -gt 0 ] && [ "$DELAY" -gt 0 ]; then sleep "$DELAY"; fi
      writes=$((writes + 1))
      if [ "$state" = post ]; then
        jq --arg c "$commit" '{body, commit_id: $c, path, line, side}' "$TMP/item.json" \
          > "$TMP/post.json"
        if api -X POST "repos/$REPO/pulls/$PR/comments" --input "$TMP/post.json"; then
          DONE=$((DONE + 1))
          continue
        fi
      else
        jq '{body}' "$TMP/item.json" > "$TMP/post.json"
        if api -X PATCH "repos/$REPO/pulls/comments/${state#patch }" --input "$TMP/post.json"; then
          DONE=$((DONE + 1))
          continue
        fi
      fi
      case "$API_CODE" in
        403 | 422)
          echo "::warning::inline comment $item_id was not posted (HTTP $API_CODE)"
          if [ "$API_CODE" = 403 ]; then DENIED=$((DENIED + 1)); fi
          ;;
        *)
          echo "::warning::inline comment $item_id failed: $API_ERR"
          FAILED=1
          ;;
      esac
    done
  fi
fi
if [ "$DENIED" -gt 0 ] && [ "$DONE" = 0 ] && [ "$FAILED" = 0 ]; then
  die "post-comment needs pull-requests: write: every inline comment that was tried was refused with HTTP 403"
fi
if [ "$FAILED" = 1 ]; then die "some inline comments failed with an error other than 403 or 422"; fi
exit 0

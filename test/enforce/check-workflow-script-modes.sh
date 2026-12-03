#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 techgaud
#
# Workflow script-mode gate. A workflow step that runs a script by path
# (`run: test/integration/run-all.sh`) needs that file to be mode 100755 in
# the git index, or the step exits 126 before the script starts. For every
# line under .github/workflows, the first word of a `run:` value or of a
# block-scalar run line is checked: when it names a tracked file, that file
# must be 100755 in the index. Reads the index, not the work tree, because
# the index is what a checkout gives the runner.
#
# ABOARD_ENFORCE_REPO points the check at another repo (the negative test).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="${ABOARD_ENFORCE_REPO:-$(cd "$here/../.." && pwd)}"
g() { git -c safe.directory='*' -C "$repo" "$@"; }

fail=0
checked=0
for wf in "$repo"/.github/workflows/*.y*ml; do
  [ -f "$wf" ] || continue
  in_block=0
  block_indent=0
  while IFS= read -r line || [ -n "$line" ]; do
    stripped="${line#"${line%%[![:space:]]*}"}"
    indent=$(( ${#line} - ${#stripped} ))
    cmd=""
    if [ "$in_block" -eq 1 ]; then
      if [ -z "$stripped" ]; then continue; fi
      if [ "$indent" -le "$block_indent" ]; then
        in_block=0
      else
        cmd="$stripped"
      fi
    fi
    if [ "$in_block" -eq 0 ]; then
      stripped="${stripped#- }"
      case "$stripped" in
        run:*)
          val="${stripped#run:}"
          val="${val#"${val%%[![:space:]]*}"}"
          case "$val" in
            "|"*|">"*) in_block=1; block_indent=$indent; continue ;;
            *) cmd="$val" ;;
          esac
          ;;
      esac
    fi
    [ -n "$cmd" ] || continue
    word="${cmd%%[[:space:]]*}"
    word="${word#\"}"; word="${word%\"}"
    word="${word#./}"
    case "$word" in */*) ;; *) continue ;; esac
    entry="$(g ls-files -s -- "$word" | head -n 1)"
    [ -n "$entry" ] || continue
    checked=$((checked + 1))
    mode="${entry%% *}"
    if [ "$mode" != "100755" ]; then
      echo "FAIL: $(basename "$wf") runs $word by path but its index mode is $mode, want 100755"
      fail=1
    fi
  done < "$wf"
done

if [ "$fail" -ne 0 ]; then
  echo "workflow script modes: FAIL (fix with: git update-index --chmod=+x <path>)"
  exit 1
fi
if [ "$checked" -eq 0 ]; then
  echo "workflow script modes: FAIL (no workflow script path found, the parser is blind)"
  exit 1
fi
echo "workflow script modes: ok ($checked script paths checked)"

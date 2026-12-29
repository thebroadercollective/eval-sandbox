#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Harness of the llm-* runs: starts the test agent once per scenario, one after the other.
#
#   start.sh "SCENARIO ..." [option of agent.py ...]
#
# Leaves in ~/report/, which the test runner collects: SCENARIO.jsonl, the agent's trace, and agents.jsonl, one line per
# agent with its process id and exit code. Its first line says what the agents had as terminal.
set -u
here=$(dirname "$0")
scenarios=$1
shift
report=$HOME/report
mkdir -p "$report"

# The shell gives a program in the background no input, and a substitution has its own output. So keep both.
exec 3<&0 4>&1
yes_no() { if "$@" 2>/dev/null; then echo true; else echo false; fi; }
open_terminal() { (: </dev/tty >/dev/tty); }
printf '{"stdin_tty":%s,"stdout_tty":%s,"dev_tty":%s}\n' \
  "$(yes_no test -t 3)" "$(yes_no test -t 4)" "$(yes_no open_terminal)" >"$report/agents.jsonl"

failed=0
for scenario in $scenarios; do
  # The run id as nonce makes every name in the logs belong to this run.
  python3 "$here/agent.py" --prompt "[script:$scenario.root:$EVAL_RUN_ID]" --trace "$report/$scenario.jsonl" "$@" \
    <&3 3<&- 4>&- &
  pid=$!
  wait "$pid"
  status=$?
  printf '{"scenario":"%s","pid":%d,"exit":%d}\n' "$scenario" "$pid" "$status" >>"$report/agents.jsonl"
  [ "$status" -eq 0 ] || failed=1
done
exit "$failed"

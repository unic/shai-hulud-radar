#!/bin/sh
# Synthetic `ps ax` output for the host-process check.
#
# Lines 1001 and 1002 are an interpreter executing a payload and must be
# reported. Lines 1003 to 1005 merely mention a payload name — a search tool and
# a shell — and must not be: the check fired on exactly this shape on the machine
# it was written on. Line 1006 is an unrelated node process.
cat <<'PS'
  PID   TT  STAT      TIME COMMAND
 1001   ??  Ss     0:00.02 /tmp/bun /tmp/x/Math_Symbol.js
 1002   ??  Ss     0:00.02 /usr/local/bin/node /app/setup.mjs
 1003   ??  R      0:00.00 ugrep -G --hidden -I --exclude-dir=.git Math_Symbol.js
 1004   ??  S      0:00.00 grep -E math_init|Math_Symbol /some/path
 1005   ??  S      0:00.00 /bin/zsh -c source /Users/x/.claude/shell-snapshots/snapshot-zsh-1 && grep Math_Symbol.js
 1006   ??  Ss     0:00.10 /usr/bin/node /app/server.js
PS

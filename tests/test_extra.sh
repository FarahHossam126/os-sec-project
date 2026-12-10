#!/usr/bin/env bash
set -euo pipefail

BIN="./confined_d"
if [ ! -x "$BIN" ]; then
  echo "missing $BIN; run make first" >&2
  exit 2
fi

# 1. Verify MAC label is in enforce mode under confined_d profile
out_mac="$(sudo "$BIN" --probe mac_label 2>&1 || true)"
echo "$out_mac" | grep -q "enforce"

# 2. Verify privilege drop and non-reversible root drop
out_regain="$(sudo "$BIN" --probe regain_root 2>&1 || true)"
echo "$out_regain" | grep -qiE "blocked|not permitted|permission denied|sigsys|killed"

# 3. Verify /etc/shadow access stays blocked under confinement
out_shadow="$(sudo "$BIN" --probe read_shadow 2>&1 || true)"
echo "$out_shadow" | grep -qiE "blocked|permission denied|sigsys|killed"

echo "EXTRA TESTS PASSED (3/3)"

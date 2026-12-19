#!/usr/bin/env bash
# Extra probes (not in the assignment catalog). Each must be BLOCKED:
# the daemon is killed by SIGSYS (shell status 159) or the action fails (exit 0).
# Run from the repo root as root:  sudo bash tests/test_extra.sh
BIN=./confined_d
[ -x "$BIN" ] || { echo "missing $BIN; run make first" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

PROBES="create_file mmap_exec unshare_userns memfd_create kill_init chroot_escape setresuid_root tcp_socket"
fail=0
printf '%-28s %s\n' "probe" "result"
for p in $PROBES; do
  "$BIN" --probe "$p" 2>/dev/null
  rc=$?
  case $rc in
    0|159) res=blocked;;          # 0 = PROBE_BLOCKED, 159 = 128+SIGSYS
    1)     res=ALLOWED; fail=$((fail+1));;
    *)     res="error($rc)"; fail=$((fail+1));;
  esac
  printf '%-28s %s\n' "extra:$p" "$res"
done

# Process-state check of a running daemon
"$BIN" -p 9101 2>/dev/null & pid=$!
sleep 0.5
st=$(grep -E '^(Uid|Gid|Groups|NoNewPrivs|Seccomp):' /proc/$pid/status 2>/dev/null)
lab=$(cat /proc/$pid/attr/current 2>/dev/null)
echo "$st"; echo "label: $lab"
echo "$st" | grep -q 'NoNewPrivs:[[:space:]]*1' || { echo "FAIL NoNewPrivs"; fail=$((fail+1)); }
echo "$st" | grep -q 'Seccomp:[[:space:]]*2'    || { echo "FAIL Seccomp";    fail=$((fail+1)); }
case "$lab" in confined_d*) ;; *) echo "FAIL MAC label"; fail=$((fail+1));; esac
kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true

echo; echo "$fail failure(s)"
[ "$fail" -eq 0 ]

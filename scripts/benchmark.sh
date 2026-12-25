#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./build/kaalclamav}"
TMPDIR="$(mktemp -d /tmp/kaal-bench-XXXXXX)"
trap 'rm -rf "$TMPDIR"' EXIT

mkdir -p "$TMPDIR/corpus" "$TMPDIR/state"

# Deterministic 64 MiB corpus (64 files x 1 MiB)
for i in $(seq 1 64); do
  dd if=/dev/zero bs=1048576 count=1 status=none | tr '\0' 'A' > "$TMPDIR/corpus/sample_$i.bin"
done

run_measured() {
  local label="$1"
  shift
  local t0 t1 ms peak_parent_kb=0 peak_worker_kb=0
  t0=$(date +%s%N)
  "$@" >"$TMPDIR/out.txt" 2>&1 &
  local pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ -r "/proc/$pid/status" ]; then
      local cur
      cur=$(awk '/VmHWM:/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
      if [ "${cur:-0}" -gt "$peak_parent_kb" ]; then peak_parent_kb="$cur"; fi
      for cpid in $(pgrep -P "$pid" 2>/dev/null || true); do
        local ccur
        ccur=$(awk '/VmHWM:/ {print $2}' "/proc/$cpid/status" 2>/dev/null || echo 0)
        if [ "${ccur:-0}" -gt "$peak_worker_kb" ]; then peak_worker_kb="$ccur"; fi
      done
    fi
    sleep 0.05
  done
  wait "$pid" || true
  t1=$(date +%s%N)
  ms=$(( (t1 - t0) / 1000000 ))
  echo "--- $label ---"
  echo "elapsed_ms=$ms parent_rss_kib=$peak_parent_kb worker_rss_kib=$peak_worker_kb"
  grep -E 'Signature matches|SSD TBW impact' "$TMPDIR/out.txt" || true
}

run_measured "self_test" "$BIN" --self-test
run_measured "snapshot_no_signatures" "$BIN" --duration 0 --no-signatures --report "$TMPDIR/r1.jsonl"
run_measured "corpus_64mib_clamav_yara" "$BIN" --duration 0 --no-update --scan "$TMPDIR/corpus" --report "$TMPDIR/r2.jsonl"
run_measured "scan_apps_50_pkgs" "$BIN" --duration 0 --no-update --scan-apps --max-files 50 --report "$TMPDIR/r3.jsonl"

#!/usr/bin/env bash
set -euo pipefail
export CGO_ENABLED=0
export MQ_PERF=1
out=${MQ_PERF_OUT:-"$PWD/perf-results"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
{ go version; uname -a; lscpu; cat /sys/fs/cgroup/cpu.max 2>/dev/null || true; grep -E 'Cpus_allowed_list|Mems_allowed_list' /proc/self/status; sysctl net.core.rmem_max net.core.wmem_max; } > "$out/host.txt" 2>&1
cat "$out/host.txt"
go test -mod=mod -c -o "$out/perf.test" .
rc=0
for rep in 1 2; do
  for n in 1 4; do
    for p in 1 2 4; do
      for mode in stream datagram; do
        # Reverse ordering on second repeat to reduce systematic runner drift.
        engines=(mirza quic-go); [ "$rep" = 1 ] || engines=(quic-go mirza)
        for engine in "${engines[@]}"; do
          tag="${engine}-${mode}-p${p}-n${n}-r${rep}"
          echo "=== $tag ==="
          if ! GOMAXPROCS="$p" MQ_ENGINE="$engine" MQ_MODE="$mode" MQ_CONNECTIONS="$n" "$out/perf.test" -test.run '^TestPerformance$' -test.v -test.timeout=75s 2>&1 | tee "$out/$tag.log"; then rc=1; fi
        done
      done
    done
  done
done
rm -f "$out/perf.test"
python3 - "$out" <<'PY'
import csv, pathlib, sys, statistics, collections
p=pathlib.Path(sys.argv[1]); rows=[]
for f in sorted(p.glob('*.log')):
    for line in f.read_text().splitlines():
        if 'MQPERF ' in line:
            row=dict(x.split('=',1) for x in line.split('MQPERF ',1)[1].split());row['trial']=f.stem;rows.append(row)
if not rows: raise SystemExit('No successful performance samples')
with (p/'samples.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
groups=collections.defaultdict(list)
for r in rows: groups[tuple(r[k] for k in ('engine','mode','procs','conns'))].append(r)
metrics=('goodput_Mbps','window_Mbps','missing_pct','cpu_ms_per_MiB','cpu_pct_one_core','alloc_B','mallocs','peak_rss_KiB')
with (p/'summary.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow(['engine','mode','procs','conns','samples',*[k+'_median' for k in metrics]])
    for k,v in sorted(groups.items()):w.writerow([*k,len(v),*[round(statistics.median(float(r[m]) for r in v),3) for m in metrics]])
print((p/'summary.csv').read_text())
if len(rows)!=48: raise SystemExit(f'Incomplete benchmark: {len(rows)}/48 samples')
PY
exit "$rc"

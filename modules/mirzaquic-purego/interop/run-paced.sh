#!/usr/bin/env bash
set -euo pipefail
export CGO_ENABLED=0 MQ_PACED=1
out=${MQ_PACED_OUT:-"$PWD/paced-results"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
{ go version; uname -a; lscpu; cat /sys/fs/cgroup/cpu.max 2>/dev/null || true; grep -E 'Cpus_allowed_list|Mems_allowed_list' /proc/self/status; sysctl net.core.rmem_max net.core.wmem_max; } > "$out/host.txt" 2>&1
cat "$out/host.txt"
go test -mod=mod -c -o "$out/paced.test" .
trap 'rm -f "$out/paced.test"' EXIT
rc=0
for rep in 1 2; do
  for p in 1 2; do
    for rate in 100 300 500 700 1000; do
      engines=(mirza quic-go); [ "$rep" = 1 ] || engines=(quic-go mirza)
      for engine in "${engines[@]}"; do
        tag="${engine}-p${p}-${rate}mbps-r${rep}"
        echo "=== $tag ==="
        if ! GOMAXPROCS="$p" MQ_ENGINE="$engine" MQ_RATE="$rate" "$out/paced.test" -test.run '^TestPacedDatagram$' -test.v -test.timeout=35s 2>&1 | tee "$out/$tag.log"; then rc=1; fi
      done
    done
  done
done
python3 - "$out" <<'PY'
import csv, pathlib, sys, statistics, collections
p=pathlib.Path(sys.argv[1]); rows=[]
for f in sorted(p.glob('*.log')):
    found=[]
    for line in f.read_text().splitlines():
        if 'MQPACED ' in line:
            row=dict(x.split('=',1) for x in line.split('MQPACED ',1)[1].split());row['trial']=f.stem;found.append(row)
    if len(found)>1: raise SystemExit(f'Multiple samples in {f}')
    rows.extend(found)
if not rows: raise SystemExit('No successful fixed-rate samples')
with (p/'samples.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
groups=collections.defaultdict(list)
for r in rows: groups[(r['engine'],int(r['procs']),int(r['target_Mbps']))].append(r)
metrics=('submitted_Mbps','received_Mbps','ontime_Mbps','source_shortfall_pct','delivery_missing_pct','total_missing_pct','cpu_ms_per_MiB','cpu_pct_one_core','alloc_B','mallocs','peak_rss_KiB','late_submission','after_cutoff','sender_done_ms','measured_ms')
with (p/'summary.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow(['engine','procs','target_Mbps','samples',*[k+'_median' for k in metrics]])
    for k,v in sorted(groups.items()):w.writerow([*k,len(v),*[round(statistics.median(float(r[m]) for r in v),6) for m in metrics]])
print((p/'summary.csv').read_text())
if len(rows)!=40 or len(groups)!=20 or any(len(v)!=2 for v in groups.values()): raise SystemExit(f'Incomplete fixed-rate benchmark: {len(rows)}/40 samples, {len(groups)}/20 groups')
PY
exit "$rc"

#!/usr/bin/env bash
set -euo pipefail
export CGO_ENABLED=0 MQ_PACED=1 MQ_ENGINE=mirza MQ_BATCH_DIAG=1
out="$PWD/batch-diag-results"
mkdir -p "$out"
{ go version; uname -a; lscpu; cat /sys/fs/cgroup/cpu.max 2>/dev/null || true; } > "$out/host.txt" 2>&1
bin=$(mktemp /tmp/mq-batch-diag-XXXXXX)
trap 'rm -f "$bin"' EXIT
go test -mod=mod -c -o "$bin" .
rc=0
for rep in 1 2; do
  for p in 1 2; do
    for rate in 100 300 500 700 1000; do
      modes=(continuous slot); [ "$rep" = 1 ] || modes=(slot continuous)
      for mode in "${modes[@]}"; do
        tag="$mode-p$p-$rate-r$rep"
        echo "=== $tag ==="
        if ! GOMAXPROCS="$p" MQ_RATE="$rate" MQ_OFFER_MODE="$mode" "$bin" -test.run='^TestPacedDatagram$' -test.v -test.timeout=35s 2>&1 | tee "$out/$tag.log"; then rc=1; fi
      done
    done
  done
done
python3 - "$out" <<'PY'
import csv, pathlib, sys, statistics, collections
p=pathlib.Path(sys.argv[1]);rows=[]
def parse(line,mark): return dict(x.split('=',1) for x in line.split(mark,1)[1].split())
for f in sorted(p.glob('*.log')):
    r={'trial':f.stem};sides=set();marks=set()
    for line in f.read_text().splitlines():
        if 'MQPACED ' in line: r.update(parse(line,'MQPACED '));marks.add('paced')
        if 'MQOFFER ' in line: r.update(parse(line,'MQOFFER '));marks.add('offer')
        if 'MQBATCH ' in line:
            b=parse(line,'MQBATCH ');side=b.pop('side');sides.add(side);r.update({side+'_'+k:v for k,v in b.items()})
    if marks!={'paced','offer'} or sides!={'client','server'}: continue
    def num(k):return float(r[k])
    def div(a,b):return a/b if b else 0
    r['accepted_per_nonempty_call']=div(num('accepted'),num('single')+num('multi'))
    r['single_call_pct']=100*div(num('single'),num('single')+num('multi'))
    for side in ('client','server'):
        r[side+'_tx_per_syscall']=div(num(side+'_tx_packets'),num(side+'_send_calls'))
        r[side+'_rx_per_syscall']=div(num(side+'_rx_packets'),num(side+'_recv_calls'))
        r[side+'_gso_pct']=100*div(num(side+'_gso_packets'),num(side+'_tx_packets'))
        r[side+'_gro_pct']=100*div(num(side+'_gro_packets'),num(side+'_rx_packets'))
        r[side+'_gso_group']=div(num(side+'_gso_packets'),num(side+'_gso_messages'))
    rows.append(r)
if not rows: raise SystemExit('No samples')
with (p/'samples.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
groups=collections.defaultdict(list)
for r in rows: groups[(r['mode'],int(r['procs']),int(r['target_Mbps']))].append(r)
metrics=('received_Mbps','source_shortfall_pct','delivery_missing_pct','cpu_ms_per_MiB','cpu_pct_one_core','accepted_per_nonempty_call','single_call_pct','cwnd','pacing','quantum','client_tx_per_syscall','server_rx_per_syscall','client_gso_pct','client_gso_group','server_gro_pct','server_tx_packets','client_send_calls','server_recv_calls','client_gso_fallbacks','server_gso_fallbacks')
with (p/'summary.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow(['mode','procs','target_Mbps','samples',*metrics]);
    for k,v in sorted(groups.items()):w.writerow([*k,len(v),*[round(statistics.median(float(r[m]) for r in v),5) for m in metrics]])
print((p/'summary.csv').read_text())
if len(rows)!=40 or len(groups)!=20 or any(len(v)!=2 for v in groups.values()):raise SystemExit(f'Incomplete benchmark {len(rows)}/40')
PY
exit "$rc"

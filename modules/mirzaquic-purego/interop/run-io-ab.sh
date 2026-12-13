#!/usr/bin/env bash
set -euo pipefail
out="$PWD/io-ab-results"
mkdir -p "$out"
root=$(git rev-parse --show-toplevel)
base=120bdcdd74e4e2dbe1db06bddf2e353f5ced9bb3
scratch=$(mktemp -d)
cleanup(){ git -C "$root" worktree remove --force "$scratch/base" 2>/dev/null || true; rm -rf "$scratch"; }
trap cleanup EXIT
git -C "$root" worktree add --detach "$scratch/base" "$base"
(cd "$scratch/base/modules/mirzaquic-purego/interop" && go test -mod=mod -c -o "$scratch/before" .)
go test -mod=mod -c -o "$scratch/after" .
lscpu > "$out/host.txt"
for rep in 1 2; do
  for p in 1 2; do
    for rate in 100 300 500 700 1000; do
      order=(before after); if [[ $rep == 2 ]]; then order=(after before); fi
      for version in "${order[@]}"; do
        name="$version-p$p-$rate-r$rep"
        echo "=== $name ==="
        MQ_PACED=1 MQ_ENGINE=mirza MQ_RATE="$rate" GOMAXPROCS="$p" "$scratch/$version" -test.run='^TestPacedDatagram$' -test.v -test.timeout=35s | tee "$out/$name.log"
      done
    done
  done
done
python3 - "$out" <<'PYAB'
from pathlib import Path
from statistics import median
import csv, sys
p=Path(sys.argv[1]); rows=[]
for f in sorted(p.glob('*.log')):
    lines=f.read_text().splitlines(); a=[l.split('MQPACED ',1)[1] for l in lines if 'MQPACED ' in l]
    if len(a)!=1: raise SystemExit(f'bad sample: {f}')
    d=dict(x.split('=',1) for x in a[0].split()); d['version']=f.name.split('-')[0]
    for l in lines:
        if 'MQLOOP ' in l:
            vals=dict(x.split('=',1) for x in l.split('MQLOOP ',1)[1].split()); side=vals.pop('side')
            d.update({side+'_'+k:v for k,v in vals.items()})
    rows.append(d)
if len(rows)!=40: raise SystemExit(f'expected 40 samples, got {len(rows)}')
keys=['received_Mbps','source_shortfall_pct','delivery_missing_pct','cpu_ms_per_MiB','cpu_pct_one_core','alloc_B','mallocs','peak_rss_KiB','client_arms','server_arms','client_waits','server_waits']
with (p/'samples.csv').open('w') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
with (p/'summary.csv').open('w') as f:
    w=csv.writer(f); w.writerow(['version','procs','target_Mbps','samples',*keys])
    for v in ['before','after']:
        for n in [1,2]:
            for rate in [100,300,500,700,1000]:
                g=[r for r in rows if r['version']==v and int(r['procs'])==n and int(r['target_Mbps'])==rate]
                if len(g)!=2: raise SystemExit('missing pair')
                w.writerow([v,n,rate,len(g),*[median(float(r[k]) for r in g) for k in keys]])
print((p/'summary.csv').read_text())
PYAB

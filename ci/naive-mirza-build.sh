#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
mkdir -p dist
# Existing exact overlays, without building stock, compiling traffic generator,
# rerunning unrelated tests or instrumenting the new measurement.
python3 - <<'PY'
from pathlib import Path
p=Path('ci/tun-quantum.py');s=p.read_text();a='# All counters belong to the existing engine goroutine.';b='for p,s in files.items():p.write_text(s)'
assert s.count(a)==s.count(b)==1
p.write_text(s[:s.index(a)]+s[s.index(b):])
p=Path('ci/trace-build.sh');s=p.read_text();marker='gcc -O2'
assert s.count(marker)==1
Path('ci/.unified-apply.sh').write_text(s[:s.index(marker)])
PY
bash ci/.unified-apply.sh
rm ci/.unified-apply.sh
python3 ci/unified-stream.py
python3 ci/naive-mirza.py
# Disable trace hooks in the measured build, as in the preceding benchmark.
python3 - <<'PY'
from pathlib import Path
p=Path('trace-deps/sing/common/mqtrace/trace.go');s=p.read_text();a=s.index('const Capacity');b=s.index('\nvar slots',a)
p.write_text('package mqtrace\n\n'+s[a:b]+'''
func ID([]byte) uint32 { return 0 }
func TuicID([]byte) uint32 { return 0 }
func MarkID(int,uint32) {}
func Mark(int,[]byte) {}
func Tuic(int,[]byte) {}
func IP(int,[]byte) {}
''')
p=Path('trace-deps/sing/common/mqtrace/phases.go');p.write_text('''package mqtrace
func Phase(string) func(){return func(){}}
func DNSPhase(string,string,uint16) func(){return func(){}}
''')
PY
gofmt -w trace-deps/sing/common/mqtrace/{trace,phases}.go
(cd sing-box; env -u GOMAXPROCS CGO_ENABLED=0 go build -mod=mod -tags with_quic,with_gvisor,with_mirzaquic_purego,with_naive_outbound,with_purego,tfogo_checklinkname0 -o ../dist/sing-box-naive-mirza ./cmd/sing-box)
go version -m dist/sing-box-naive-mirza > dist/mirza-naive-build-info.txt
sha256sum dist/sing-box-naive-mirza

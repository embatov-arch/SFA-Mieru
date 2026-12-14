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
python3 ci/shared-stream-conn.py
python3 ci/unified-data-path.py

# Require completely original Naive sources.
git -C sing-box diff --exit-code HEAD -- protocol/naive
test -z "$(git -C sing-box status --porcelain --untracked-files=all -- protocol/naive)"
echo STOCK_NAIVE_SOURCE=OK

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
gofmt -w modules/mirzaquic-purego/stream/{rx,rx_reuse_test}.go
(cd sing-box; CGO_ENABLED=0 go test -mod=mod mirzaquic/purego/stream -count=1)
(cd sing-box; MQ_ALL_GRANTS=1 MQ_UNIFIED_GRANT=1 MQ_GRANT_OVERLAP=1 CGO_ENABLED=0 go test -mod=mod mirzaquic/purego/transport mirzaquic/purego/tuicbridge -run '^(TestGroupAdmission|TestControllerRawTUNQuantum|TestBorrowedBatchPartial$)' -count=1)
(cd sing-box; CGO_ENABLED=0 go test -mod=mod github.com/sagernet/sing/common/bufio -run '^(TestMQReadyWrappedTCP|TestMQCompactReadyPacket|TestMQGrantedDescriptorReuse|TestMQGrantedScratchReuse)$' -count=1)
(cd sing-box; CGO_ENABLED=0 go test -mod=mod -tags with_quic,with_gvisor,with_mirzaquic_purego,with_naive_outbound,with_purego,tfogo_checklinkname0 ./protocol/tuic -run '^TestMirzaPacketSequence$' -count=1)
(cd sing-box; env -u GOMAXPROCS CGO_ENABLED=0 go build -mod=mod -tags with_quic,with_gvisor,with_mirzaquic_purego,with_naive_outbound,with_purego,tfogo_checklinkname0 -o ../dist/sing-box-tuic-mirza ./cmd/sing-box)
go version -m dist/sing-box-tuic-mirza > dist/mirza-tuic-build-info.txt
sha256sum dist/sing-box-tuic-mirza

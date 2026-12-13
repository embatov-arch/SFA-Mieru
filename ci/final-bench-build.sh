#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
mkdir -p dist
# First build the unmodified upstream revision, before any overlay.
(
 cd sing-box
 test "$(git rev-parse HEAD)" = fcb5e9cd7eff1c0db45843c2e446783df2f7683e
 test -z "$(git status --porcelain --untracked-files=no)"
 env -u GOMAXPROCS CGO_ENABLED=0 go build -mod=mod -tags with_quic,with_gvisor,tfogo_checklinkname0 -o ../dist/sing-box-stock ./cmd/sing-box
 # A baseline go build must not leave modifications to the input of the overlay.
 git restore --source=HEAD -- go.mod go.sum
)
# Remove per-turn timing instrumentation only in the disposable benchmark build.
# Retain the MQTUN policy itself and all functional overlays from CI 12.
python3 - <<'PY'
from pathlib import Path
p=Path('ci/tun-quantum.py');s=p.read_text()
a='# All counters belong to the existing engine goroutine.';b='for p,s in files.items():p.write_text(s)'
assert s.count(a)==s.count(b)==1
p.write_text(s[:s.index(a)]+s[s.index(b):])
# Run the pinned build and regression tests unchanged up to final binary build.
p=Path('ci/trace-build.sh');s=p.read_text();marker='CGO_ENABLED=0 go build -mod=mod -tags '
assert s.count(marker)==1
Path('ci/.final-bench-apply.sh').write_text(s[:s.index(marker)])
PY
env -u GOMAXPROCS MQ_ALL_GRANTS=0 MQ_GRANT_OVERLAP=0 bash ci/.final-bench-apply.sh
rm ci/.final-bench-apply.sh
# Compile the trace API to no-ops before building the measured candidate.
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
(cd sing-box; env -u GOMAXPROCS CGO_ENABLED=0 go build -mod=mod -tags with_quic,with_gvisor,with_mirzaquic_purego,tfogo_checklinkname0 -o ../dist/sing-box-trace ./cmd/sing-box)
sha256sum dist/sing-box-stock dist/sing-box-trace
# Record embedded Go dependency revisions and build tags for both binaries.
go version -m dist/sing-box-stock > dist/stock-build-info.txt
go version -m dist/sing-box-trace > dist/mirza-build-info.txt

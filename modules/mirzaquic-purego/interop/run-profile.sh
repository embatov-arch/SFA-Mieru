#!/usr/bin/env bash
set -euo pipefail
out="$PWD/profile-results"
mkdir -p "$out"
bin=$(mktemp /tmp/mq-profile-XXXXXX)
trap 'rm -f "$bin"' EXIT
go test -mod=mod -c -o "$bin" .
for procs in 1 2; do
  for rate in 100 300 1000; do
    name="mirza-p${procs}-${rate}mbps"
    echo "=== $name CPU and allocation profile ==="
    MQ_PACED=1 MQ_ENGINE=mirza MQ_RATE="$rate" GOMAXPROCS="$procs" "$bin" -test.run='^TestPacedDatagram$' -test.v -test.timeout=35s -test.cpuprofile="$out/$name.cpu.pprof" -test.memprofile="$out/$name.mem.pprof" | tee "$out/$name.log"
    go tool pprof -top -nodecount=25 "$bin" "$out/$name.cpu.pprof" | tee "$out/$name.cpu.txt"
    go tool pprof -top -nodecount=25 -alloc_space "$bin" "$out/$name.mem.pprof" | tee "$out/$name.alloc.txt"
  done
done

#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
mkdir -p dist
bash ci/overlay-purego.sh
python3 ci/trace-patch.py
python3 ci/queue-fix.py
python3 ci/trace-phases.py
python3 ci/batch-restore.py
python3 ci/direct-path.py
python3 ci/native-server.py
python3 ci/tx-ring.py
python3 ci/unified-grant.py
python3 ci/controller-groups.py
python3 ci/native-io.py
python3 ci/rx-reuse.py
python3 ci/grant-overlap.py
python3 ci/tun-quantum.py
gcc -O2 -Wall -Wextra -Werror -o dist/mqtrace-traffic ci/trace-traffic.c
cd sing-box
CGO_ENABLED=0 go test -mod=mod github.com/sagernet/sing/common/canceler github.com/sagernet/sing/common/network github.com/sagernet/sing/common/bufio -run '^(TestMQTimeoutPreservesPacketBatch|TestMQDirectOwnership|TestMQGrantedDescriptorReuse)$' -count=1 -v
CGO_ENABLED=0 go test -mod=mod mirzaquic/purego/tuicbridge mirzaquic/purego/transport mirzaquic/purego/congestion mirzaquic/purego/netbatch -run '^(TestOwnedTX.*|TestDatagramAdmissionGrant|TestController.*|TestNativeLogical.*|TestBorrowedBatchPartial|TestBatchMTUAndCapacity|TestBatchNoHeaderAllocation|TestPartialSendAndPacing|TestWindowProbeAndInvalidBatch)$' -count=1 -v
CGO_ENABLED=0 go build -mod=mod -tags with_quic,with_gvisor,with_mirzaquic_purego,tfogo_checklinkname0 -o ../dist/sing-box-trace ./cmd/sing-box

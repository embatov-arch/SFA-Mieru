#!/usr/bin/env bash
# Requires root only for isolated namespaces/TUN. Never modifies host routes.
set -Eeuo pipefail
BIN=${1:?test binary required}
"$BIN" -test.run '^TestWrappedPacketReadWaiterPreservesJumbo$' -test.v
D=$(mktemp -d)
A="zpa-$$"; B="zpb-$$"
server=""
cleanup(){
 if [ -n "$server" ];then kill "$server" 2>/dev/null||true;wait "$server" 2>/dev/null||true;fi
 ip netns del "$A" 2>/dev/null||true
 ip netns del "$B" 2>/dev/null||true
 rm -rf "$D"
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=t.example.com -addext subjectAltName=DNS:t.example.com -keyout "$D/key.pem" -out "$D/cert.pem" >/dev/null 2>&1
ip netns add "$A";ip netns add "$B"
ip link add "za$$" netns "$A" type veth peer name "zb$$" netns "$B"
ip -n "$A" link set lo up;ip -n "$B" link set lo up
ip -n "$A" link set "za$$" mtu 9000 up
ip -n "$B" link set "zb$$" mtu 9000 up
ip -n "$A" addr add 198.18.1.1/30 dev "za$$"
ip -n "$B" addr add 198.18.1.2/30 dev "zb$$"
ip -n "$B" addr add 198.19.0.2/32 dev lo
ip -n "$A" rule add priority 100 fwmark 4660 table 100
ip -n "$A" route add table 100 198.19.0.2/32 via 198.18.1.2 dev "za$$" onlink
ip netns exec "$B" env MIRZA_UDP_TRACE=1 MIRZA_ZEPTUN_ROLE=server MIRZA_ZEPTUN_TEST_DIR="$D" "$BIN" -test.run '^TestZeptunNetworkServer$' -test.v >"$D/server.log" 2>&1 &
server=$!
for i in $(seq 1 100);do
 [ -f "$D/ready" ]&&break
 kill -0 "$server" 2>/dev/null||{ cat "$D/server.log";exit 1; }
 sleep .1
done
if [ ! -f "$D/ready" ];then cat "$D/server.log";exit 1;fi
if ! grep -Fq "NATIVE_HY2_ACTIVE=1" "$D/server.log";then cat "$D/server.log";echo "Native Hysteria2 server not registered" >&2;exit 1;fi
if ! ip netns exec "$A" env MIRZA_UDP_TRACE=1 MIRZA_ZEPTUN_ROLE=client MIRZA_ZEPTUN_TEST_DIR="$D" "$BIN" -test.run '^TestZeptunNetworkClient$/^(hy2|tuic-native|tuic-quic)$' -test.v -test.timeout=60s;then
 cat "$D/server.log";exit 1
fi
cat "$D/server.log"

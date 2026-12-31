#!/usr/bin/env bash
set -Eeuo pipefail
pkg="$PWD/sing-box/protocol/zeptun"
(
    cd sing-box
    # Android keeps TunInboundOptions for VpnService. The platform patch
    # attaches route policy to the constructed inbound instead.
    git apply --exclude=box.go ../r1/core.patch ../r1/dns.patch
    cp ../r1/selection.go route/r1_selection.go
    mkdir "$pkg"
    cp ../r1/{inbound.go,router.go,exchange.go,stream.go,batch.go,r1udp.go,mmsg.go,bind.c} ../modules/zeptun/mobile.go ../native-out/{zeptun.h,libzeptun.a} "$pkg/"
    git apply ../ci/r1-android.patch
    sed -i "s/@R1_REV@/${R1:0:8}/g" "$pkg/inbound.go"
    python3 ../r1/packetpath/install.py
    gofmt -w "$pkg"/*.go route/conn.go
    git tag -f v1.15.0-alpha.17
    grep -F 'shared.R1Relay(' route/conn.go
    grep -F 'r.R1Upload(' route/conn.go
    grep -F 'w.R1Download(' route/conn.go
    if grep -Eq 'R1_LAB|with_ngtcp2|mirzaquic/ngtcp2' "$pkg"/*.go go.mod; then exit 1; fi
    grep -F 'zeptun.RegisterInbound(registry)' include/registry.go
    if grep -F 'sing-box/protocol/tun"' include/registry.go; then exit 1; fi
)
python3 ci/android-builder.py
mkdir -p out
(
    cd sing-box
    make lib_install
    export PATH="$(go env GOPATH)/bin:$PATH"
    gomobile init
    CGO_ENABLED=0 go run ./cmd/internal/build_libbox -target android -platform android/arm64
    mv libbox.aar ../out/
)

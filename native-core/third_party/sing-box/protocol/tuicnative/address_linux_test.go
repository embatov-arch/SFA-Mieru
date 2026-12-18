//go:build linux && cgo && with_ngtcp2

package tuicnative

import (
    "bytes"
    "net/netip"
    "testing"
    M "github.com/sagernet/sing/common/metadata"
)

func TestNativeTUICAddressCodec(t *testing.T) {
    dst := M.SocksaddrFromNetIP(netip.MustParseAddrPort("192.0.2.1:443"))
    var b bytes.Buffer
    if err := addressSerializer.WriteAddrPort(&b,dst); err != nil { t.Fatal(err) }
    if !bytes.Equal(b.Bytes(), []byte{1,192,0,2,1,1,187}) { t.Fatalf("unexpected wire %x", b.Bytes()) }
    got,err := addressSerializer.ReadAddrPort(&b)
    if err != nil || got != dst || b.Len()!=0 { t.Fatalf("roundtrip %v %v",got,err) }
}

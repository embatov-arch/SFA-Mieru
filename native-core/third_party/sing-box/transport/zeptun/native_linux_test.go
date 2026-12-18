//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

import "testing"

func TestStartNativeRequiresBothBindings(t *testing.T) {
    if engine, err := StartNative([]byte("{}"), nil); err == nil || engine != nil {
        t.Fatal("missing transport must fail closed")
    }
}
func TestClosedNativeEngine(t *testing.T) {
    var engine NativeEngine
    if err := engine.Close(); err != nil {
        t.Fatal(err)
    }
    if err := engine.WakeUDP(0); err == nil {
        t.Fatal("closed engine must reject wake")
    }
}

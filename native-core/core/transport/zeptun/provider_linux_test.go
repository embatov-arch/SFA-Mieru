//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

import "testing"

func TestProviderMissing(t *testing.T) {
    if engine, err := StartProvider([]byte("{}"), nil); err == nil || engine != nil {
        t.Fatal("missing provider must fail closed")
    }
}
func TestProviderSegment(t *testing.T) {
    if !validSegment(38400,1200) || !validSegment(59500,8500) || validSegment(1,1200) || validSegment(65536,1200) {
        t.Fatal("GSO group validation")
    }
}

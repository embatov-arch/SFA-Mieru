//go:build linux && cgo && with_zeptun

package zeptun

import "testing"

func TestNativeABI(t *testing.T) {
	if err := Probe(); err != nil {
		t.Fatal(err)
	}
}

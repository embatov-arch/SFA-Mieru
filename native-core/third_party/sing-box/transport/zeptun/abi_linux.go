//go:build linux && cgo && with_zeptun

// Package zeptun provides the initial native Zeptun ABI binding.
// It is intentionally not registered as a TUN inbound yet.
package zeptun

/*
#include <zeptun.h>
*/
import "C"

import "fmt"

const expectedVersion = 0x010103

func abiError(op string, code C.int) error {
	return fmt.Errorf("zeptun %s: %s (%d)", op, C.GoString(C.zeptun_strerror(code)), int(code))
}

// Probe checks the linked library and creates/destroys an external-device
// passthrough engine. It does not start workers, open a TUN or change routes.
func Probe() error {
	if version := uint32(C.zeptun_version()); version != expectedVersion {
		return fmt.Errorf("zeptun: unexpected ABI version %#x, want %#x", version, expectedVersion)
	}
	var cfg C.ZeptunConfig
	if rc := C.zeptun_config_init(&cfg, C.ZEPTUN_PRESET_MOBILE); rc != C.ZEPTUN_OK {
		return abiError("config_init", rc)
	}
	cfg.device_kind = C.ZEPTUN_DEVICE_EXTERNAL
	cfg.handler_kind = C.ZEPTUN_HANDLER_PASSTHROUGH
	cfg.configure = 0
	cfg.auto_route = 0
	cfg.offload = 1
	cfg.mtu = 9000
	cfg.queues = 1
	cfg.workers = 1
	var handle *C.Zeptun
	if rc := C.zeptun_create(&cfg, &handle); rc != C.ZEPTUN_OK {
		return abiError("create", rc)
	}
	if handle == nil {
		return fmt.Errorf("zeptun: create returned nil handle")
	}
	defer C.zeptun_destroy(handle)
	return nil
}

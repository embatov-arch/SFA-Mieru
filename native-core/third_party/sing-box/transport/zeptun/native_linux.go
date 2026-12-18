//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

/*
#include "native_bridge.h"
*/
import "C"

import (
    "errors"
    "runtime"
    "sync"
    "unsafe"
)

// NativeEngine owns the Zeptun instance. Its native callbacks are registered
// before start, and the original Zeptun engine performs TCP/UDP processing.
// The caller supplies a C-allocated MirzaZeptunBindings and keeps its
// context alive until Close returns. No fallback to sing-tun or SOCKS.
type NativeEngine struct {
    mu sync.Mutex
    tun *C.Zeptun
}

// StartNative starts a Zeptun engine using JSON config and both TCP and UDP
// native callbacks. The callback table must follow native_bridge.h.
// Callback functions must not re-enter this object or block the worker.
// This does not select a route: the host transport owns flow decisions.
func StartNative(config []byte, bindings unsafe.Pointer) (*NativeEngine, error) {
    if len(config) == 0 || bindings == nil {
        return nil, errors.New("zeptun: native config and TCP/UDP bindings required")
    }
    if uint32(C.zeptun_version()) != expectedVersion {
        return nil, errors.New("zeptun: incompatible version")
    }
    var tun *C.Zeptun
    rc := C.zeptun_create_from_json((*C.char)(unsafe.Pointer(&config[0])), C.size_t(len(config)), &tun)
    runtime.KeepAlive(config)
    if rc != C.ZEPTUN_OK {
        return nil, abiError("create native", rc)
    }
    if tun == nil {
        return nil, errors.New("zeptun: nil native engine")
    }
    ok := false
    defer func() {
        if !ok {
            C.zeptun_destroy(tun)
        }
    }()
    if rc = C.mirza_zeptun_register(tun, (*C.MirzaZeptunBindings)(bindings)); rc != C.ZEPTUN_OK {
        return nil, abiError("register native TCP/UDP", rc)
    }
    if rc = C.zeptun_start(tun); rc != C.ZEPTUN_OK {
        return nil, abiError("start native", rc)
    }
    ok = true
    return &NativeEngine{tun: tun}, nil
}

// WakeUDP wakes an owning worker when its native transport has RX data.
// The host must stop notification producers before closing the engine.
func (e *NativeEngine) WakeUDP(worker uint16) error {
    e.mu.Lock()
    defer e.mu.Unlock()
    if e.tun == nil {
        return errors.New("zeptun: native engine closed")
    }
    if rc := C.zeptun_native_udp_wake(e.tun, C.uint16_t(worker)); rc != C.ZEPTUN_OK {
        return abiError("wake UDP", rc)
    }
    return nil
}

// WakeStream reports readiness of a logical proxy stream, including EOF
// and asynchronous dial failure. No TCP socketpair is needed.
func (e *NativeEngine) WakeStream(worker uint16) error {
    e.mu.Lock()
    defer e.mu.Unlock()
    if e.tun == nil {
        return errors.New("zeptun: native engine closed")
    }
    if rc := C.zeptun_native_stream_wake(e.tun, C.uint16_t(worker)); rc != C.ZEPTUN_OK {
        return abiError("wake stream", rc)
    }
    return nil
}

// Close stops and destroys the engine, after which native callback context
// can be released. Idempotent. Do not call from an engine callback.
func (e *NativeEngine) Close() error {
    e.mu.Lock()
    defer e.mu.Unlock()
    if e.tun == nil {
        return nil
    }
    tun := e.tun
    e.tun = nil
    rc := C.zeptun_stop(tun)
    C.zeptun_destroy(tun)
    if rc != C.ZEPTUN_OK {
        return abiError("stop native", rc)
    }
    return nil
}

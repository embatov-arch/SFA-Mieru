//go:build linux && !android && cgo && with_zeptun_native

package netmonitor

/*
#cgo LDFLAGS: -lzeptun
#include <stdint.h>
extern int zeptun_network_monitor_fd(uint32_t);
*/
import "C"

import "errors"

func openNativeMonitor() (int, error) {
	fd := int(C.zeptun_network_monitor_fd(0))
	if fd < 0 {
		return -1, errors.New("Zeptun network monitor unavailable")
	}
	return fd, nil
}

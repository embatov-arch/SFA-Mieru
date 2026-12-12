//go:build with_ngtcp2 && cgo

package tuic

import (
	"os"
	"runtime"
)

func mirzaDefaultCA() string {
	if runtime.GOOS == "android" {
		for _, dir := range []string{
			"/apex/com.android.conscrypt/cacerts",
			"/system/etc/security/cacerts",
		} {
			if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
				return dir
			}
		}
		return "/system/etc/security/cacerts"
	}
	return "/etc/ssl/certs/ca-certificates.crt"
}

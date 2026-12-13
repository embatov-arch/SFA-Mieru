//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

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

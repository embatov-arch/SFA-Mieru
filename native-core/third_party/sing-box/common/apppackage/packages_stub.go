//go:build !android

package apppackage

import "os"

func NewPackageManager(options PackageManagerOptions) (PackageManager, error) {
	return nil, os.ErrInvalid
}

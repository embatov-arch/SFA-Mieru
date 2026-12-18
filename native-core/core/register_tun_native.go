//go:build linux && cgo && with_zeptun && with_zeptun_native

package core

import (
 "github.com/sagernet/sing-box/adapter/inbound"
 "github.com/shenaba/2s-ui/core/transport/zeptun"
)
func registerTunInbound(r *inbound.Registry){zeptun.RegisterInbound(r)}

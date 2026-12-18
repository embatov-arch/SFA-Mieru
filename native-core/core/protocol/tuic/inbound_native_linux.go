//go:build linux && cgo && with_ngtcp2

package tuic

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	shared "github.com/shenaba/2s-ui/core/protocol/hysteria2"
)

type Inbound = shared.TUICInbound

func RegisterInbound(r *inbound.Registry) {
	inbound.Register[option.TUICInboundOptions](r, C.TypeTUIC, shared.NewTUICInbound)
}

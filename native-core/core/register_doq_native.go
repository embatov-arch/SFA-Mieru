//go:build linux && cgo && with_ngtcp2

package core

import (
 "github.com/sagernet/sing-box/dns"
 "github.com/shenaba/2s-ui/core/transport/doqnative"
)
func registerDoQ(r *dns.TransportRegistry){doqnative.Register(r)}

func registerDoH3(r *dns.TransportRegistry){doqnative.RegisterHTTP3(r)}

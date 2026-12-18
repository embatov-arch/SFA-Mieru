//go:build linux && cgo && with_ngtcp2

package tuicnative

import mq "github.com/sagernet/sing-box/transport/ngtcp2"

var addressSerializer = mq.TUICAddress

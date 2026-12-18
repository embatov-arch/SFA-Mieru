//go:build linux && cgo && with_ngtcp2

package tuicnative

import mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"

var addressSerializer = mq.TUICAddress

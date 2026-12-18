//go:build linux && with_ngtcp2 && cgo

package tuicnative

import mq "github.com/sagernet/sing-box/transport/ngtcp2"

func mirzaDefaultCA() string {return mq.DefaultCA()}

//go:build linux && with_ngtcp2 && cgo

package tuicnative

import mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"

func mirzaDefaultCA() string {return mq.DefaultCA()}

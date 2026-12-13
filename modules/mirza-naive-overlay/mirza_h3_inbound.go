//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package naive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"mirzaquic/purego/transport"
)

type h3Listener struct {
	loop   *transport.Loop
	socket net.PacketConn
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (l *h3Listener) Close() error {
	l.once.Do(func() { l.cancel(); _ = l.loop.Close(); <-l.done; _ = l.socket.Close() })
	return nil
}
func init() {
	startNativeNaiveServer = func(n *Inbound) (io.Closer, error) {
		cc, e := h3CC(n.options.QUICCongestionControl)
		if e != nil {
			return nil, e
		}
		if n.tlsConfig == nil {
			return nil, errors.New("Naive HTTP/3 requires TLS")
		}
		tc, e := n.tlsConfig.STDConfig()
		if e != nil {
			return nil, e
		}
		tc = tc.Clone()
		tc.NextProtos = []string{"h3"}
		cfg, e := h3Config(tc, cc, 0, 0)
		if e != nil {
			return nil, e
		}
		packet, e := n.listener.ListenUDP()
		if e != nil {
			return nil, e
		}
		socket, ok := any(packet).(*net.UDPConn)
		if !ok {
			_ = packet.Close()
			return nil, fmt.Errorf("Naive MirzaQUIC requires original UDP listener, got %T", packet)
		}
		ctx, cancel := context.WithCancel(n.ctx)
		origin := time.Now()
		loop, e := transport.NewServerLoop(socket, transport.ServerSettings{Establish: cfg, MaxConnections: 256, Accepted: func(info transport.HandshakeInfo, h *transport.SharedSession) (transport.SessionCallbacks, transport.LoopHooks, error) {
			s := newH3Session(ctx, h, socket.LocalAddr(), net.UDPAddrFromAddrPort(info.Peer), n)
			go func() {
				if e := s.openControl(s.ctx); e != nil {
					s.close()
				}
			}()
			return s.callbacks(), s.hooks(), nil
		}}, func() time.Duration { return time.Since(origin) })
		if e != nil {
			cancel()
			_ = packet.Close()
			return nil, e
		}
		l := &h3Listener{loop: loop, socket: packet, cancel: cancel, done: make(chan struct{})}
		go func() {
			defer close(l.done)
			defer cancel()
			if e := loop.Run(ctx, transport.LoopHooks{}); e != nil && ctx.Err() == nil {
				n.logger.Error("MirzaQUIC Naive HTTP/3: ", e)
			}
		}()
		n.logger.Info("Naive HTTP/3 transport: MirzaQUIC")
		return l, nil
	}
}

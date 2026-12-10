package hysteria

import (
	"github.com/sagernet/sing-quic/internal/udprecv"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

func (s *serverSession[U]) loopMessages() {
	err := udprecv.LoopBatch(s.ctx, s.quicConn.ReceiveDatagrams, s.handleMessage)
	s.closeWithError(err)
}

func (s *serverSession[U]) handleMessage(data []byte) error {
	message := allocMessage()
	err := decodeUDPMessage(message, data)
	if err != nil {
		message.releaseMessage()
		return E.Cause(err, "decode UDP message")
	}
	return s.handleUDPMessage(message)
}

func (s *serverSession[U]) handleUDPMessage(message *udpMessage) error {
	s.udpAccess.RLock()
	udpConn, loaded := s.udpConnMap[message.sessionID]
	s.udpAccess.RUnlock()
	if !loaded || common.Done(udpConn.ctx) {
		sessionID := message.sessionID
		message.releaseMessage()
		return E.New("unknown session ID: ", sessionID)
	}
	udpConn.inputPacket(message)
	return nil
}

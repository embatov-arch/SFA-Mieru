//go:build linux && cgo && with_ngtcp2

package transport

/*
#include "engine.h"
*/
import "C"

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"runtime/cgo"
	"unsafe"
)

type ServerCertificateFunc func(string) (*tls.Certificate, error)

func (l *ServerListener) SetCertificate(fn ServerCertificateFunc) error {
	if l.raw == nil || fn == nil || l.certificateHandle != 0 {
		return errors.New("invalid native certificate provider")
	}
	h := cgo.NewHandle(fn)
	if C.mq_server_listener_set_certificate(l.raw, C.uintptr_t(h)) != 0 {
		h.Delete()
		return errors.New("native certificate callback initialization failed")
	}
	l.certificateHandle = uintptr(h)
	return nil
}

func (l *ServerListener) releaseCertificate() {
	if l.certificateHandle != 0 {
		cgo.Handle(l.certificateHandle).Delete()
		l.certificateHandle = 0
	}
}

//export mq_go_server_certificate
func mq_go_server_certificate(handle C.uintptr_t, ssl unsafe.Pointer, name *C.char) (result C.int) {
	defer func() {
		if recover() != nil {
			result = 0
		}
	}()
	fn := cgo.Handle(handle).Value().(ServerCertificateFunc)
	var host string
	if name != nil {
		host = C.GoString(name)
	}
	cert, err := fn(host)
	if err != nil || cert == nil || len(cert.Certificate) == 0 {
		return 0
	}
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(
			&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return 0
	}
	key := pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: der,
	})
	defer clear(der)
	defer clear(key)
	return C.mq_server_install_cert(
		ssl,
		(*C.uint8_t)(unsafe.Pointer(&chain[0])), C.size_t(len(chain)),
		(*C.uint8_t)(unsafe.Pointer(&key[0])), C.size_t(len(key)),
	)
}

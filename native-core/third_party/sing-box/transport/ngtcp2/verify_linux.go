//go:build linux && cgo && with_ngtcp2

package transport

/*
#include "engine.h"
*/
import "C"

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"runtime/cgo"
	"unsafe"
)

//export mq_go_verify
func mq_go_verify(handle C.uintptr_t, ssl unsafe.Pointer) (result C.int) {
	defer func() {
		if recover() != nil {
			result = 0
		}
	}()

	config := cgo.Handle(handle).Value().(*tls.Config)
	count := int(C.mq_peer_cert_count(ssl))
	if count <= 0 || count > 64 {
		return 0
	}

	raw := make([][]byte, count)
	certs := make([]*x509.Certificate, count)

	for i := range raw {
		var size C.size_t
		p := C.mq_peer_cert(ssl, C.int(i), &size)
		if p == nil || size == 0 || size > 1<<20 {
			return 0
		}

		raw[i] = C.GoBytes(unsafe.Pointer(p), C.int(size))
		cert, err := x509.ParseCertificate(raw[i])
		if err != nil {
			return 0
		}
		certs[i] = cert
	}

	var chains [][]*x509.Certificate

	if !config.InsecureSkipVerify {
		opts := x509.VerifyOptions{
			Roots:         config.RootCAs,
			DNSName:       config.ServerName,
			Intermediates: x509.NewCertPool(),
		}

		if config.Time != nil {
			opts.CurrentTime = config.Time()
		}

		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}

		var err error
		chains, err = certs[0].Verify(opts)
		if err != nil {
			return 0
		}
	}

	if config.VerifyPeerCertificate != nil {
		if err := config.VerifyPeerCertificate(raw, chains); err != nil {
			return 0
		}
	}

	return 1
}

func DialHTTP3Verified(
	ctx context.Context,
	file *os.File,
	config *tls.Config,
	opts Options,
) (*EventConn, error) {
	if config == nil || config.ServerName == "" {
		file.Close()
		return nil, errors.New("HTTP/3 TLS server name required")
	}

	config = config.Clone()

	// Unsupported configurations must fail explicitly.
	if config.VerifyConnection != nil ||
		len(config.Certificates) != 0 ||
		config.GetClientCertificate != nil ||
		len(config.CurvePreferences) != 0 ||
		(config.MaxVersion != 0 &&
			config.MaxVersion < tls.VersionTLS13) {
		file.Close()
		return nil, errors.New("unsupported native HTTP/3 TLS configuration")
	}

	raw, err := newFileTLSECH(
		file, DefaultCA(), config.ServerName,
		"h3", BBR, "", false, 0, 0, 5,
		true, false, opts,
		config.EncryptedClientHelloConfigList,
	)
	if err != nil {
		return nil, err
	}

	// Install verification before starting the event loop.
	handle := cgo.NewHandle(config)
	if C.mq_set_verify_handle(
		raw.engine, C.uintptr_t(handle),
	) != 0 {
		raw.Close()
		handle.Delete()
		return nil, errors.New("native TLS verifier initialization failed")
	}

	conn, err := dialEventRaw(ctx, raw)
	if err != nil {
		handle.Delete()
		return nil, err
	}

	go func() {
		<-conn.Done()
		handle.Delete()
	}()

	return conn, nil
}

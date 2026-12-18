//go:build with_quic

package httpclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type http3BrokenEntry struct {
	until   time.Time
	backoff time.Duration
}

type http3FallbackTransport struct {
	native NativeHTTP3Transport

	h2Fallback    innerTransport
	fallbackDelay time.Duration
	brokenAccess  sync.Mutex
	broken        map[string]http3BrokenEntry
}

func newHTTP3Transport(
	rawDialer N.Dialer,
	baseTLSConfig tls.Config,
	options option.QUICOptions,
) (innerTransport, error) {
	return NewNativeHTTP3(rawDialer, baseTLSConfig, options)
}

func newHTTP3FallbackTransport(
	rawDialer N.Dialer,
	baseTLSConfig tls.Config,
	h2Fallback innerTransport,
	options option.QUICOptions,
	fallbackDelay time.Duration,
) (innerTransport, error) {
	native, err := NewNativeHTTP3(rawDialer, baseTLSConfig, options)
	if err != nil {
		return nil, err
	}
	return &http3FallbackTransport{
		native:        native,
		h2Fallback:    h2Fallback,
		fallbackDelay: fallbackDelay,
		broken:        make(map[string]http3BrokenEntry),
	}, nil
}

func (t *http3FallbackTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || requestRequiresHTTP1(request) {
		return t.h2Fallback.RoundTrip(request)
	}
	return t.roundTripHTTP3(request)
}

func (t *http3FallbackTransport) roundTripHTTP3(request *http.Request) (*http.Response, error) {
	authority := requestAuthority(request)
	if t.h3Broken(authority) {
		return t.h2FallbackRoundTrip(request)
	}
	if !requestReplayable(request) {
		response, err := t.roundTripNative(request)
		if err == nil {
			t.clearH3Broken(authority)
			return response, nil
		}
		if !errors.Is(err, ErrNativeH3NoMoreStreams) {
			t.markH3Broken(authority)
		}
		return nil, err
	}
	response, err := t.roundTripCachedNative(request)
	if err == nil {
		t.clearH3Broken(authority)
		return response, nil
	}
	if !errors.Is(err, ErrNativeH3NoCachedConn) && !errors.Is(err, ErrNativeH3NoMoreStreams) {
		t.markH3Broken(authority)
		request, err = cloneRequestForRetry(request)
		if err != nil {
			return nil, err
		}
		return t.h2FallbackRoundTrip(request)
	}
	return t.roundTripHTTP3Race(request, authority)
}

func (t *http3FallbackTransport) roundTripHTTP3Race(request *http.Request, authority string) (*http.Response, error) {
	type result struct {
		response *http.Response
		err      error
		h3       bool
	}
	var (
		results  = make(chan result, 2)
		cancels  []context.CancelFunc
		received int
	)
	startRoundTrip := func(useH3 bool) {
		ctx, cancel := context.WithCancel(request.Context())
		cancels = append(cancels, cancel)
		raceRequest, err := cloneRequestForRetry(request.WithContext(ctx))
		go func() {
			var response *http.Response
			if err == nil {
				if useH3 {
					response, err = t.roundTripNativeRetry(raceRequest)
				} else {
					response, err = t.h2FallbackRoundTrip(raceRequest)
				}
			}
			results <- result{response: response, err: err, h3: useH3}
		}()
	}
	finish := func(winner int) {
		for index, cancel := range cancels {
			if index != winner {
				cancel()
			}
		}
		for range len(cancels) - received {
			go func() {
				loser := <-results
				if loser.response != nil {
					loser.response.Body.Close()
				}
			}()
		}
	}
	startRoundTrip(true)
	timer := time.NewTimer(t.fallbackDelay)
	defer timer.Stop()
	var (
		h3Err       error
		fallbackErr error
	)
	for {
		select {
		case <-timer.C:
			if len(cancels) == 1 {
				startRoundTrip(false)
			}
		case raceResult := <-results:
			received++
			if raceResult.err == nil {
				winner := 1
				if raceResult.h3 {
					winner = 0
					t.clearH3Broken(authority)
				}
				finish(winner)
				raceResult.response.Body = &cancelOnCloseBody{ReadCloser: raceResult.response.Body, cancel: cancels[winner]}
				return raceResult.response, nil
			}
			if raceResult.h3 {
				if !errors.Is(raceResult.err, ErrNativeH3NoMoreStreams) {
					t.markH3Broken(authority)
				}
				h3Err = raceResult.err
				if len(cancels) == 1 {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					startRoundTrip(false)
				}
			} else {
				fallbackErr = raceResult.err
			}
			if received < len(cancels) {
				continue
			}
			finish(-1)
			switch {
			case h3Err != nil && fallbackErr != nil:
				return nil, E.Errors(h3Err, fallbackErr)
			case fallbackErr != nil:
				return nil, fallbackErr
			default:
				return nil, h3Err
			}
		}
	}
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

func (t *http3FallbackTransport) h2FallbackRoundTrip(request *http.Request) (*http.Response, error) {
	if fallback, isFallback := t.h2Fallback.(*http2FallbackTransport); isFallback {
		return fallback.roundTrip(request, true)
	}
	return t.h2Fallback.RoundTrip(request)
}

func (t *http3FallbackTransport) CloseIdleConnections() {
	t.native.CloseIdleConnections()
	t.h2Fallback.CloseIdleConnections()
}

func (t *http3FallbackTransport) Close() error {
	t.CloseIdleConnections()
	return E.Errors(t.native.Close(), t.h2Fallback.Close())
}

func (t *http3FallbackTransport) h3Broken(authority string) bool {
	if authority == "" {
		return false
	}
	t.brokenAccess.Lock()
	defer t.brokenAccess.Unlock()
	entry, found := t.broken[authority]
	if !found {
		return false
	}
	if entry.until.IsZero() || !time.Now().Before(entry.until) {
		delete(t.broken, authority)
		return false
	}
	return true
}

func (t *http3FallbackTransport) clearH3Broken(authority string) {
	if authority == "" {
		return
	}
	t.brokenAccess.Lock()
	delete(t.broken, authority)
	t.brokenAccess.Unlock()
}

func (t *http3FallbackTransport) markH3Broken(authority string) {
	if authority == "" {
		return
	}
	t.brokenAccess.Lock()
	defer t.brokenAccess.Unlock()
	entry := t.broken[authority]
	if entry.backoff == 0 {
		entry.backoff = 5 * time.Minute
	} else {
		entry.backoff *= 2
		if entry.backoff > 48*time.Hour {
			entry.backoff = 48 * time.Hour
		}
	}
	entry.until = time.Now().Add(entry.backoff)
	t.broken[authority] = entry
}

func (t *http3FallbackTransport) roundTripNative(
	request *http.Request,
) (*http.Response, error) {
	return t.native.RoundTrip(request)
}

func (t *http3FallbackTransport) roundTripCachedNative(
	request *http.Request,
) (*http.Response, error) {
	return t.native.RoundTripCached(request)
}

func (t *http3FallbackTransport) roundTripNativeRetry(
	request *http.Request,
) (*http.Response, error) {
	response, err := t.roundTripNative(request)
	if !errors.Is(err, ErrNativeH3NoMoreStreams) ||
		!requestReplayable(request) {
		return response, err
	}

	request, err = cloneRequestForRetry(request)
	if err != nil {
		return nil, err
	}

	return t.roundTripNative(request)
}

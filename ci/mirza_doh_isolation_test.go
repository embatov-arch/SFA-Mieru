package transport

import (
    "context"
    "crypto/tls"
    "errors"
    "io"
    "net"
    "net/http"
    "net/http/httptest"
    "net/url"
    "sync/atomic"
    "testing"
    "time"

    M "github.com/sagernet/sing/common/metadata"
    N "github.com/sagernet/sing/common/network"
    mDNS "github.com/miekg/dns"
)

type mirzaDOHDialer struct {
    N.Dialer
    address string
    config *tls.Config
}

func (d mirzaDOHDialer) DialContext(
    ctx context.Context, network string,
    destination M.Socksaddr,
) (net.Conn, error) {
    dialer := tls.Dialer{Config:d.config}
    return dialer.DialContext(ctx,"tcp",d.address)
}

func TestMirzaDNSDoHIsolation(t *testing.T) {
    healthyEntered := make(chan string,1)
    slowEntered := make(chan string,1)
    release := make(chan struct{})

    srv := httptest.NewUnstartedServer(
        http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
            if r.ProtoMajor != 2 {
                http.Error(w,"HTTP/2 required",500)
                return
            }

            raw,err := io.ReadAll(r.Body)
            if err != nil {return}

            msg := new(mDNS.Msg)
            if msg.Unpack(raw) != nil ||
                len(msg.Question) != 1 {
                http.Error(w,"invalid DNS",400)
                return
            }

            switch msg.Question[0].Name {
            case "slow.test.":
                slowEntered <- r.RemoteAddr
                <-r.Context().Done()
                return
            case "healthy.test.":
                healthyEntered <- r.RemoteAddr
                select {
                case <-release:
                case <-r.Context().Done():
                    return
                }
            default:
                http.Error(w,"unexpected query",400)
                return
            }

            response := new(mDNS.Msg)
            response.SetReply(msg)
            raw,err = response.Pack()
            if err != nil {return}

            w.Header().Set(
                "Content-Type","application/dns-message")
            _,_ = w.Write(raw)
        }),
    )

    srv.EnableHTTP2 = true
    srv.StartTLS()
    defer srv.Close()

    ctx,cancel := context.WithTimeout(
        context.Background(),10*time.Second)
    defer cancel()

    cfg := srv.Client().Transport.
        (*http.Transport).TLSClientConfig.Clone()
    cfg.NextProtos = []string{"h2"}

    dialer := mirzaDOHDialer{
        address:srv.Listener.Addr().String(),
        config:cfg,
    }

    dest,err := url.Parse(srv.URL+"/dns-query")
    if err != nil {t.Fatal(err)}

    fallback := new(atomic.Bool)

    tr := &HTTPSTransport{
        dialer:dialer,
        destination:dest,
        headers:make(http.Header),
        fallback:fallback,
        transport:NewHTTPSTransportWrapper(
            dialer,M.Socksaddr{},fallback),
    }

    tr.keepIdle.Store(true)
    defer tr.transport.Close()

    healthyResult := make(chan error,1)
    slowResult := make(chan error,1)

    go func(){
        msg := new(mDNS.Msg)
        msg.SetQuestion("healthy.test.",mDNS.TypeA)
        response,err := tr.Exchange(ctx,msg)
        if err == nil && (response == nil ||
            response.Rcode != mDNS.RcodeSuccess) {
            err = errors.New("invalid healthy response")
        }
        healthyResult <- err
    }()

    var healthyAddr string
    select {
    case healthyAddr = <-healthyEntered:
    case err := <-healthyResult:
        t.Fatal("healthy request ended early",err)
    case <-ctx.Done():
        t.Fatal("healthy request did not start")
    }

    slowCtx,stop := context.WithTimeout(ctx,2*time.Second)
    defer stop()

    go func(){
        msg := new(mDNS.Msg)
        msg.SetQuestion("slow.test.",mDNS.TypeAAAA)
        _,err := tr.Exchange(slowCtx,msg)
        slowResult <- err
    }()

    select {
    case addr := <-slowEntered:
        if addr != healthyAddr {
            t.Fatal("requests used different connections")
        }
    case err := <-slowResult:
        t.Fatal("slow request ended early",err)
    case <-ctx.Done():
        t.Fatal("slow request did not start")
    }

    select {
    case err := <-slowResult:
        if !errors.Is(err,context.DeadlineExceeded) {
            t.Fatal("expected timeout",err)
        }
    case <-ctx.Done():
        t.Fatal("timeout not propagated")
    }

    close(release)

    select {
    case err := <-healthyResult:
        if err != nil {
            t.Fatal("DoH timeout killed healthy request",err)
        }
    case <-ctx.Done():
        t.Fatal("healthy request stuck")
    }

    t.Log("DOH_TIMEOUT_ISOLATION=PASS")
}

from pathlib import Path
import subprocess

def replace(s, old, new):
    assert s.count(old) == 1, old
    return s.replace(old, new, 1)

p = Path("sing-box/dns/client.go")
s = p.read_text()

# Reacquire ownership after waiting.
a = s.index("\tif !disableCache {\n\t\tcacheKey := c.newCacheKey")
b = s.index("\t\t\tresponse, ttl, isStale := c.loadResponse", a)

s = s[:a] + '''	if !disableCache {
		for {
			cacheKey := c.newCacheKey(transport, question, message, options)
			operation.cacheKey = cacheKey
			exchangeKey := dnsExchangeKey{dnsCacheKey: cacheKey, timeout: options.Timeout}
			cond, loaded := c.cacheLock.LoadOrStore(exchangeKey, make(chan struct{}))
			if !loaded {
				operation.releaseCond = func() {
					c.cacheLock.Delete(exchangeKey)
					close(cond)
				}
			}
''' + s[b:]

s = replace(s, '''			cacheKey = c.newCacheKey(transport, question, message, options)
			operation.cacheKey = cacheKey
			loaded = false
''', '')

# Detect recursive queries before blocking.
s = replace(s, "\t\t\tif !allowWait {", '''			if tag, ok := adapter.DNSTransportTagFromContext(ctx); ok && tag == transport.Tag() {
				return nil, nil, exchangeDone, E.New("DNS query loopback in transport[", tag, "]")
			}
			if !allowWait {''')

p.write_text(s)

# A single DoH timeout must not close active connections.
h = Path("sing-box/dns/transport/https.go")
s = h.read_text()

a = s.index("\tstartAt := time.Now()", s.index("func (t *HTTPSTransport) Exchange("))
b = s.index("\n}\n", a)

s = s[:a] + '''	response, err := t.exchange(ctx, message)
	if !t.keepIdle.Load() || errors.Is(err, context.DeadlineExceeded) {
		t.CloseIdleConnections()
	}
	return response, err''' + s[b:]

h.write_text(s)

test = Path("sing-box/dns/mirza_dns_fix_test.go")
test.write_text(r'''package dns

import (
    "context"
    "strings"
    "sync"
    "testing"
    "time"

    "github.com/sagernet/sing-box/adapter"
    "github.com/miekg/dns"
)

type mirzaTestTransport struct {
    adapter.DNSTransport
}

func (mirzaTestTransport) Tag() string {
    return "mirza-test"
}

type mirzaWaitContext struct {
    context.Context
    once sync.Once
    waiting chan struct{}
}

func (c *mirzaWaitContext) Done() <-chan struct{} {
    c.once.Do(func(){ close(c.waiting) })
    return c.Context.Done()
}

func TestMirzaDNSLoop(t *testing.T) {
    ctx, cancel := context.WithTimeout(context.Background(), time.Second)
    defer cancel()

    c := NewClient(ClientOptions{Context:ctx})
    tr := mirzaTestTransport{}
    m := new(dns.Msg)
    m.SetQuestion("example.test.", dns.TypeA)

    opts := adapter.DNSQueryOptions{}
    owner, _, status, err := c.beginExchange(ctx,tr,m,opts,nil,true)
    if err != nil || status != exchangeReady {
        t.Fatal("owner acquisition failed",err)
    }
    defer owner.release()

    loop := adapter.ContextWithDNSTransportTag(ctx,tr.Tag())

    for _, wait := range []bool{false,true} {
        _, _, status, err = c.beginExchange(loop,tr,m,opts,nil,wait)
        if status != exchangeDone || err == nil ||
           !strings.Contains(err.Error(),"DNS query loopback") {
            t.Fatal("recursive query not rejected",status,err)
        }
    }
}

func TestMirzaDNSReacquire(t *testing.T) {
    ctx, cancel := context.WithTimeout(context.Background(),3*time.Second)
    defer cancel()

    c := NewClient(ClientOptions{Context:ctx})
    tr := mirzaTestTransport{}
    m := new(dns.Msg)
    m.SetQuestion("example.test.",dns.TypeA)
    opts := adapter.DNSQueryOptions{}

    first,_,status,err := c.beginExchange(ctx,tr,m,opts,nil,true)
    if err != nil || status != exchangeReady {
        t.Fatal("first acquisition failed",err)
    }
    defer first.release()

    wc := &mirzaWaitContext{Context:ctx,waiting:make(chan struct{})}
    result := make(chan *exchangeOperation,1)

    go func(){
        op,_,_,_ := c.beginExchange(wc,tr,m.Copy(),opts,nil,true)
        result <- op
    }()

    select {
    case <-wc.waiting:
    case <-ctx.Done():
        t.Fatal("waiter did not start")
    }

    first.release()

    var second *exchangeOperation
    select {
    case second = <-result:
    case <-ctx.Done():
        t.Fatal("waiter stuck")
    }

    if second == nil {
        t.Fatal("second acquisition failed")
    }
    defer second.release()

    third,_,status,err := c.beginExchange(ctx,tr,m.Copy(),opts,nil,false)
    if third != nil {
        defer third.release()
    }
    if err != nil || status != exchangeWait {
        t.Fatal("waiter failed to reacquire ownership",status,err)
    }
}
''')

subprocess.run(
    ["gofmt","-w",str(p),str(h),str(test)],
    check=True
)

print("MIRZA_DNS_FIX_APPLIED")

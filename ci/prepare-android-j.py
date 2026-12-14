#!/usr/bin/env python3
"""Android-only integration of the verified J data path; leave stock Cronet CGO."""
from pathlib import Path
import collections, re, shutil, subprocess as sp
root=Path(__file__).resolve().parent.parent
core=root/'sing-box'

def edit(path, old, new):
    p=root/path
    s=p.read_text()
    if s.count(old)!=1: raise RuntimeError(f'{path}: expected one anchor, found {s.count(old)}: {old!r}')
    p.write_text(s.replace(old,new,1))

# Original Mieru integration from the previously successful alpha.15 build.
for name in ('option/mieru.go','protocol/mieru/inbound.go','protocol/mieru/outbound.go'):
    dest=core/name
    assert not dest.exists(),dest
    dest.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(root/'mbox'/name,dest)
for name in ('mieru_dns.go','mieru_dns_test.go'):
    shutil.copy2(root/'patches'/name,core/'protocol/mieru'/name)
edit('sing-box/constant/proxy.go','\tTypeAnyTLS             = "anytls"\n','\tTypeAnyTLS             = "anytls"\n\tTypeMieru              = "mieru"\n')
edit('sing-box/constant/proxy.go','\tcase TypeAnyTLS:\n\t\treturn "AnyTLS"\n','\tcase TypeAnyTLS:\n\t\treturn "AnyTLS"\n\tcase TypeMieru:\n\t\treturn "Mieru"\n')
edit('sing-box/include/registry.go','\t"github.com/sagernet/sing-box/protocol/masque"\n','\t"github.com/sagernet/sing-box/protocol/masque"\n\t"github.com/sagernet/sing-box/protocol/mieru"\n')
for direction in ('Inbound','Outbound'):
    anchor=f'\tanytls.Register{direction}(registry)\n'
    edit('sing-box/include/registry.go',anchor,anchor+f'\tmieru.Register{direction}(registry)\n')
edit('sing-box/protocol/mieru/outbound.go','\tc := mieruclient.NewClient()', '''\tif options.Transport == "UDP" && M.IsDomainName(options.Server) {
        config.Resolver, err = newMieruDNSResolver(ctx, options.DialerOptions)
        if err != nil { return nil, err }
    }
    c := mieruclient.NewClient()''')
sp.check_call(['go','mod','edit','-require=github.com/enfein/mieru/v3@v3.38.0'],cwd=core)

# Retain the original client implementation for explicitly unsupported TUIC
# configurations. Never retry a failed authentication or TLS handshake.
# Only this APK branch changes registration; Linux J remains exact.
edit('sing-box/protocol/tuic/outbound.go','outbound.Register[option.TUICOutboundOptions](registry, C.TypeTUIC, NewMirzaOutbound)','outbound.Register[option.TUICOutboundOptions](registry, C.TypeTUIC, NewCompatibleTUICOutbound)')
p=core/'protocol/tuic/mirza_outbound.go'
s=p.read_text()
assert 'func NewCompatibleTUICOutbound(' not in s
s=s.replace('"os"\n','"os"\n\t"strings"\n',1)
p.write_text(s+'''
// Use native J for supported configs; preserve the stock TUIC client for
// modes and options J explicitly cannot implement. No runtime fallback.
func NewCompatibleTUICOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TUICOutboundOptions) (adapter.Outbound,error) {
    if options.UDPRelayMode == "quic" || options.UDPOverStream || options.ZeroRTTHandshake {
        logger.Info("TUIC: using original transport for configured relay/0-RTT mode")
        return NewOutbound(ctx,router,logger,tag,options)
    }
    out,err:=NewMirzaOutbound(ctx,router,logger,tag,options)
    if err==nil{return out,nil}
    reason:=err.Error()
    if strings.HasPrefix(reason,"mirzaquic: TLS option ") || strings.HasPrefix(reason,"mirzaquic: QUIC override ") || reason=="mirzaquic: exactly one ALPN supported in this build" || reason=="mirzaquic: use a verified DNS server_name in this build" {
        logger.Info("TUIC: using original transport for unsupported native configuration: ",reason)
        return NewOutbound(ctx,router,logger,tag,options)
    }
    return nil,err
}
''')
# Enable the same data-path switches used in J's passing Linux audit by
# default on Android, without modifying process environment, host defaults,
# logging, security settings, or non-Android tests. An explicit 0 still works.
flags=('MQ_DIRECT_PATH','MQ_TX_RING','MQ_UNIFIED_GRANT','MQ_ALL_GRANTS','MQ_GRANT_OVERLAP','MQ_TUN_QUANTUM')
pat=re.compile(r'os\.Getenv\("('+ '|'.join(flags)+r')"\)')
counts=collections.Counter(); packages={}; touched=[]
for base in (core,root/'trace-deps',root/'modules/mirzaquic-purego'):
    for p in base.rglob('*.go'):
        if p.name.endswith('_test.go') or p.is_symlink():continue
        s=p.read_text(); matches=pat.findall(s)
        if not matches:continue
        pkg=re.search(r'^package\s+(\w+)\b',s,re.M).group(1)
        prev=packages.setdefault(p.parent,pkg); assert prev==pkg,(p,prev,pkg)
        counts.update(matches)
        p.write_text(pat.sub(lambda m:'mqAndroidDefault('+m.group(0)+')',s));touched.append(p)
# The Linux build intentionally strips some measurement-only counters; do
# not assert a removed TUN diagnostic flag exists in the finished source.
for f in flags[:-1]:assert counts[f]>0,(f,counts)
for directory,pkg in packages.items():
    p=directory/'mq_android_defaults.go'; assert not p.exists(),p
    p.write_text(f'''package {pkg}
import "runtime"
func mqAndroidDefault(value string)string{{
    if value=="" && runtime.GOOS=="android"{{return "1"}}
    return value
}}
''');touched.append(p)
print('ANDROID_DEFAULT_FLAGS',dict(counts),flush=True)

# The Android official builder uses CGO to link the original static Cronet.
# with_purego would instead require an external Cronet library; don't add it.
edit('sing-box/cmd/internal/build_libbox/main.go','"with_quic", "with_wireguard"','"with_quic", "with_mirzaquic_purego", "with_gvisor", "with_wireguard"')
p=core/'cmd/internal/build_libbox/main.go';s=p.read_text();a='\n\t// Build legacy variant (SDK 21, no naive outbound)';b='\n}\n\nfunc buildApple()';assert s.count(a)==s.count(b)==1
p.write_text(s[:s.index(a)]+s[s.index(b,s.index(a)):]);touched.append(p)
# Avoid changing application identity/signing or official Gradle setup.
sp.check_call(['python3',str(root/'ci/android-app.py')],cwd=root)
p=root/'sing-box-for-android/version.properties';s=p.read_text();assert 'VERSION_CODE=755\n' in s and 'VERSION_NAME=1.15.0-alpha.17-mirzaquic-v1' in s
p.write_text(s.replace('VERSION_CODE=755\n','VERSION_CODE=756\n',1).replace('VERSION_NAME=1.15.0-alpha.17-mirzaquic-v1','VERSION_NAME=1.15.0-alpha.17-mirzaquic-j',1))
touched+=list((core/'protocol/mieru').glob('*.go'))+[core/'option/mieru.go',core/'constant/proxy.go',core/'include/registry.go',core/'protocol/tuic/outbound.go',core/'protocol/tuic/mirza_outbound.go']
sp.check_call(['gofmt','-w',*map(str,dict.fromkeys(touched))]);print('ANDROID_J_PREPARE=PASS',flush=True)

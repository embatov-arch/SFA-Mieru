#!/usr/bin/env python3
import array,csv,gzip,json,mmap,os,pathlib,signal,subprocess as sp,time
import tun_metrics
ROOT=pathlib.Path(__file__).resolve().parent.parent; RING=True; UNIFIED=True; ALL_GRANTS=os.environ.get('MQ_ALL_GRANTS','0')=='1'; MODE='controlled' if ALL_GRANTS else 'unified'; TARGET_MBPS=int(os.environ.get('MQ_TARGET_MBPS','0')); OVERLAP=os.environ.get('MQ_GRANT_OVERLAP','0')=='1'; TUN_QUANTUM=os.environ.get('MQ_TUN_QUANTUM','0')=='1'; LABEL=MODE if not TARGET_MBPS else f'{MODE}-{TARGET_MBPS}-{int(OVERLAP)}'+('-tun' if TUN_QUANTUM else ''); OUT=ROOT/'trace-results'/LABEL;OUT.mkdir(parents=True,exist_ok=True)
BIN=ROOT/'dist/sing-box-trace'; TRAFFIC=ROOT/'dist/mqtrace-traffic'
CAP=4800000; PAYLOAD=1100; SECONDS=3
STAGES=['AppOffer','AppSend','TunRead','TunDemux','NatIn','NatQueued','NatOut','CopyRead','CopyWrite','TuicIn','TuicEncoded','QuicIn','QuicQueued','QuicPacked','QuicSent','QuicDecoded','QuicRxQueued','QuicRxOut','TuicDecoded','TuicQueued','TuicOut','NatReturn','TunWriteIn','TunWriteOK','AppRecv']
# Each pair identifies a process and a real observation point in the same path.
UP=[('app','AppOffer'),('app','AppSend'),('client','TunRead'),('client','TunDemux'),('client','NatIn'),('client','NatQueued'),('client','NatOut'),('client','CopyRead'),('client','TuicIn'),('client','TuicEncoded'),('client','QuicIn'),('client','QuicPacked'),('client','QuicSent'),('server','QuicDecoded'),('server','TuicDecoded'),('server','TuicQueued'),('server','TuicOut'),('server','CopyRead'),('server','CopyWrite'),('endpoint','AppRecv')]
DOWN=[('endpoint','AppOffer'),('endpoint','AppSend'),('server','CopyRead'),('server','TuicIn'),('server','TuicEncoded'),('server','QuicIn'),('server','QuicPacked'),('server','QuicSent'),('client','QuicDecoded'),('client','TuicDecoded'),('client','TuicQueued'),('client','TuicOut'),('client','CopyRead'),('client','NatReturn'),('client','TunWriteIn'),('client','TunWriteOK'),('app','AppRecv')]
if RING:
    UP.insert(UP.index(('client','TuicEncoded')),('client','QuicQueued'))
    DOWN.insert(DOWN.index(('server','TuicEncoded')),('server','QuicQueued'))
A,B,C=(f'mqt{os.getpid()}{x}' for x in 'abc');SERVER='198.18.11.2';TARGET='198.19.11.2'
children=[]; namespaces=[]
def cmd(*args,ns=None,check=True):return sp.run((['ip','netns','exec',ns] if ns else [])+list(map(str,args)),check=check,text=True,stdout=sp.PIPE,stderr=sp.PIPE)
def ip(ns,*args):return cmd('ip','-n',ns,*args)
def launch(ns,args,d,role,epoch,extra=None):
    env={**os.environ,'MQ_TRACE_FILE':str(OUT/f'{d}-{role}.bin'),'MQ_TRACE_EPOCH':str(epoch),'MQ_DIRECT_PATH':'1','MQ_TX_RING':'1','MQ_UNIFIED_GRANT':'1','MQ_ALL_GRANTS':'1' if ALL_GRANTS else '0',**(extra or {})}
    with open(OUT/f'{d}-{role}.log','w') as f:p=sp.Popen(['ip','netns','exec',ns]+list(map(str,args)),stdout=f,stderr=sp.STDOUT,env=env)
    children.append(p);return p
def stop(p):
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:p.wait(4)
        except sp.TimeoutExpired:p.kill();p.wait()
def wait_for(p,predicate,label):
    for _ in range(120):
        if p.poll() is not None:raise RuntimeError(f'{label} exited {p.returncode}')
        if predicate():return
        time.sleep(.1)
    raise RuntimeError(f'{label} not ready')
def config(name,data):p=OUT/(name+'.json');p.write_text(json.dumps(data));return p
def counters():
    result={}
    for ns,dev in [(A,'mqa0'),(A,'veth0'),(B,'veth1'),(B,'veth2'),(C,'veth3')]:
        s=json.loads(ip(ns,'-j','-s','link','show','dev',dev).stdout)[0]['stats64'];result[f'{ns[-1]}:{dev}']=s
    return result

def report(direction,plan):
    files={}; sizes=CAP*4*len(STAGES)
    for role in ('app','client','server','endpoint'):
        p=OUT/f'{direction}-{role}.bin';assert p.stat().st_size==sizes,(p,p.stat().st_size,sizes)
        with p.open('rb') as f:files[role]=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
    def values(role,stage):
        i=STAGES.index(stage)*CAP*4;a=array.array('I');assert a.itemsize==4
        a.frombytes(files[role][i:i+CAP*4]);return a
    source=values(*plan[0]); first=min((v for v in source if v),default=0)
    if first==0:raise RuntimeError('generator offered zero marked datagrams')
    end=max(max(source),max(values(*plan[1])))+1
    window_us=max(1,end-first)
    print('MQWINDOW '+json.dumps(dict(direction=direction,window_us=window_us,source_cap=CAP,cap_hit=bool(source[-1]))),flush=True)
    rows=[];prev=None;prev_stage=None
    # Keep per-ID evidence, compacted after the short run; no payload capture.
    for role,stage in plan:
        a=values(role,stage);ids={i for i,t in enumerate(a) if t};n=len(ids)
        shared=len(ids&prev) if prev is not None else n
        if prev is not None:
            missing=len(prev-ids);extra=len(ids-prev)
        else:missing=extra=0
        in_window=sum(first<=a[i]<end for i in ids);late=sum(a[i]>=end for i in ids);early=sum(a[i]<first for i in ids)
        samples=[]
        if prev_stage:
            b=values(*prev_stage);samples=sorted(a[i]-b[i] for i in ids&prev if i%128==0 and a[i]>=b[i])
        def percentile(p):return samples[min(len(samples)-1,int((len(samples)-1)*p))] if samples else None
        last=max(a) if n else 0
        label={'NatQueued':'NatAdmitted','TuicQueued':'TuicAdmitted'}.get(stage,stage)
        row=dict(mode=MODE,direction=direction,stage=role+'.'+label,unique_packets=n,payload_bytes=n*PAYLOAD,rate_mbps_window=round(in_window*PAYLOAD*8/window_us,3),cohort_mbps=round(n*PAYLOAD*8/max(window_us,last-first+1),3),source_window_us=window_us,last_observation_us=last-first+1 if n else None,before_window=early,after_window=late,missing_from_previous=missing,not_seen_at_previous=extra,matched_previous=shared,p50_delta_us=percentile(.5),p95_delta_us=percentile(.95),coverage='ok' if n else 'ZERO_CHECK_HOOK')
        rows.append(row);prev=ids;prev_stage=(role,stage);print('MQTRACE '+json.dumps(row,separators=(',',':')),flush=True)
    # CopyWrite confirmations after return (not chronological before the sink).
    for role in ('client','server'):
        a=values(role,'CopyWrite');print('MQCOPYCONFIRM '+json.dumps(dict(direction=direction,role=role,unique_packets=sum(x!=0 for x in a))),flush=True)
    with (OUT/f'{direction}-summary.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    (OUT/f'{direction}-summary.json').write_text(json.dumps(rows,indent=2))
    # Keep exact timestamps per observation with fast compression, not the huge
    # unused zero-filled regions for every role. Stage map is in metadata.
    for role,mm in files.items():
        with gzip.open(OUT/f'{direction}-{role}.trace.gz','wb',compresslevel=1) as f:f.write(mm)
        mm.close()
        (OUT/f'{direction}-{role}.bin').unlink()
    if any(r['unique_packets']==0 for r in rows):raise RuntimeError('unobserved stage: do not infer loss across missing hook')

def main():
    for ns in (A,B,C):cmd('ip','netns','add',ns);namespaces.append(ns);ip(ns,'link','set','lo','up')
    ip(A,'link','add','veth0','type','veth','peer','name','veth1','netns',B);ip(B,'link','add','veth2','type','veth','peer','name','veth3','netns',C)
    for ns,dev,addr in [(A,'veth0','198.18.11.1/30'),(B,'veth1','198.18.11.2/30'),(B,'veth2','198.19.11.1/30'),(C,'veth3','198.19.11.2/30')]:ip(ns,'addr','add',addr,'dev',dev);ip(ns,'link','set',dev,'mtu','1500','up')
    ip(A,'route','add','default','via',SERVER);ip(C,'route','add','default','via','198.19.11.1')
    cert=OUT/'cert.pem';key=OUT/'key.pem';cmd('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-sha256','-nodes','-days','2','-subj','/CN=mirzaquic-test','-addext','subjectAltName=DNS:mirzaquic-test','-keyout',key,'-out',cert)
    u='11223344-5566-4788-99aa-bbccddeeff01';pw='mirza-local-test-only';tls={'enabled':True,'alpn':['h3'],'certificate_path':str(cert)}
    sc=config('server',{'log':{'level':'warn'},'inbounds':[{'type':'tuic','tag':'server','listen':SERVER,'listen_port':5443,'users':[{'name':'trace','uuid':u,'password':pw}],'congestion_control':'bbr','auth_timeout':'10s','zero_rtt_handshake':False,'tls':{**tls,'key_path':str(key)}}],'outbounds':[{'type':'direct','tag':'direct'}],'route':{'final':'direct'}})
    cc=config('client',{'log':{'level':'info'},'inbounds':[{'type':'tun','tag':'tun','interface_name':'mqa0','address':['172.30.0.1/30'],'mtu':1500,'auto_route':False,'auto_redirect':False,'dns_mode':'disabled'}],'outbounds':[{'type':'tuic','tag':'out','server':SERVER,'server_port':5443,'uuid':u,'password':pw,'congestion_control':'bbr','udp_relay_mode':'native','tls':{**tls,'server_name':'mirzaquic-test'}}],'dns':{'servers':[{'type':'udp','tag':'trace-dns','server':TARGET,'server_port':5353,'detour':'out'}],'final':'trace-dns'},'route':{'rules':[{'port':[53],'action':'hijack-dns'}],'final':'out'}})
    cmd(BIN,'check','-c',sc);cmd(BIN,'check','-c',cc)
    cpus=sorted(os.sched_getaffinity(0));assert len(cpus)>=2
    (OUT/'metadata.json').write_text(json.dumps(dict(stages=STAGES,capacity=CAP,payload_bytes=PAYLOAD,max_source_seconds=SECONDS,target_mbps=TARGET_MBPS or None,unpaced=not TARGET_MBPS,tx_mode=MODE,grant_overlap=OVERLAP,tun_quantum=TUN_QUANTUM,client_transport='MirzaQUIC',server_transport='MirzaQUIC',client_cpus=cpus[:2],server_cpus=cpus,format='little-endian uint32 microseconds from shared epoch plus one; zero missing; stage-major per role, seq starts zero',note='Linux isolated endpoint; UDP only, IPv4, fixed unfragmented payload; timestamps are first observation; rates use actual source window; cohort rate includes observed drain; NatAdmitted/TuicAdmitted are handoffs, not queue length; no instrumentation-free comparison; source shortfall visible; kernel link counters include headers and GSO; syscall success is not peer delivery'),indent=2))
    failed=[]
    for d,plan in [('up',UP),('down',DOWN)]:
        epoch=time.time_ns();ps=[]
        (OUT/f'{d}-epoch.json').write_text(json.dumps({'epoch_unix_ns':epoch}))
        try:
            server=launch(B,[BIN,'run','-c',sc],d,'server',epoch,{'GOMAXPROCS':str(min(4,len(cpus)))});ps.append(server)
            wait_for(server,lambda:':5443' in cmd('ss','-H','-lun',ns=B).stdout,'TUIC server')
            client=launch(A,['taskset','-c',','.join(map(str,cpus[:2])),BIN,'run','-c',cc],d,'client',epoch,{'GOMAXPROCS':'2','MQ_AUDIT':'0'});ps.append(client)
            wait_for(client,lambda:cmd('ip','-n',A,'link','show','mqa0',check=False).returncode==0,'TUN client');ip(A,'route','replace',TARGET+'/32','dev','mqa0')
            before=counters();endpoint=launch(C,[TRAFFIC,'endpoint',d,TARGET],d,'endpoint',epoch);ps.append(endpoint)
            wait_for(endpoint,lambda:'READY_LISTEN' in (OUT/f'{d}-endpoint.log').read_text(),'traffic endpoint')
            metrics_before=tun_metrics.snap(cmd,A,{'client':client,'server':server})
            app=launch(A,[TRAFFIC,'client',d,TARGET],d,'app',epoch);ps.append(app)
            sender,receiver=(app,endpoint) if d=='up' else (endpoint,app)
            if sender.wait(25)!=0:raise RuntimeError('traffic sender failed')
            metrics_sent=tun_metrics.snap(cmd,A,{'client':client,'server':server})
            if receiver.wait(25)!=0:raise RuntimeError('traffic receiver failed')
            metrics_after=tun_metrics.snap(cmd,A,{'client':client,'server':server})
            metrics=dict(cpu=tun_metrics.cpu_delta(metrics_before,metrics_sent),link=tun_metrics.link_delta(metrics_before,metrics_after),before=metrics_before,after_send=metrics_sent,after_drain=metrics_after)
            (OUT/f'{d}-tun-metrics.json').write_text(json.dumps(metrics,indent=2))
            print('MQTUN_LINUX '+json.dumps(dict(label=LABEL,direction=d,cpu=metrics['cpu'],link=metrics['link'])),flush=True)
            after=counters();(OUT/f'{d}-link-counters.json').write_text(json.dumps(dict(before=before,after=after),indent=2))
            (OUT/f'{d}-socket-counters.txt').write_text('\n'.join(f'{ns}:\n'+cmd('cat','/proc/net/snmp',ns=ns).stdout for ns in (A,B,C)))
            if 'MIRZAQUIC_PUREGO_SESSION=OK' not in (OUT/f'{d}-client.log').read_text():raise RuntimeError('MirzaQUIC client session not confirmed')
            server_log=(OUT/f'{d}-server.log').read_text()
            for marker in ('MIRZAQUIC_NATIVE_SERVER=OK','MIRZAQUIC_NATIVE_AUTH=OK'):
                if marker not in server_log:raise RuntimeError('Required native server proof missing: '+marker)
            print('MQNATIVE_BOTH_SIDES=OK direction='+d,flush=True)
            if d=='up':
                dns_server=launch(C,['python3',ROOT/'ci/trace-dns.py','server'],d,'dns-server',epoch);ps.append(dns_server)
                wait_for(dns_server,lambda:'READY_DNS' in (OUT/f'{d}-dns-server.log').read_text(),'DNS upstream')
                dns_client=launch(A,['python3',ROOT/'ci/trace-dns.py','client'],d,'dns-app',epoch);ps.append(dns_client)
                if dns_client.wait(20)!=0:raise RuntimeError('DNS phase failed; see DNS logs')
                for role in ('dns-app','dns-server'):print((OUT/f'{d}-{role}.log').read_text(),end='',flush=True)

        finally:
            for p in reversed(ps):stop(p)
        for role in ('app','endpoint'):print((OUT/f'{d}-{role}.log').read_text(),end='',flush=True)
        try:
            report(d,plan)
            for role,marker in [('client','source=nat'),('client','source=client-mirza'),('server','source=server-mirza')]:
                log=(OUT/f'{d}-{role}.log').read_text()
                if 'MQDIRECT '+marker+' attached=1' not in log:raise RuntimeError('required direct path did not attach: '+role+' '+marker)
            if RING:
                sender='client' if d=='up' else 'server'
                lines=[line for line in (OUT/f'{d}-{sender}.log').read_text().splitlines() if line.startswith('MQTXRING ')]
                if not lines:raise RuntimeError('required TX ring was not used: '+sender)
                if UNIFIED:
                    if not any('adaptive=true' in line and int(line.split('grant_updates=')[1].split()[0])>0 for line in lines):raise RuntimeError('native grant not published')
                    if d=='down' and 'MQGRANT_READ attached=1' not in (OUT/f'{d}-server.log').read_text():raise RuntimeError('server reader did not use native grant')
                if ALL_GRANTS:
                    active=[line for line in lines if 'controller_groups=true' in line and int(line.split('max_logical_group=')[1].split()[0])>0]
                    if not active:raise RuntimeError('controller logical group was not used')
                for line in lines:print('MQTXRING_RESULT mode='+MODE+' direction='+d+' '+line,flush=True)
            print('MQDIRECT_COMPLETE mode='+MODE+' direction='+d,flush=True)
        except Exception as e:failed.append(str(e));print('TRACE ERROR '+str(e),flush=True)
    if failed:raise RuntimeError('; '.join(failed))
    print('MQTRACE_COMPLETE=1',flush=True)
try:main()
finally:
    for p in reversed(children):stop(p)
    for ns in reversed(namespaces):cmd('ip','netns','del',ns,check=False)

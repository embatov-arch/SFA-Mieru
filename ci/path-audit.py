#!/usr/bin/env python3
"""Isolated end-to-end A/B. Run as root only on the CI runner."""
import csv, json, os, pathlib, signal, subprocess as sp, time, sys, itertools, math
ROOT=pathlib.Path(__file__).resolve().parent.parent
OUT=ROOT/'path-audit'; OUT.mkdir(exist_ok=True)
BASE=ROOT/'dist/sing-box-baseline'; MIRZA=ROOT/'dist/sing-box-mirza'
A,B,C=(f'mq{os.getpid()}{x}' for x in 'abc')
TARGET='198.19.11.2'; SERVER='198.18.11.2'; PORT=15555; LOCAL=15556
HZ=os.sysconf('SC_CLK_TCK'); CPUS=sorted(os.sched_getaffinity(0)); PROCS=[n for n in (1,2,4) if n<=len(CPUS)]
RATES=(100,300,500,700,1000); SECONDS=4
children=[]; namespaces=[]; failures=[]
def cmd(*args, ns=None, check=True):
    a=['ip','netns','exec',ns] if ns else []
    return sp.run(a+list(map(str,args)),check=check, text=True,stdout=sp.PIPE,stderr=sp.PIPE)
def ip(ns,*args): return cmd('ip','-n',ns,*args)
def launch(ns,args,name,env=None):
    with open(OUT/(name+'.log'),'w') as f:
        p=sp.Popen(['ip','netns','exec',ns]+list(map(str,args)),stdout=f,stderr=sp.STDOUT,env={**os.environ,**(env or {})})
    children.append(p);return p
def stop(p):
    if p is None:return
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:p.wait(5)
        except sp.TimeoutExpired:p.kill();p.wait()
def wait_port(ns,p,port):
    for _ in range(100):
        if p.poll() is not None:raise RuntimeError(f'process {p.pid} exited {p.returncode}')
        if f':{port}' in cmd('ss','-H','-ltnu',ns=ns).stdout:return
        time.sleep(.1)
    raise RuntimeError(f'port {port} not ready')
def config(name,data):
    p=OUT/(name+'.json');p.write_text(json.dumps(data,indent=2));return p
def proc(p):
    if p is None:return dict(cpu=0,rss=0,hwm=0,threads=0)
    s=pathlib.Path(f'/proc/{p.pid}/stat').read_text().rsplit(')',1)[1].split()
    v={x.split(':',1)[0]:x.split(':',1)[1].strip() for x in pathlib.Path(f'/proc/{p.pid}/status').read_text().splitlines() if ':' in x}
    return dict(cpu=(int(s[11])+int(s[12]))/HZ,rss=int(v.get('VmRSS','0').split()[0]),hwm=int(v.get('VmHWM','0').split()[0]),threads=int(v['Threads']))
def reset_hwm(p):
    if p:
        try:pathlib.Path(f'/proc/{p.pid}/clear_refs').write_text('5\n')
        except OSError:pass
def links(ns,names):
    result={}
    for name in names:
        r=ip(ns,'-j','-s','link','show','dev',name)
        s=json.loads(r.stdout)[0]['stats64']
        for d in ('rx','tx'):
            for k in ('bytes','packets','errors','dropped'):
                result[f'{ns[-1]}_{name}_{d}_{k}']=s[d].get(k,0)
    return result
def interfaces(tun):
    return {**links(A,['veth0']+(['mqa0'] if tun else [])),**links(B,['veth1','veth2']),**links(C,['veth3'])}
def write_row(f,w,row):
    w.writerow(row);f.flush();print('MQPATH '+json.dumps(row,separators=(',',':')),flush=True)
def get_rate(d,k):
    x=d.get(k,{})
    return x if isinstance(x,dict) else {}
def perf_row(path,n,proto,reverse,rate,client,server,endpoint,iperfsrv,tun,profile=False):
    tag=f'{path}-p{n}-{proto}-{reverse}-{rate}'+('-profile' if profile else '')
    time.sleep(.15)
    before=interfaces(tun);reset_hwm(client);reset_hwm(server)
    cb,sb,eb=proc(client),proc(server),proc(iperfsrv)
    a=['iperf3','-c',endpoint,'-p',str(LOCAL if path.endswith('local') else PORT),'-J','-t',str(SECONDS),'-b',f'{rate}M','-P','1','-i','0','--connect-timeout','5000']
    if proto=='udp':a+=['-u','-l','1100','--pacing-timer','1000']
    if reverse=='down':a+=['-R']
    # No profiler in regular measurement. Separate profiles use same workload.
    prof=None
    if profile and client:
        prof=sp.Popen(['ip','netns','exec',A,'curl','-fsS','--max-time','12','http://127.0.0.1:6060/debug/pprof/profile?seconds=4','-o',str(OUT/(tag+'.cpu.pprof'))],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    start=time.monotonic()
    try:r=sp.run(['ip','netns','exec',A]+a,text=True,stdout=sp.PIPE,stderr=sp.PIPE,timeout=22)
    except sp.TimeoutExpired as e:r=sp.CompletedProcess(a,124, e.stdout.decode(errors='replace') if isinstance(e.stdout,bytes) else (e.stdout or ''),'timeout')
    elapsed=time.monotonic()-start
    ca,sa,ea=proc(client),proc(server),proc(iperfsrv);after=interfaces(tun)
    (OUT/(tag+'.iperf.json')).write_text(r.stdout);(OUT/(tag+'.stderr')).write_text(r.stderr)
    if prof:
        try:prof.wait(12)
        except sp.TimeoutExpired:stop(prof)
        cmd('curl','-fsS','--max-time','5','http://127.0.0.1:6060/debug/pprof/allocs','-o',OUT/(tag+'.allocs.pprof'),ns=A,check=False)
        cmd('curl','-fsS','--max-time','5','http://127.0.0.1:6060/debug/pprof/goroutine','-o',OUT/(tag+'.goroutines.pprof'),ns=A,check=False)
    err='';sent=received={};loss=None;retrans=None;seconds=0
    try:
        d=json.loads(r.stdout);end=d.get('end',{});err=d.get('error','')
        sent=get_rate(end,'sum_sent');received=get_rate(end,'sum_received')
        if proto=='udp' and not received:
            # Some iperf versions report UDP receiver summary in sum.
            summary=get_rate(end,'sum')
            if 'lost_packets' in summary:received=summary
        if not sent or not received or 'bits_per_second' not in received or 'bytes' not in received:err=err or 'missing separate sender/receiver summary'
        if proto=='udp':loss=received.get('lost_percent')
        else:retrans=sent.get('retransmits')
        seconds=received.get('seconds',0)
    except (ValueError,TypeError) as e:err=str(e)
    if r.returncode:err=err or f'iperf exit {r.returncode}'
    delivered=received.get('bytes',0);mbps=received.get('bits_per_second',0)/1e6
    cpu=ca['cpu']-cb['cpu'];scpu=sa['cpu']-sb['cpu']
    row=dict(path=path,procs=n,protocol=proto,direction=reverse,target_mbps=rate,profile=int(profile),status='error' if err else 'ok',error=err,sender_mbps=sent.get('bits_per_second',0)/1e6,receiver_mbps=mbps,received_bytes=delivered,receiver_seconds=seconds,wall_s=round(elapsed,4),udp_loss_pct=loss,tcp_retransmits=retrans,client_cpu_s=round(cpu,4),server_cpu_s=round(scpu,4),endpoint_cpu_s=round(ea['cpu']-eb['cpu'],4),client_cpu_s_GiB=round(cpu*2**30/delivered,4) if delivered else None,server_cpu_s_GiB=round(scpu*2**30/delivered,4) if delivered else None,client_rss_KiB=ca['rss'],client_peak_KiB=ca['hwm'],client_threads=ca['threads'],server_rss_KiB=sa['rss'],iperf_cpu=d.get('end',{}).get('cpu_utilization_percent',{}) if 'd' in locals() else {})
    row['sender_shortfall_pct']=round(100*max(0,rate-row['sender_mbps'])/rate,4) if not err else None
    row.update({k:after.get(k,0)-v for k,v in before.items()});return row

def main():
    # The target lives in a separate namespace, not on the QUIC server.
    for ns in (A,B,C):cmd('ip','netns','add',ns);namespaces.append(ns);ip(ns,'link','set','lo','up')
    ip(A,'link','add','veth0','type','veth','peer','name','veth1','netns',B)
    ip(B,'link','add','veth2','type','veth','peer','name','veth3','netns',C)
    for ns,dev,addr in [(A,'veth0','198.18.11.1/30'),(B,'veth1','198.18.11.2/30'),(B,'veth2','198.19.11.1/30'),(C,'veth3','198.19.11.2/30')]:
        ip(ns,'addr','add',addr,'dev',dev);ip(ns,'link','set',dev,'mtu','1500','up')
    ip(A,'route','add','default','via',SERVER);ip(C,'route','add','default','via','198.19.11.1')
    cmd('sysctl','-qw','net.ipv4.ip_forward=1',ns=B)
    ip(A,'rule','add','fwmark','77','lookup','77');ip(A,'route','add','default','via',SERVER,'dev','veth0','table','77')
    cert=OUT/'cert.pem';key=OUT/'key.pem'
    cmd('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-sha256','-nodes','-days','2','-subj','/CN=mirzaquic-test','-addext','subjectAltName=DNS:mirzaquic-test','-keyout',key,'-out',cert)
    user='11223344-5566-4788-99aa-bbccddeeff01';pw='mirza-local-test-only'
    servercfg=config('server',{'log':{'level':'warn'},'inbounds':[{'type':'tuic','tag':'server','listen':SERVER,'listen_port':5443,'users':[{'name':'audit','uuid':user,'password':pw}],'congestion_control':'bbr','auth_timeout':'10s','zero_rtt_handshake':False,'tls':{'enabled':True,'alpn':['h3'],'certificate_path':str(cert),'key_path':str(key)}}],'outbounds':[{'type':'direct','tag':'direct'}],'route':{'final':'direct'}})
    cmd(BASE,'check','-c',servercfg)
    endpoint=launch(C,['iperf3','-s','-B',TARGET,'-p',PORT],'endpoint');wait_port(C,endpoint,PORT)
    server=launch(B,[BASE,'run','-c',servercfg],'server',{'GOMAXPROCS':str(min(4,len(CPUS)))});wait_port(B,server,5443)
    paths=['wire','direct-local','direct-tun','original-local','mirza-local','original-tun','mirza-tun','system-direct-tun','gvisor-direct-tun']
    meta={'cpus':CPUS,'gomaxprocs':PROCS,'rates':RATES,'seconds':SECONDS,'paths':paths,'repetitions':1,'iperf':cmd('iperf3','--version').stdout,'kernel':os.uname().release,'clock_ticks':HZ,'note':'Shared runner, client affinity only; one repetition exploratory; system/gvisor direct controls at 1000 only; profile allocs cumulative; instrumentation counters aggregate per path; wire control repeats but no client affinity;  local inbound is not SOCKS; Linux not Android; no WAN impairment; bbr vs bbr2, defaults; wire counts include IP/link headers and control traffic.'}
    (OUT/'metadata.json').write_text(json.dumps(meta,indent=2));print('MQAUDIT '+json.dumps(meta),flush=True)
    allrows=[]
    with open(OUT/'samples.jsonl','w') as raw:
        for n in PROCS:
            for path in paths if n%2 else paths[:3]+['mirza-local','original-local','mirza-tun','original-tun']+paths[7:]:
                tun=path.endswith('tun');iswire=path=='wire';isproxy=path.startswith(('original','mirza'));client=None
                ip(A,'route','replace',TARGET+'/32','via',SERVER,'dev','veth0')
                try:
                    if not iswire:
                        if tun:inb={'type':'tun','tag':'tun','interface_name':'mqa0','address':['172.30.0.1/30'],'mtu':1500,'auto_route':False,'auto_redirect':False,'dns_mode':'disabled','stack':'system' if path.startswith('system-') else 'gvisor' if path.startswith('gvisor-') else 'go'}
                        else:inb={'type':'direct','tag':'local','listen':'127.0.0.1','listen_port':LOCAL,'override_address':TARGET,'override_port':PORT}
                        ob={'type':'tuic','tag':'out','server':SERVER,'server_port':5443,'uuid':user,'password':pw,'congestion_control':'bbr','udp_relay_mode':'native','tls':{'enabled':True,'server_name':'mirzaquic-test','alpn':['h3'],'certificate_path':str(cert)}} if isproxy else {'type':'direct','tag':'out','routing_mark':77}
                        cfg=config(f'{path}-p{n}',{'log':{'level':'warn'},'inbounds':[inb],'outbounds':[ob],'route':{'final':'out'},'experimental':{'debug':{'listen':'127.0.0.1:6060'}}})
                        binary=MIRZA if path.startswith('mirza') else BASE
                        cmd(binary,'check','-c',cfg)
                        client=launch(A,['taskset','-c',','.join(map(str,CPUS[:n])),binary,'run','-c',cfg],f'{path}-p{n}',{'GOMAXPROCS':str(n),'MQ_AUDIT':'1'})
                        wait_port(A,client,6060)
                        if tun:
                            for _ in range(100):
                                if cmd('ip','-n',A,'link','show','mqa0',check=False).returncode==0:break
                                if client.poll() is not None:raise RuntimeError('client exited')
                                time.sleep(.1)
                            ip(A,'route','replace',TARGET+'/32','dev','mqa0')
                    for proto,reverse,rate in itertools.product(('tcp','udp'),('up','down'),(1000,) if path.startswith(('system-','gvisor-')) else RATES):
                        row=perf_row(path,n,proto,reverse,rate,client,server if isproxy else None,'127.0.0.1' if path.endswith('local') else TARGET,endpoint,tun)
                        allrows.append(row);raw.write(json.dumps(row)+'\n');raw.flush();print('MQPATH '+json.dumps(row,separators=(',',':')),flush=True)
                        if row['status']!='ok':failures.append((path,n,proto,reverse,rate,row['error']))
                    if client and isproxy and n==2:
                        for proto,reverse in itertools.product(('tcp','udp'),('up','down')):
                            row=perf_row(path,n,proto,reverse,500,client,server,'127.0.0.1' if path.endswith('local') else TARGET,endpoint,tun,True)
                            allrows.append(row);raw.write(json.dumps(row)+'\n');raw.flush()
                            if row['status']!='ok':failures.append((path,n,proto,reverse,500,row['error']))
                finally:stop(client)
    keys=list(dict.fromkeys(k for row in allrows for k in row))
    with open(OUT/'samples.csv','w') as f:
        w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows(allrows)
    (OUT/'failures.json').write_text(json.dumps(failures,indent=2));print(f'MQAUDIT samples={len(allrows)} errors={len(failures)}',flush=True)
    if failures:raise SystemExit(1)
try:main()
finally:
    for p in reversed(children):stop(p)
    for ns in reversed(namespaces):cmd('ip','netns','del',ns,check=False)

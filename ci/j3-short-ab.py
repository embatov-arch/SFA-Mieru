import os,json,time,uuid,subprocess as s
from pathlib import Path

cpus=sorted(os.sched_getaffinity(0))[:2]
assert len(cpus)==2
os.sched_setaffinity(0,cpus)

d=Path("dist/ab").resolve()
sb=str(Path("dist/sing-box-j3").resolve())
hz=os.sysconf("SC_CLK_TCK")
failures=0

def run(*a):
    p=s.run(a,capture_output=True,text=True)
    if p.returncode:
        raise RuntimeError(f"{' '.join(a)}: {p.stderr} {p.stdout}")
    return p.stdout

def ticks(p):
    t=Path(f"/proc/{p.pid}/stat").read_text()
    a=t[t.rfind(")")+2:].split()
    return int(a[11])+int(a[12])

def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=2)
        except s.TimeoutExpired:
            p.kill()
            p.wait()

run("openssl","req","-x509","-newkey","rsa:2048",
    "-nodes","-days","1","-subj","/CN=localhost",
    "-addext","subjectAltName=DNS:localhost",
    "-addext","basicConstraints=critical,CA:TRUE",
    "-keyout",str(d/"key.pem"),
    "-out",str(d/"cert.pem"))

uid=str(uuid.uuid4())
pw=uuid.uuid4().hex
import base64
sskey=base64.b64encode(os.urandom(16)).decode()

print("CPUS:",cpus)
print(run(sb,"version"))
print("PROTO APP RX_Mbps CLIENT_CPU SERVER_CPU PROXY_CPU IPERF_CPU Mbps/core LOSS")

for proto,traffic in (
    ("shadowsocks","tcp"),
    ("tuic","tcp"),
    ("shadowsocks","udp"),
    ("tuic","udp")
):
    case=proto+"-"+traffic
    print("CASE:",case,flush=True)
    c="j3-client"
    n="j3-server"
    procs=[]
    spaces=[]
    logs=[]

    def start(ns,name,*a):
        f=d/f"{case}-{name}.log"
        logs.append(f)
        with f.open("w") as out:
            p=s.Popen(["ip","netns","exec",ns,*a],
                      stdout=out,stderr=s.STDOUT)
        procs.append(p)
        return p

    try:
        if proto=="shadowsocks":
            method="2022-blake3-aes-128-gcm"

            out={
                "type":"shadowsocks",
                "tag":"proxy",
                "server":"192.0.2.2",
                "server_port":18443,
                "method":method,
                "password":sskey
            }

            ib={
                "type":"shadowsocks",
                "listen":"192.0.2.2",
                "listen_port":18443,
                "method":method,
                "password":sskey
            }

        else:
            user={"uuid":uid}
            st={"enabled":True,
                "certificate_path":str(d/"cert.pem"),
                "key_path":str(d/"key.pem")}

            ct={"enabled":True,"server_name":"localhost",
                "certificate_path":str(d/"cert.pem")}

            out={"type":proto,"tag":"proxy",
                 "server":"192.0.2.2","server_port":18443,
                 "uuid":uid,"tls":ct}

            ib={"type":proto,"listen":"192.0.2.2",
                "listen_port":18443,"users":[user],"tls":st}

            if proto=="tuic":
                st["alpn"]=["h3"]
                ct["alpn"]=["h3"]
                user["password"]=pw
                out.update(password=pw,udp_relay_mode="native",
                           congestion_control="bbr")
                ib["congestion_control"]="bbr"
            else:
                out["packet_encoding"]="xudp"

        sc={"log":{"level":"info"},"inbounds":[ib],
            "outbounds":[{"type":"direct","tag":"exit"}],
            "route":{"final":"exit"}}

        cc={"log":{"level":"info"},
            "inbounds":[{
                "type":"tun","interface_name":"mqtun0",
                "address":["172.19.0.1/30"],
                "mtu":1500,"stack":"system",
                "auto_route":True,
                "route_address":["198.19.0.2/32"]}],
            "outbounds":[out],
            "route":{"final":"proxy"}}

        sf=d/f"{case}-server.json"
        cf=d/f"{case}-client.json"
        sf.write_text(json.dumps(sc))
        cf.write_text(json.dumps(cc))

        run(sb,"check","-c",str(sf))
        run(sb,"check","-c",str(cf))

        for ns in (c,n):
            run("ip","netns","add",ns)
            spaces.append(ns)
            run("ip","-n",ns,"link","set","lo","up")

        run("ip","-n",c,"link","add","vc",
            "type","veth","peer","name","vs","netns",n)

        for ns,dev,addr,gw in (
            (c,"vc","192.0.2.1/24","192.0.2.2"),
            (n,"vs","192.0.2.2/24","192.0.2.1")):

            run("ip","-n",ns,"addr","add",addr,"dev",dev)
            run("ip","-n",ns,"link","set",dev,"mtu","1500","up")
            run("ip","-n",ns,"route","add","default","via",gw)

        run("ip","-n",n,"addr","add",
            "198.19.0.2/32","dev","lo")

        # Resolve neighbours before starting sing-box.
        cm=json.loads(run("ip","-n",c,"-j","link","show","dev","vc"))[0]["address"]
        sm=json.loads(run("ip","-n",n,"-j","link","show","dev","vs"))[0]["address"]

        run("ip","-n",c,"neigh","replace","192.0.2.2",
            "lladdr",sm,"nud","permanent","dev","vc")

        run("ip","-n",n,"neigh","replace","192.0.2.1",
            "lladdr",cm,"nud","permanent","dev","vs")

        print("ARP_PRECONFIGURED=OK",flush=True)

        server=start(n,"server",sb,"run","-c",str(sf))
        client=start(c,"client",sb,"run","-c",str(cf))

        for _ in range(50):
            assert client.poll() is None
            assert server.poll() is None
            r=s.run(["ip","-n",c,"route","get","198.19.0.2"],
                    capture_output=True,text=True)
            if "dev mqtun0" in r.stdout:
                break
            time.sleep(.1)
        else:
            raise RuntimeError("TUN route missing")

        time.sleep(1.5)
        for mode in (traffic,):
            p=start(n,mode,"iperf3","-s","-1","-J",
                    "-B","198.19.0.2")
            try:
                for _ in range(30):
                    assert p.poll() is None
                    if run("ip","netns","exec",n,
                           "ss","-Hltn","sport = :5201").strip():
                        break
                    time.sleep(.05)
                else:
                    raise RuntimeError("iperf not ready")

                cmd=["ip","netns","exec",c,"iperf3",
                     "-c","198.19.0.2","-t","3","-J",
                     "--connect-timeout","2000"]

                if mode=="udp":
                    cmd+=["-u","-b","1G","-l","1200"]

                a,b=ticks(client),ticks(server)
                t=time.monotonic()

                r=s.run(cmd,capture_output=True,
                        text=True,timeout=12)

                elapsed=time.monotonic()-t
                x,y=ticks(client),ticks(server)

                (d/f"{case}-{mode}-result.json").write_text(r.stdout)

                j=json.loads(r.stdout)
                if r.returncode or "error" in j:
                    raise RuntimeError(j.get("error",r.stderr))

                e=j["end"]
                rx=e.get("sum_received")

                if rx is None:
                    p.wait(timeout=3)
                    sj=json.loads((d/f"{case}-{mode}.log").read_text())
                    rx=sj["end"]["sum"]

                speed=rx["bits_per_second"]/1e6
                cp=(x-a)/hz/elapsed*100
                sp=(y-b)/hz/elapsed*100
                total=cp+sp

                ic=e.get("cpu_utilization_percent",{})
                app=ic.get("host_total",0)+ic.get("remote_total",0)

                print(f"{proto.upper()} {mode.upper()} "
                      f"{speed:.1f} {cp:.1f}% {sp:.1f}% "
                      f"{total:.1f}% {app:.1f}% "
                      f"{speed/max(total/100,.001):.1f} "
                      f"{rx.get('lost_percent','N/A')}")

            except Exception as ex:
                failures+=1
                print(proto,mode,"ERROR:",ex)
            finally:
                stop(p)

    except Exception as ex:
        failures+=1
        print(proto,"FAILED:",ex)

    finally:
        for p in reversed(procs):
            stop(p)
        for ns in reversed(spaces):
            s.run(["ip","netns","del",ns],capture_output=True)

        for f in logs:
            if f.exists():
                for line in f.read_text(errors="replace").splitlines()[-20:]:
                    if any(x in line for x in ("ERROR","FATAL","network:")):
                        print(f.name,line)

(d/"key.pem").unlink(missing_ok=True)
print("FAILED TESTS:",failures)
raise SystemExit(bool(failures))

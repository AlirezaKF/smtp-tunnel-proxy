#!/usr/bin/env python3
"""Separate real access/exit processes, SOCKS5 + TLS over IPv6 loopback.

The relay imposes shared bandwidth and pipelined delay. Optional ordered
pauses approximate transfer stalls, NOT packet loss (relay terminates TCP).
"""
import argparse, asyncio, hashlib, json, math, random, re, socket, statistics, struct, subprocess, sys, tempfile, time
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--access-repo',required=True);p.add_argument('--exit-repo',required=True)
p.add_argument('--sessions',type=int,default=4);p.add_argument('--idle',type=int,default=42)
p.add_argument('--delay-ms',type=float,default=95);p.add_argument('--down-mbps',type=float,default=40);p.add_argument('--up-mbps',type=float,default=10)
p.add_argument('--stall-ms',type=float,default=0);p.add_argument('--seed',type=int,default=42)
p.add_argument('--use-defaults',action='store_true');p.add_argument('--stress',action='store_true');p.add_argument('--fast',action='store_true');p.add_argument('--legacy',action='store_true');p.add_argument('--no-fair',action='store_true');p.add_argument('--no-load-aware',action='store_true',default=True);p.add_argument('--load-aware',dest='no_load_aware',action='store_false');p.add_argument('--lowat',type=int,default=262144)
p.add_argument('--bulk-bytes',type=int,default=4_000_000);p.add_argument('--single-bytes',type=int,default=20_000_000)
a=p.parse_args();DATA=bytes(range(256))*((max(a.single_bytes,a.bulk_bytes,4_000_000)+255)//256)
def emit(**d):print(json.dumps(d,sort_keys=True),flush=True)
def free_port(host):
    with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET,socket.SOCK_STREAM) as s:s.bind((host,0));return s.getsockname()[1]
async def close(w):
    w.close()
    try:await asyncio.wait_for(w.wait_closed(),2)
    except (OSError,asyncio.TimeoutError):pass
def digest(d):return hashlib.sha256(d).digest()
def summary(values):
    v=sorted(values);return {'count':len(v),'median_ms':round(statistics.median(v)*1000,1),'p95_ms':round(v[math.ceil(.95*len(v))-1]*1000,1),'max_ms':round(max(v)*1000,1)}
def hwm(pid):
    try:return int(re.search(r'^VmHWM:\s+(\d+)',Path(f'/proc/{pid}/status').read_text(),re.M).group(1))
    except (OSError,AttributeError):return None
async def main():
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);cert=tmp/'cert.pem';key=tmp/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        target_tasks=set();relay_tasks=set();idle_writers=[];processes=[];logs=[];servers=[];bottleneck=[0.0,0.0];relay_seq=0
        async def target(r,w):
            me=asyncio.current_task();target_tasks.add(me)
            try:
                kind,n=struct.unpack('!cI',await r.readexactly(5))
                if kind==b'I':await r.read();return
                if kind==b'E':
                    payload=await r.readexactly(n);w.write(payload);await w.drain();return
                if kind==b'U':
                    payload=await r.readexactly(n);assert digest(payload)==digest(DATA[:n]);w.write(digest(payload));await w.drain();return
                assert kind==b'D'
                for i in range(0,n,65535):w.write(DATA[i:min(i+65535,n)]);await w.drain()
            except (OSError,asyncio.IncompleteReadError):pass
            finally:await close(w);target_tasks.discard(me)
        async def listen(cb,host):
            s=await asyncio.start_server(cb,host,0);servers.append(s);return s.sockets[0].getsockname()[1]
        target_port=await listen(target,'127.0.0.1');access_port=free_port('::1');socks_port=free_port('127.0.0.1')
        async def relay(r,w):
            nonlocal relay_seq
            relay_seq+=1;seq=relay_seq;me=asyncio.current_task();relay_tasks.add(me);w2=None;kids=[]
            try:
                r2,w2=await asyncio.open_connection('::1',access_port)
                async def pipe(x,y,direction):
                    q=asyncio.Queue(32);rng=random.Random(a.seed+seq*100+direction);delay=a.delay_ms/1000
                    async def fill():
                        while True:
                            d=await x.read(16384);await q.put((time.monotonic()+delay,d))
                            if not d:return
                    async def deliver():
                        total=0;next_stall=rng.randint(900000,1600000);rate=(a.down_mbps if direction==0 else a.up_mbps)*1e6/8
                        while True:
                            at,d=await q.get();await asyncio.sleep(max(0,at-time.monotonic()))
                            if not d:
                                if y.can_write_eof():y.write_eof()
                                return
                            if a.stall_ms and total>=next_stall:
                                await asyncio.sleep(a.stall_ms/1000);next_stall=total+rng.randint(900000,1600000)
                            if rate:
                                bottleneck[direction]=max(bottleneck[direction],time.monotonic())+len(d)/rate;await asyncio.sleep(max(0,bottleneck[direction]-time.monotonic()))
                            y.write(d);await y.drain();total+=len(d)
                    tasks=[asyncio.create_task(fill()),asyncio.create_task(deliver())]
                    try:await asyncio.gather(*tasks)
                    finally:
                        for t in tasks:t.cancel()
                        await asyncio.gather(*tasks,return_exceptions=True)
                kids=[asyncio.create_task(pipe(r,w2,0)),asyncio.create_task(pipe(r2,w,1))];await asyncio.gather(*kids)
            except (OSError,asyncio.IncompleteReadError):pass
            finally:
                for t in kids:t.cancel()
                await asyncio.gather(*kids,return_exceptions=True);await close(w)
                if w2:await close(w2)
                relay_tasks.discard(me)
        relay_port=await listen(relay,'::1')
        common={'tunnel':{'connections':a.sessions,'adaptive_connections':False,'keepalive_interval':90,'keepalive_timeout':240},'metrics':{'enabled':True,'log_interval':1,'verbose':False},'transport':{'reverse_flow_control':not a.legacy,'reverse_fair_scheduling':not a.no_fair,'reverse_load_aware_selection':not a.no_load_aware,'reverse_notsent_lowat':a.lowat},'logging':{'log_destinations':False,'log_session_events':True,'log_metrics':True}}
        if a.use_defaults:
            common['transport']={'reverse_flow_control':not a.legacy}
        access={**common,'client':{'mode':'reverse-listen','socks_host':'127.0.0.1','socks_port':socks_port,'reverse':{'listen_host':'::1','listen_port':access_port,'auth_username':'test','auth_secret':'test-secret','allowed_dialer_ips':['::1'],'tls':{'cert_mode':'existing','domain':'localhost','cert_file':str(cert),'key_file':str(key),'auto_renew':False}}}}
        exit={**common,'server':{'mode':'reverse-dial','reverse':{'access_host':'::1','access_port':relay_port,'tls_server_name':'localhost','auth_username':'test','auth_secret':'test-secret','tls':{'verify_mode':'private-ca','ca_cert':str(cert)}}}}
        async def spawn(repo,role,conf):
            cfg=tmp/(role+'.json');cfg.write_text(json.dumps(conf));log=tmp/(role+'.log');fd=log.open('wb');logs.append(fd);proc=await asyncio.create_subprocess_exec(sys.executable,str(Path(repo).resolve()/(role+'.py')),'-c',str(cfg),stdout=fd,stderr=fd);processes.append(proc);return log
        async def wait_log(log,pattern,count):
            for _ in range(600):
                if log.exists() and len(re.findall(pattern,log.read_text(errors='replace')))>=count:return
                if any(proc.returncode is not None for proc in processes):raise RuntimeError('Peer exited: '+log.read_text(errors='replace')[-4000:])
                await asyncio.sleep(.05)
            raise TimeoutError('readiness '+log.read_text(errors='replace')[-4000:])
        async def socks():
            r,w=await asyncio.open_connection('127.0.0.1',socks_port)
            try:
                w.write(b'\x05\x01\x00');await w.drain();assert await r.readexactly(2)==b'\x05\x00';w.write(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+target_port.to_bytes(2,'big'));await w.drain();reply=await asyncio.wait_for(r.readexactly(10),35);assert reply[1]==0,reply;return r,w
            except BaseException:await close(w);raise
        async def transfer(n,kind=b'D',delay=0):
            if delay:await asyncio.sleep(delay)
            start=time.monotonic();r,w=await socks();connected=time.monotonic()
            try:
                w.write(struct.pack('!cI',kind,n));await w.drain()
                if kind==b'U':
                    for i in range(0,n,65535):w.write(DATA[i:min(i+65535,n)]);await w.drain()
                    got=await asyncio.wait_for(r.readexactly(32),60);assert got==digest(DATA[:n]);first=time.monotonic()
                else:
                    first_byte=await asyncio.wait_for(r.readexactly(1),60);first=time.monotonic();got=first_byte+await asyncio.wait_for(r.readexactly(n-1),60);assert digest(got)==digest(DATA[:n])
                assert await asyncio.wait_for(r.read(1),10)==b''
                end=time.monotonic();return {'seconds':end-start,'ttfb':first-start,'connect':connected-start,'Mbps':n*8/(end-start)/1e6,'bytes':n}
            finally:await close(w)
        async def idle():
            r,w=await socks();w.write(struct.pack('!cI',b'I',0));await w.drain();idle_writers.append(w)
        try:
            alog=await spawn(a.access_repo,'client',access);await wait_log(alog,'Reverse listener on',1);elog=await spawn(a.exit_repo,'server',exit);await wait_log(elog,r'Reverse dial session \d+ authenticated',a.sessions);await asyncio.sleep(.2)
            emit(case='setup',access=a.access_repo,exit=a.exit_repo,sessions=a.sessions,idle=a.idle,delay_ms=a.delay_ms,down_mbps=a.down_mbps,up_mbps=a.up_mbps,stall_ms=a.stall_ms,seed=a.seed,legacy=a.legacy,use_defaults=a.use_defaults,no_fair=a.no_fair,no_load_aware=a.no_load_aware,lowat=a.lowat,fc1=('flow=fc1' in elog.read_text()))
            if a.stress:
                # Open all 50 channels before sending any application data.
                peers=await asyncio.gather(*(socks() for _ in range(50)))
                await asyncio.sleep(1.2)
                assert re.search(r'active_channels=50(?: |$)',alog.read_text()), '50 simultaneous channels not observed'
                async def echo(i,r,w):
                    payload=struct.pack('!I',i)+DATA[:512000]+struct.pack('!I',i^0xffffffff)
                    try:
                        w.write(struct.pack('!cI',b'E',len(payload))+payload);await w.drain()
                        got=await asyncio.wait_for(r.readexactly(len(payload)),60)
                        assert digest(got)==digest(payload)
                        assert await asyncio.wait_for(r.read(1),10)==b''
                    finally:await close(w)
                start=time.monotonic();await asyncio.gather(*(echo(i,r,w) for i,(r,w) in enumerate(peers)))
                emit(case='stress_50_duplex',channels=50,bytes_each=512008,sha256='PASS',seconds=round(time.monotonic()-start,3),access_hwm_kib=hwm(processes[0].pid),exit_hwm_kib=hwm(processes[1].pid))
                return
            if a.fast:
                results=await asyncio.gather(*(transfer(300000) for _ in range(min(4,a.sessions*4))),transfer(1000000,b'U'));emit(case='mixed_version_hashes',count=len(results),sha256='PASS');return
            for n in (100000,1000000,a.single_bytes):
                vals=[await transfer(n) for _ in range(3 if n<2_000_000 else 1)]
                emit(case='single',bytes=n,median_mbps=round(statistics.median(v['Mbps'] for v in vals),3),ttfb=summary([v['ttfb'] for v in vals]),total=summary([v['seconds'] for v in vals]),sha256='PASS')
            await asyncio.gather(*(idle() for _ in range(a.idle)));await asyncio.sleep(.2)
            start=time.monotonic();bulk=[asyncio.create_task(transfer(a.bulk_bytes)) for _ in range(2)];probes=[asyncio.create_task(transfer(100000,delay=.35+i*.12)) for i in range(6)];upload=asyncio.create_task(transfer(1000000,b'U',delay=.35));all_results=await asyncio.gather(*bulk,*probes,upload);b=all_results[:2];q=all_results[2:8];u=all_results[-1]
            emit(case='mixed',idle=a.idle,bulk_count=2,probe_count=6,upload_count=1,probe_ttfb=summary([v['ttfb'] for v in q]),probe_total=summary([v['seconds'] for v in q]),bulk_mbps=round(a.bulk_bytes*2*8/max(v['seconds'] for v in b)/1e6,3),upload_mbps=round(u['Mbps'],3),total_seconds=round(time.monotonic()-start,3),access_hwm_kib=hwm(processes[0].pid),exit_hwm_kib=hwm(processes[1].pid),sha256='PASS')
            for name,log in [('access',alog),('exit',elog)]:
                content=log.read_text(errors='replace');errors=[x for x in content.splitlines() if ' - ERROR - ' in x or 'Traceback (most recent' in x];emit(case='log_audit',role=name,errors=len(errors),connect_failures=content.count('CONNECT failure'),peak_channels=max([int(x) for x in re.findall(r'active_channels=(\d+)',content)]+[0]),last_status=next((x for x in reversed(content.splitlines()) if 'Reverse status:' in x),''));assert not errors,errors[-5:]
        finally:
            for w in idle_writers:await close(w)
            for proc in processes:
                if proc.returncode is None:proc.terminate()
            for proc in processes:
                try:await asyncio.wait_for(proc.wait(),3)
                except asyncio.TimeoutError:proc.kill();await proc.wait()
            pending=list(relay_tasks|target_tasks)
            for task in pending:task.cancel()
            await asyncio.gather(*pending,return_exceptions=True)
            for s in servers:s.close();await s.wait_closed()
            for fd in logs:fd.close()
asyncio.run(main())

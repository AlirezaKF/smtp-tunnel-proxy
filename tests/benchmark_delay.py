"""Actual reverse SOCKS/TLS transfer with pipelined user-space delay (NOT packet loss)."""
import argparse, asyncio, hashlib, json, logging, subprocess, sys, tempfile, time, inspect, importlib.util
p=argparse.ArgumentParser();p.add_argument('--repo',required=True);p.add_argument('--delay-ms',type=float,default=90);p.add_argument('--bytes',type=int,default=4_000_000);p.add_argument('--rounds',type=int,default=1);p.add_argument('--cap-mbps',type=float,default=0);p.add_argument('--access-repo');p.add_argument('--exit-repo');a=p.parse_args();sys.path.insert(0,a.repo)
from common import ReverseListenConfig, ReverseListenTLSConfig, ReverseDialConfig, ReverseDialTLSConfig, MetricsConfig
from client import ReverseAccessListener, SOCKS5Server
from server import ReverseDialer
def load_old(path, kind):
    spec=importlib.util.spec_from_file_location('peer_'+kind, path+'/'+kind+'.py')
    mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod;spec.loader.exec_module(mod);return mod
if a.access_repo:
    m=load_old(a.access_repo,'client');ReverseAccessListener=m.ReverseAccessListener;SOCKS5Server=m.SOCKS5Server
if a.exit_repo:ReverseDialer=load_old(a.exit_repo,'server').ReverseDialer
logging.disable(logging.CRITICAL)
DATA=(bytes(range(256))*((a.bytes+255)//256))[:a.bytes]; DIGEST=hashlib.sha256(DATA).digest()
async def close(w):
    w.close()
    try:await asyncio.wait_for(w.wait_closed(),2)
    except Exception:pass
async def main():
    with tempfile.TemporaryDirectory() as tmp:
        cert=tmp+'/cert'; key=tmp+'/key'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',key,'-out',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        secret='local-test'; servers=[]; tasks=[]; relays=set(); delay=a.delay_ms/1000
        # Single shared egress bottleneck for all sessions (application bytes only).
        next_out=0.0
        async def listen(cb):
            s=await asyncio.start_server(cb,'127.0.0.1',0);servers.append(s);return s.sockets[0].getsockname()[1]
        async def target(r,w):
            try:
                await r.readexactly(4)
                for i in range(0,len(DATA),65535):w.write(DATA[i:i+65535]);await w.drain()
            finally:await close(w)
        target_port=await listen(target)
        access=ReverseAccessListener(ReverseListenConfig(listen_host='127.0.0.1',auth_username='test',auth_secret=secret,allowed_dialer_ips=['127.0.0.1'],tls=ReverseListenTLSConfig(domain='localhost',cert_file=cert,key_file=key)),'127.0.0.1',0)
        access_port=await listen(access.handle_dialer); socks_port=await listen(SOCKS5Server(access.session_pool).handle_client)
        async def relay(r,w):
            me=asyncio.current_task();relays.add(me);r2,w2=await asyncio.open_connection('127.0.0.1',access_port)
            async def pipe(x,y,egress=False):
                q=asyncio.Queue(64)
                async def fill():
                    while True:
                        d=await x.read(65536);await q.put((time.monotonic()+delay,d))
                        if not d:return
                async def drain():
                    nonlocal next_out
                    while True:
                        at,d=await q.get();await asyncio.sleep(max(0,at-time.monotonic()))
                        if not d:
                            if y.can_write_eof():y.write_eof()
                            return
                        if egress and a.cap_mbps:
                            next_out=max(next_out,time.monotonic())+len(d)*8/(a.cap_mbps*1e6)
                            await asyncio.sleep(max(0,next_out-time.monotonic()))
                        y.write(d);await y.drain()
                kids=[asyncio.create_task(fill()),asyncio.create_task(drain())]
                try:await asyncio.gather(*kids)
                finally:
                    for t in kids:t.cancel()
                    await asyncio.gather(*kids,return_exceptions=True)
            kids=[asyncio.create_task(pipe(r,w2,True)),asyncio.create_task(pipe(r2,w))]
            try:await asyncio.gather(*kids)
            finally:
                for t in kids:t.cancel()
                await asyncio.gather(*kids,return_exceptions=True);await close(w);await close(w2);relays.discard(me)
        relay_port=await listen(relay)
        dial=ReverseDialer(ReverseDialConfig(access_host='127.0.0.1',access_port=relay_port,tls_server_name='localhost',auth_username='test',auth_secret=secret,tls=ReverseDialTLSConfig(verify_mode='private-ca',ca_cert=cert)),**({"metrics_config":MetricsConfig(enabled=False)} if "metrics_config" in inspect.signature(ReverseDialer).parameters else {}))
        tasks.append(asyncio.create_task(dial.connect_once(1)))
        async def ready(n):
            for _ in range(1000):
                if len(access.session_pool.sessions)==n:return
                await asyncio.sleep(.02)
            raise RuntimeError('handshake failed')
        async def transfer():
            r,w=await asyncio.open_connection('127.0.0.1',socks_port)
            try:
                w.write(b'\x05\x01\x00');await w.drain();assert await r.readexactly(2)==b'\x05\x00'
                w.write(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+target_port.to_bytes(2,'big'));await w.drain();assert (await r.readexactly(10))[1]==0
                w.write(b'GET!');await w.drain();d=await asyncio.wait_for(r.readexactly(len(DATA)),20);assert hashlib.sha256(d).digest()==DIGEST;assert await asyncio.wait_for(r.read(1),5)==b''
            finally:await close(w)
        try:
            await ready(1);print(json.dumps({'repo':a.repo,'one_way_delay_ms':a.delay_ms,'cap_mbps':a.cap_mbps,'access_repo':a.access_repo,'exit_repo':a.exit_repo,'fc1':getattr(next(iter(access.session_pool.sessions.values())),'flow_control',False)}),flush=True)
            for n,flows in ((1,1),(1,4),(4,4)):
                if n==4:
                    tasks.extend(asyncio.create_task(dial.connect_once(i)) for i in (2,3,4));await ready(4)
                for run in range(a.rounds):
                    start=time.monotonic();await asyncio.gather(*(transfer() for _ in range(flows)));t=time.monotonic()-start
                    print(json.dumps({'sessions':n,'flows':flows,'round':run+1,'bytes':len(DATA)*flows,'seconds':round(t,4),'Mbps':round(len(DATA)*flows*8/t/1e6,3),'sha256':'PASS'}),flush=True)
        finally:
            for t in tasks:t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            for t in list(relays):t.cancel()
            await asyncio.gather(*list(relays),return_exceptions=True)
            for s in servers:s.close();await s.wait_closed()
asyncio.run(main())

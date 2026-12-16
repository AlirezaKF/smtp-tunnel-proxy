import asyncio
import unittest
from unittest.mock import AsyncMock, patch
from common import (FairFrameSender, ChannelFlow, FRAME_DATA, FRAME_CLOSE, FRAME_CONNECT,
                    FRAME_WINDOW_UPDATE, FRAME_KEEPALIVE, CONTROL_CHANNEL_ID, FAIR_DATA_QUANTUM,
                    PayloadPressure, TCPIntervalStats, build_transport_config, reverse_selection_key,
                    tune_reverse_socket, TransportConfig, ClientConfig, ReverseDialConfig)
from client import TunnelClient, ReverseSessionPool
from server import ReverseDialer
from test_reliability import FakeWriter

class SchedulerTests(unittest.IsolatedAsyncioTestCase):
    async def test_control_priority_order_and_bounded_burst(self):
        entered = asyncio.Event(); release = asyncio.Event(); seen = []
        async def write(kind,cid,payload):
            seen.append((kind,cid,payload))
            if len(seen)==1:
                entered.set(); await release.wait()
            return True
        s=FairFrameSender(write)
        first=asyncio.create_task(s.send(FRAME_DATA,1,b'first'))
        await entered.wait()
        # CLOSE must not jump over DATA for its own channel.
        specs=[(FRAME_DATA,1,b'second'),(FRAME_CLOSE,1,b''),(FRAME_DATA,2,b'other')]
        specs += [(FRAME_KEEPALIVE,CONTROL_CHANNEL_ID,b'') for _ in range(8)]
        tasks=[asyncio.create_task(s.send(*x)) for x in specs]
        await asyncio.sleep(0); release.set()
        self.assertTrue(all(await asyncio.gather(first,*tasks)))
        self.assertEqual(seen[1][0],FRAME_KEEPALIVE)
        self.assertEqual(seen[5],(FRAME_DATA,1,b'second'))
        self.assertLess(seen.index((FRAME_DATA,1,b'second')),seen.index((FRAME_CLOSE,1,b'')))
        self.assertIn((FRAME_DATA,2,b'other'),seen)
        await s.close()

    async def test_cancelled_queue_cannot_grow_while_writer_blocked(self):
        entered=asyncio.Event(); release=asyncio.Event()
        async def write(*args): entered.set();await release.wait();return True
        s=FairFrameSender(write)
        first=asyncio.create_task(s.send(FRAME_DATA,1,b'x'));await entered.wait()
        for i in range(300):
            task=asyncio.create_task(s.send(FRAME_DATA,2,b'x'*16384))
            await asyncio.sleep(0);task.cancel();await asyncio.gather(task,return_exceptions=True)
        self.assertEqual(s.queued_bytes,0);self.assertFalse(s.queues)
        await s.close();self.assertFalse(await first)

    async def test_disconnect_unblocks_all_admitted_and_waiting(self):
        entered=asyncio.Event(); release=asyncio.Event()
        async def write(*args):entered.set();await release.wait();return True
        s=FairFrameSender(write)
        tasks=[asyncio.create_task(s.send(FRAME_DATA,(i%16)+1,b'x'*16384)) for i in range(200)]
        await entered.wait();await asyncio.sleep(0)
        self.assertLessEqual(s.queued_bytes,128*(16384+5))
        await s.close()
        self.assertEqual(await asyncio.wait_for(asyncio.gather(*tasks),1),[False]*200)
        self.assertFalse(s.queues)

    async def test_failed_write_fails_pending_and_invalid_not_poisoning(self):
        entered=asyncio.Event();release=asyncio.Event()
        async def write(*args):entered.set();await release.wait();return False
        s=FairFrameSender(write)
        self.assertFalse(await s.send(FRAME_DATA,0,b'bad'))
        self.assertFalse(s.closed)
        a=asyncio.create_task(s.send(FRAME_DATA,1,b'x'));await entered.wait()
        b=asyncio.create_task(s.send(FRAME_DATA,2,b'y'));await asyncio.sleep(0);release.set()
        self.assertEqual(await asyncio.gather(a,b),[False,False]);self.assertTrue(s.closed)
        await s.close()

    async def test_fair_channel_chunks_order_and_abort_stops_next_quantum(self):
        seen=[];flow=None
        async def write(kind,cid,payload):
            seen.append(payload)
            if len(seen)==1:flow.abort()
            return True
        flow=ChannelFlow(1,write,AsyncMock(),fair=True)
        self.assertFalse(await flow.send(b'x'*(4*FAIR_DATA_QUANTUM)))
        self.assertEqual(seen,[b'x'*FAIR_DATA_QUANTUM])
        seen=[]
        write2=AsyncMock(return_value=True)
        flow=ChannelFlow(1,write2,AsyncMock(),fair=True)
        data=bytes(range(256))*513
        self.assertTrue(await flow.send(data))
        self.assertEqual(b''.join(x.args[2] for x in write2.await_args_list),data)
        self.assertLessEqual(max(len(x.args[2]) for x in write2.await_args_list),FAIR_DATA_QUANTUM)

    async def test_load_penalty_avoids_recent_bulk_then_decays(self):
        pool=ReverseSessionPool()
        for _ in range(2):
            t=TunnelClient(ClientConfig(),transport_config=TransportConfig(reverse_load_aware_selection=True));t.connected=True;t.flow_control=True;t.writer=FakeWriter();await pool.add_session(t)
        pool.sessions[1].payload_pressure.add(2*1024*1024)
        self.assertEqual((await pool.choose_session())[0],2)
        pool.sessions[1].payload_pressure.updated-=10
        self.assertEqual((await pool.choose_session())[0],1)
        pool.sessions[1].transport_config.reverse_load_aware_selection=False
        pool.sessions[1].payload_pressure.add(2*1024*1024)
        self.assertEqual((await pool.choose_session())[0],1)

    async def test_cancelled_connect_releases_pool_reservation(self):
        pool=ReverseSessionPool(); t=TunnelClient(ClientConfig());t.connected=True
        await pool.add_session(t)
        entered=asyncio.Event()
        async def wait(*a,**k):entered.set();await asyncio.sleep(60)
        t.open_channel=wait;t.cleanup_channel=AsyncMock()
        task=asyncio.create_task(pool.open_channel('localhost',80));await entered.wait();task.cancel()
        await asyncio.gather(task,return_exceptions=True)
        self.assertFalse(pool.channel_to_session);self.assertFalse(pool.opening_channels)
        self.assertEqual(pool.stats[1].active_channels,0);t.cleanup_channel.assert_awaited_once()

    async def test_connecting_count_includes_auth_and_cancellation(self):
        dial=ReverseDialer(ReverseDialConfig()); entered=asyncio.Event();writer=FakeWriter()
        async def handshake(*args):entered.set();await asyncio.sleep(60)
        dial._smtp_handshake=handshake
        with patch('server.asyncio.open_connection',AsyncMock(return_value=(None,writer))),patch('server.apply_socket_options'):
            task=asyncio.create_task(dial.connect_once(1));await entered.wait()
            self.assertEqual(dial.connecting_session_count(),1);task.cancel();await asyncio.gather(task,return_exceptions=True)
        self.assertEqual(dial.connecting_session_count(),0);self.assertTrue(writer.closed)

    def test_tcp_interval_counters_not_summed_across_samples(self):
        stats=TCPIntervalStats(); a=object();b=object();info={'bytes_sent':100,'bytes_retrans':10,'rtt_us':190000}
        with patch('common.tcp_diagnostics',side_effect=lambda _:dict(info)):
            self.assertIsNone(stats.update({1:a})['tcp_retrans_pct'])
            info.update(bytes_sent=300,bytes_retrans=30)
            result=stats.update({1:a,2:b});self.assertEqual(result['tcp_matched'],1);self.assertEqual(result['tcp_sent_delta'],200);self.assertEqual(result['tcp_retrans_pct'],10)
            info.update(bytes_sent=1,bytes_retrans=0)
            self.assertEqual(stats.update({1:a,2:b})['tcp_matched'],0)
            self.assertEqual(stats.update({3:object()})['tcp_matched'],0)

    def test_new_settings_and_legacy_defaults(self):
        c=build_transport_config({});self.assertTrue(c.reverse_fair_scheduling);self.assertFalse(c.reverse_load_aware_selection);self.assertEqual(c.reverse_tcp_congestion,'system')
        c=build_transport_config({'transport':{'reverse_fair_scheduling':False,'reverse_load_aware_selection':False,'reverse_notsent_lowat':0,'reverse_tcp_congestion':'reno'}})
        self.assertFalse(c.reverse_fair_scheduling);self.assertFalse(c.reverse_load_aware_selection);self.assertEqual(c.reverse_notsent_lowat,0)
        for bad in ('invalid name','x'*16,None):
            with self.assertRaises(ValueError):build_transport_config({'transport':{'reverse_tcp_congestion':bad}})

    async def test_per_socket_options_no_global_change(self):
        import socket
        if not hasattr(socket,'TCP_CONGESTION'):self.skipTest('platform does not expose TCP_CONGESTION')
        server=await asyncio.start_server(lambda r,w: w.close(),'127.0.0.1',0)
        try:
            r,w=await asyncio.open_connection('127.0.0.1',server.sockets[0].getsockname()[1])
            try:
                original=w.get_extra_info('socket').getsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,32)
                result=tune_reverse_socket(w,TransportConfig(reverse_tcp_congestion='reno',reverse_notsent_lowat=262144))
                self.assertEqual(result.get('congestion'),'reno')
                if hasattr(socket,'TCP_NOTSENT_LOWAT'):self.assertEqual(result.get('notsent_lowat'),262144)
                result=tune_reverse_socket(w,TransportConfig(reverse_tcp_congestion='system',reverse_notsent_lowat=0));self.assertEqual(result.get('congestion'),'reno')
            finally:w.close();await w.wait_closed()
        finally:server.close();await server.wait_closed()

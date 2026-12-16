import asyncio
import struct
import unittest
from unittest.mock import AsyncMock
from common import (ChannelFlow, FLOW_WINDOW, FLOW_UPDATE_THRESHOLD, FRAME_DATA, FRAME_WINDOW_UPDATE,
                    FRAME_CLOSE, FRAME_KEEPALIVE, CONTROL_CHANNEL_ID, FrameProtocolError,
                    ReverseDialConfig, TunnelConfig, ClientConfig)
from client import TunnelClient, Channel, ReverseSessionPool
from server import ReverseExitSession, ReverseDialer
from test_reliability import FakeWriter

class FlowTests(unittest.IsolatedAsyncioTestCase):
    async def test_credit_bounded_and_resumes(self):
        send = AsyncMock(return_value=True)
        f = ChannelFlow(1, send, AsyncMock())
        task = asyncio.create_task(f.send(b'x' * (FLOW_WINDOW + 1)))
        for _ in range(200):
            if f.send_credit == 0: break
            await asyncio.sleep(0)
        self.assertEqual(sum(len(x.args[2]) for x in send.await_args_list), FLOW_WINDOW)
        self.assertFalse(task.done())
        f.update(struct.pack('>I', 1))
        self.assertTrue(await asyncio.wait_for(task, 1))
        with self.assertRaises(FrameProtocolError): f.update(struct.pack('>I', FLOW_WINDOW+1))
        f.abort()

    async def test_receive_limit_and_coalescing(self):
        f = ChannelFlow(1, AsyncMock(), AsyncMock())
        for _ in range(1000): f.feed(b'x')
        self.assertEqual(len(f.queue), 1)
        f.feed(b'x' * (FLOW_WINDOW-1000))
        with self.assertRaises(FrameProtocolError): f.feed(b'x')
        f.abort()

    async def test_access_slow_channel_isolation_and_ordered_close(self):
        t = TunnelClient(ClientConfig()); t.connected=True; t.flow_control=True
        t.send_frame = AsyncMock(return_value=True)
        writers = [FakeWriter(),FakeWriter()]; writers[0].release.clear()
        for i,w in enumerate(writers,1):
            t.connect_events[i] = asyncio.Event()
            await t._handle_frame(3,i,b'')
            await t.register_channel(Channel(i,None,w,'localhost',80,True))
        try:
            await t._handle_frame(FRAME_DATA,1,b'first')
            await asyncio.wait_for(writers[0].drain_started.wait(),1)
            await t._handle_frame(FRAME_DATA,1,b'second')
            await t._handle_frame(FRAME_CLOSE,1,b'')
            await t._handle_frame(FRAME_DATA,2,b'fast')
            await t._handle_frame(FRAME_KEEPALIVE,CONTROL_CHANNEL_ID,b'')
            await asyncio.wait_for(writers[1].drain_started.wait(),1)
            self.assertEqual(writers[1].data,b'fast')
            self.assertFalse(writers[0].closed)
            writers[0].release.set()
            await asyncio.wait_for(t.flows[1].task,1)
            self.assertEqual(writers[0].data,b'firstsecond')
            self.assertTrue(writers[0].closed)
        finally: await t.disconnect()

    async def test_exit_slow_channel_does_not_block_others(self):
        t=ReverseExitSession(None,FakeWriter(),ReverseDialConfig(),flow_control=True)
        t._send_frame=AsyncMock(return_value=True)
        from server import Channel as ExitChannel
        for i in (1,2):
            w=FakeWriter(); ch=ExitChannel(i,'localhost',80,None,w,True)
            t.channels[i]=ch
            f=ChannelFlow(i,t._send_frame,lambda notify,ch=ch: t._finish_flow(ch,notify))
            t.flows[i]=f; f.attach(w)
        slow=t.channels[1].writer; fast=t.channels[2].writer; slow.release.clear()
        try:
            await t._handle_frame(FRAME_DATA,1,b'slow')
            await asyncio.wait_for(slow.drain_started.wait(),1)
            await t._handle_frame(FRAME_DATA,2,b'fast')
            await t._handle_frame(FRAME_KEEPALIVE,CONTROL_CHANNEL_ID,b'')
            await asyncio.wait_for(fast.drain_started.wait(),1)
            self.assertEqual(fast.data,b'fast')
        finally: await t._cleanup()

    async def test_credit_return_after_drain(self):
        w=FakeWriter(); w.release.clear(); send=AsyncMock(return_value=True)
        f=ChannelFlow(1,send,AsyncMock()); f.attach(w)
        for _ in range(5): f.feed(b'x'*65535)
        await asyncio.wait_for(w.drain_started.wait(),1)
        send.assert_not_awaited()
        w.release.set()
        for _ in range(20):
            if send.await_count: break
            await asyncio.sleep(0)
        self.assertGreaterEqual(sum(struct.unpack('>I',a.args[2])[0] for a in send.await_args_list),FLOW_UPDATE_THRESHOLD)
        self.assertLessEqual(f.recv_credit,FLOW_WINDOW)
        f.abort(); await asyncio.gather(f.task,return_exceptions=True)

    async def test_scaling_single_fast_flow_never_expands(self):
        d=ReverseDialer(ReverseDialConfig(),TunnelConfig(adaptive_connections=True,min_connections=1,max_connections=16,scale_up_active_channels=2))
        d.record_session_connected(1)
        d.record_channel_open(1,1,'localhost',80)
        d.record_user_bytes(1,1,bytes_out=20_000_000)
        for _ in range(10): self.assertEqual(d.update_adaptive_target()[0],1)
        d.record_channel_open(1,2,'localhost',80); d.record_user_bytes(1,2,bytes_out=1_000_000)
        self.assertEqual(d.update_adaptive_target()[0],1)
        d.record_channel_open(1,3,'localhost',80); d.record_user_bytes(1,3,bytes_out=1_000_000)
        self.assertEqual(d.update_adaptive_target()[0],2)
        self.assertEqual(d.update_adaptive_target()[0],2) # no scale while target not connected
        d.record_session_connected(2)
        self.assertEqual(d.update_adaptive_target()[0],2)

    async def test_closed_channel_does_not_poison_pool(self):
        t=TunnelClient(ClientConfig()); t.connected=True; t.flow_control=True
        pool=ReverseSessionPool(); sid=await pool.add_session(t)
        pool.channel_to_session[1]=sid
        self.assertFalse(await pool.send_data(1,b'x'))
        self.assertTrue(t.connected)

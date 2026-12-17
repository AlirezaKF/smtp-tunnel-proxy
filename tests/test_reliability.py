"""Regression tests. Real TCP/TLS and SOCKS over IPv4 and IPv6 loopback."""
import asyncio
import hashlib
import os
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from client import Channel, ReverseAccessListener, ReverseSessionPool, SOCKS5Server, TunnelClient
from common import (
    ClientConfig, ServerConfig, UserConfig, ReverseListenConfig, ReverseListenTLSConfig,
    ReverseDialConfig, ReverseDialTLSConfig, TunnelConfig, TransportConfig, MetricsConfig,
    FRAME_DATA, FRAME_CONNECT, FRAME_CLOSE, FRAME_KEEPALIVE, CONTROL_CHANNEL_ID,
    build_transport_config, build_tunnel_config, make_connect_payload, tcp_diagnostics,
)
from server import TunnelServer, ReverseDialer, ReverseExitSession

DATA = bytes(range(256)) * 8192  # 2 MiB, order-sensitive


async def close_writer(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 3)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        pass


class FakeWriter:
    def __init__(self):
        self.data = bytearray()
        self.closed = False
        self.transport = self
        self.drain_started = asyncio.Event()
        self.release = asyncio.Event()
        self.release.set()

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        self.drain_started.set()
        await self.release.wait()

    def close(self):
        self.closed = True
        self.release.set()

    async def wait_closed(self):
        pass

    def is_closing(self):
        return self.closed

    def get_write_buffer_size(self):
        return 0


class RegressionTests(unittest.IsolatedAsyncioTestCase):
    async def test_early_data_order(self):
        tunnel = TunnelClient(ClientConfig())
        tunnel.connected = True
        tunnel.opening_channels.add(7)
        await tunnel._handle_frame(FRAME_DATA, 7, b'first')
        await tunnel._handle_frame(FRAME_DATA, 7, b'second')
        writer = FakeWriter()
        writer.release.clear()
        channel = Channel(7, None, writer, 'redacted', 80, True)
        task = asyncio.create_task(tunnel.register_channel(channel))
        await asyncio.wait_for(writer.drain_started.wait(), 1)
        later = asyncio.create_task(tunnel._handle_frame(FRAME_DATA, 7, b'third'))
        await asyncio.sleep(0)
        writer.release.set()
        await asyncio.gather(task, later)
        self.assertEqual(writer.data, b'firstsecondthird')

    async def test_early_overflow_aborts_instead_of_corrupting(self):
        tunnel = TunnelClient(ClientConfig(), transport_config=TransportConfig(pending_buffer_limit=65536))
        tunnel.connected = True
        tunnel.opening_channels.add(9)
        await tunnel._handle_frame(FRAME_DATA, 9, b'a' * 65535)
        await tunnel._handle_frame(FRAME_DATA, 9, b'bb')
        writer = FakeWriter()
        channel = Channel(9, None, writer, 'redacted', 80, True)
        await tunnel.register_channel(channel)
        self.assertTrue(writer.closed)
        self.assertFalse(channel.connected)
        self.assertEqual(writer.data, b'')
        self.assertTrue(tunnel.connected)

    async def test_channel_write_failure_isolated(self):
        tunnel = TunnelClient(ClientConfig())
        tunnel.connected = True
        writer = FakeWriter()
        writer.drain = AsyncMock(side_effect=BrokenPipeError())
        channel = Channel(3, None, writer, 'redacted', 80, True)
        tunnel.channels[3] = channel
        await tunnel._handle_frame(FRAME_DATA, 3, b'x')
        self.assertFalse(channel.connected)
        self.assertTrue(tunnel.connected)

    async def test_warm_session_on_equal_load(self):
        pool = ReverseSessionPool()
        for _ in range(3):
            t = TunnelClient(ClientConfig())
            t.connected = True
            t.open_channel = AsyncMock(side_effect=lambda host, port, channel_id: (channel_id, True))
            await pool.add_session(t)
        selections = []
        for _ in range(6):
            cid, ok = await pool.open_channel('localhost', 80)
            self.assertTrue(ok)
            selections.append(pool.channel_to_session[cid])
            await pool.cleanup_channel(cid)
        self.assertEqual(selections, [1, 1, 1, 1, 1, 1])

    async def test_reverse_slow_connect_does_not_block_data_or_keepalive(self):
        session = ReverseExitSession(None, FakeWriter(), ReverseDialConfig())
        started = asyncio.Event()
        async def slow(*_):
            started.set()
            await asyncio.sleep(60)
        session._handle_connect = slow
        session._handle_data = AsyncMock()
        session._send_frame = AsyncMock(return_value=True)
        await session._handle_frame(FRAME_CONNECT, 1, make_connect_payload('localhost', 80))
        await asyncio.wait_for(started.wait(), 1)
        await asyncio.wait_for(session._handle_frame(FRAME_DATA, 2, b'x'), 1)
        session._handle_data.assert_awaited_once_with(2, b'x')
        await session._handle_frame(FRAME_KEEPALIVE, CONTROL_CHANNEL_ID, b'')
        session._send_frame.assert_awaited_once()
        await session._handle_frame(FRAME_CLOSE, 1, b'')
        self.assertFalse(session.connect_tasks)

    async def test_reverse_connect_cancelled_before_worker_start(self):
        session = ReverseExitSession(None, FakeWriter(), ReverseDialConfig())
        session._handle_connect = AsyncMock()
        await session._handle_frame(FRAME_CONNECT, 11, make_connect_payload('localhost', 80))
        await session._handle_frame(FRAME_CLOSE, 11, b'')
        self.assertFalse(session.connect_tasks)
        session._handle_connect.assert_not_awaited()

    async def test_config_defaults_and_missing_ca_fails_closed(self):
        t = build_tunnel_config({})
        self.assertEqual((t.min_connections, t.max_connections), (2, 16))
        conf = build_transport_config({'performance': {'profile': 'throughput'}})
        self.assertEqual(conf.socket_send_buffer, 0)
        self.assertEqual(conf.pending_buffer_limit, 4194304)
        self.assertEqual(build_transport_config({'transport': {'read_chunk_size': 1024}}).read_chunk_size, 1024)
        client = TunnelClient(ClientConfig(), ca_cert='/nonexistent/stp-test-ca.pem')
        with self.assertRaises(FileNotFoundError):
            await client._upgrade_tls()


class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.cert = str(Path(self.temp.name) / 'cert.pem')
        self.key = str(Path(self.temp.name) / 'key.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-days', '1', '-subj', '/CN=localhost', '-addext',
                        'subjectAltName=DNS:localhost', '-keyout', self.key, '-out', self.cert],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.servers = []
        self.tasks = []
        self.tunnels = []
        self.secret = 'test-secret-not-production'

    async def asyncTearDown(self):
        for tunnel in self.tunnels:
            await tunnel.disconnect()
        for task in self.tasks:
            task.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)
        for server in self.servers:
            server.close()
            await server.wait_closed()
        await asyncio.sleep(0.05)

    async def listen(self, cb, host='127.0.0.1'):
        srv = await asyncio.start_server(cb, host, 0)
        self.servers.append(srv)
        return srv.sockets[0].getsockname()[1]

    async def target(self, reader, writer):
        try:
            token = await reader.readexactly(4)
            self.assertEqual(token, b'GET!')
            for i in range(0, len(DATA), 65535):
                writer.write(DATA[i:i+65535])
                await writer.drain()
        finally:
            await close_writer(writer)

    async def transfer(self, socks_port, dest_port):
        reader, writer = await asyncio.open_connection('127.0.0.1', socks_port)
        try:
            writer.write(b'\x05\x01\x00')
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b'\x05\x00')
            writer.write(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + dest_port.to_bytes(2, 'big'))
            await writer.drain()
            self.assertEqual((await reader.readexactly(10))[1], 0)
            writer.write(b'GET!')
            await writer.drain()
            received = await asyncio.wait_for(reader.readexactly(len(DATA)), 10)
            self.assertEqual(hashlib.sha256(received).digest(), hashlib.sha256(DATA).digest())
            self.assertEqual(await asyncio.wait_for(reader.read(1), 3), b'')
        finally:
            await close_writer(writer)

    async def test_normal_mode_tls_transfer(self):
        await self._normal_mode_tls_transfer("127.0.0.1")

    async def test_normal_mode_tls_ipv6_transfer(self):
        await self._normal_mode_tls_transfer("::1")

    async def _normal_mode_tls_transfer(self, outer_host):
        target_port = await self.listen(self.target)
        srv = TunnelServer(ServerConfig(hostname='localhost', cert_file=self.cert, key_file=self.key),
                           {'test': UserConfig('test', self.secret)})
        port = await self.listen(srv.handle_client, outer_host)
        tunnel = TunnelClient(ClientConfig(server_host='localhost', server_port=port,
                                           username='test', secret=self.secret), self.cert)
        self.tunnels.append(tunnel)
        self.assertTrue(await tunnel.connect())
        self.tasks.append(asyncio.create_task(tunnel._receiver_loop()))
        socks_port = await self.listen(SOCKS5Server(tunnel).handle_client)
        await asyncio.gather(*(self.transfer(socks_port, target_port) for _ in range(4)))

    async def test_normal_wrong_hostname_rejected(self):
        srv = TunnelServer(ServerConfig(hostname='localhost', cert_file=self.cert, key_file=self.key),
                           {'test': UserConfig('test', self.secret)})
        port = await self.listen(srv.handle_client)
        tunnel = TunnelClient(ClientConfig(server_host='127.0.0.1', server_port=port,
                                           username='test', secret=self.secret), self.cert)
        self.tunnels.append(tunnel)
        self.assertFalse(await tunnel.connect())
        self.assertFalse(tunnel.connected)

    async def test_reverse_mode_tls_ipv6_four_flows(self):
        await self._reverse_mode_tls_four_flows("::1")

    async def test_reverse_mode_tls_ipv4_four_flows(self):
        await self._reverse_mode_tls_four_flows("127.0.0.1")

    async def _reverse_mode_tls_four_flows(self, outer_host):
        target_port = await self.listen(self.target)
        access = ReverseAccessListener(ReverseListenConfig(listen_host=outer_host, auth_username='test',
            auth_secret=self.secret, allowed_dialer_ips=[outer_host], tls=ReverseListenTLSConfig(
                domain='localhost', cert_file=self.cert, key_file=self.key)), '127.0.0.1', 0)
        port = await self.listen(access.handle_dialer, outer_host)
        socks_port = await self.listen(SOCKS5Server(access.session_pool).handle_client)
        dialer = ReverseDialer(ReverseDialConfig(access_host=outer_host, access_port=port,
            tls_server_name='localhost', auth_username='test', auth_secret=self.secret,
            tls=ReverseDialTLSConfig(verify_mode='private-ca', ca_cert=self.cert)),
            metrics_config=MetricsConfig(enabled=False))
        self.tasks.extend(asyncio.create_task(dialer.connect_once(i)) for i in (1, 2))
        for _ in range(200):
            if len(access.session_pool.sessions) == 2:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(len(access.session_pool.sessions), 2)
        self.tunnels.extend(access.session_pool.sessions.values())
        await asyncio.gather(*(self.transfer(socks_port, target_port) for _ in range(4)))
        for writer in dialer.session_writers.values():
            self.assertIn('rtt_us', tcp_diagnostics(writer))
        self.assertEqual(dialer.session_disconnects, 0)


    async def test_reverse_bidirectional_credit_and_checksum(self):
        await self._reverse_bidirectional_credit_and_checksum("::1")

    async def test_reverse_ipv4_bidirectional_credit_and_checksum(self):
        await self._reverse_bidirectional_credit_and_checksum("127.0.0.1")

    async def _reverse_bidirectional_credit_and_checksum(self, outer_host):
        data = DATA * 2 + b'final-tail'
        async def echo_target(reader, writer):
            try:
                payload = await asyncio.wait_for(reader.readexactly(len(data)), 10)
                self.assertEqual(hashlib.sha256(payload).digest(), hashlib.sha256(data).digest())
                for i in range(0, len(payload), 65535):
                    writer.write(payload[i:i+65535])
                    await writer.drain()
            finally:
                await close_writer(writer)
        target_port = await self.listen(echo_target)
        access = ReverseAccessListener(ReverseListenConfig(listen_host=outer_host, auth_username='test',
            auth_secret=self.secret, allowed_dialer_ips=[outer_host], tls=ReverseListenTLSConfig(
                domain='localhost', cert_file=self.cert, key_file=self.key)), '127.0.0.1', 0)
        port = await self.listen(access.handle_dialer, outer_host)
        socks_port = await self.listen(SOCKS5Server(access.session_pool).handle_client)
        dialer = ReverseDialer(ReverseDialConfig(access_host=outer_host, access_port=port,
            tls_server_name='localhost', auth_username='test', auth_secret=self.secret,
            tls=ReverseDialTLSConfig(verify_mode='private-ca', ca_cert=self.cert)),
            metrics_config=MetricsConfig(enabled=False))
        self.tasks.append(asyncio.create_task(dialer.connect_once(1)))
        for _ in range(200):
            if access.session_pool.sessions: break
            await asyncio.sleep(0.02)
        self.assertEqual(len(access.session_pool.sessions), 1)
        self.tunnels.extend(access.session_pool.sessions.values())
        self.assertTrue(self.tunnels[-1].flow_control)
        reader, writer = await asyncio.open_connection('127.0.0.1', socks_port)
        try:
            writer.write(b'\x05\x01\x00'); await writer.drain()
            self.assertEqual(await reader.readexactly(2), b'\x05\x00')
            writer.write(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + target_port.to_bytes(2,'big'))
            await writer.drain()
            self.assertEqual((await reader.readexactly(10))[1], 0)
            for i in range(0, len(data), 65535):
                writer.write(data[i:i+65535]); await writer.drain()
            received = await asyncio.wait_for(reader.readexactly(len(data)), 10)
            self.assertEqual(hashlib.sha256(received).digest(), hashlib.sha256(data).digest())
            self.assertEqual(await asyncio.wait_for(reader.read(1), 3), b'')
        finally:
            await close_writer(writer)


if __name__ == '__main__':
    unittest.main()

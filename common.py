"""
SMTP Tunnel - Common Protocol and Utilities
Shared components for both client and server.

Version: 1.3.3
"""

import struct
import asyncio
import random
import hashlib
import hmac
import os
import base64
import time
import math
import ssl
import socket
import sys
import logging
import ipaddress
from enum import IntEnum
from collections import deque
from dataclasses import dataclass
from typing import Optional, List, Tuple, Dict
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger('smtp-tunnel-common')


def tcp_diagnostics(writer) -> dict:
    """Best-effort Linux TCP_INFO; sender counters describe the local direction only."""
    if not sys.platform.startswith('linux') or not hasattr(socket, 'TCP_INFO'):
        return {}
    try:
        sock = writer.get_extra_info('socket')
        if not sock or sock.family not in (socket.AF_INET, socket.AF_INET6):
            return {}
        raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
        if len(raw) < 104:
            return {}
        # Linux UAPI tcp_info: 8 bytes of flags, then native uint32 fields.
        values = struct.unpack_from('=24I', raw, 8)
        local = writer.get_extra_info('sockname')
        peer = writer.get_extra_info('peername')
        result = dict(local_port=local[1], peer_port=peer[1],
                    rtt_us=values[15], snd_cwnd=values[18],
                    unacked=values[4], total_retrans=values[23],
                    write_buffer=writer.transport.get_write_buffer_size())
        # Append-only Linux UAPI layout; omit unavailable fields on older kernels.
        for name, offset, fmt in (('bytes_acked', 120, 'Q'), ('bytes_received', 128, 'Q'),
                                  ('notsent_bytes', 144, 'I'), ('data_segs_out', 156, 'I'),
                                  ('delivery_rate_Bps', 160, 'Q'), ('rwnd_limited_us', 176, 'Q'),
                                  ('sndbuf_limited_us', 184, 'Q'), ('bytes_sent', 200, 'Q'),
                                  ('bytes_retrans', 208, 'Q')):
            if len(raw) >= offset + struct.calcsize('=' + fmt):
                result[name] = struct.unpack_from('=' + fmt, raw, offset)[0]
        return result
    except (OSError, AttributeError, TypeError, ValueError, IndexError, struct.error):
        return {}


# ============================================================================
# Protocol Constants
# ============================================================================

PROTOCOL_VERSION = 1
MAX_PAYLOAD_SIZE = 65535
NONCE_SIZE = 12
TAG_SIZE = 16
MODE_NORMAL = 'normal'
MODE_REVERSE_LISTEN = 'reverse-listen'
MODE_REVERSE_DIAL = 'reverse-dial'
TLS_CERT_MODE_LETSENCRYPT = 'letsencrypt'
TLS_CERT_MODE_EXISTING = 'existing'
TLS_CERT_MODE_PRIVATE_CA = 'private-ca'
TLS_VERIFY_SYSTEM_CA = 'system-ca'
TLS_VERIFY_PRIVATE_CA = 'private-ca'
TLS_VERIFY_FINGERPRINT = 'fingerprint'

# Message types
class MsgType(IntEnum):
    DATA = 0x01           # Tunnel data
    CONNECT = 0x02        # Open new channel (SOCKS CONNECT)
    CONNECT_OK = 0x03     # Connection established
    CONNECT_FAIL = 0x04   # Connection failed
    CLOSE = 0x05          # Close channel
    KEEPALIVE = 0x06      # Keep connection alive
    KEEPALIVE_ACK = 0x07  # Keepalive response


# ============================================================================
# Active Binary Frame Protocol
# ============================================================================

# This is the active wire protocol used by client.py and server.py after the
# SMTP/STARTTLS/AUTH/BINARY handshake. The TunnelMessage class below is kept for
# compatibility with older/experimental code paths, but it is not the active
# framing format.

FRAME_DATA = MsgType.DATA.value
FRAME_CONNECT = MsgType.CONNECT.value
FRAME_CONNECT_OK = MsgType.CONNECT_OK.value
FRAME_CONNECT_FAIL = MsgType.CONNECT_FAIL.value
FRAME_CLOSE = MsgType.CLOSE.value
FRAME_KEEPALIVE = MsgType.KEEPALIVE.value
FRAME_KEEPALIVE_ACK = MsgType.KEEPALIVE_ACK.value
# Reverse-only extension negotiated after authenticated TLS handshake.
FRAME_WINDOW_UPDATE = 0x08
FLOW_WINDOW = 2 * 1024 * 1024
FLOW_UPDATE_THRESHOLD = 256 * 1024
FLOW_MAX_CHANNELS = 16

FRAME_HEADER_SIZE = 5  # type(1) + channel_id(2) + payload_len(2)
MAX_CHANNEL_ID = 0xFFFF
CONTROL_CHANNEL_ID = 0

VALID_FRAME_TYPES = {
    FRAME_DATA,
    FRAME_CONNECT,
    FRAME_CONNECT_OK,
    FRAME_CONNECT_FAIL,
    FRAME_CLOSE,
    FRAME_KEEPALIVE,
    FRAME_KEEPALIVE_ACK,
    FRAME_WINDOW_UPDATE,
}

CONTROL_FRAME_TYPES = {FRAME_KEEPALIVE, FRAME_KEEPALIVE_ACK}
CHANNEL_FRAME_TYPES = VALID_FRAME_TYPES - CONTROL_FRAME_TYPES


class FrameProtocolError(ValueError):
    """Raised when an active binary frame is malformed."""


@dataclass
class ActiveFrame:
    """One active 5-byte-header tunnel frame."""

    frame_type: int
    channel_id: int
    payload: bytes = b''


def validate_frame_header(frame_type: int, channel_id: int, payload_len: int) -> None:
    """Validate active frame metadata before sending or dispatching."""
    if frame_type not in VALID_FRAME_TYPES:
        raise FrameProtocolError(f"Unknown frame type: {frame_type}")

    if not 0 <= channel_id <= MAX_CHANNEL_ID:
        raise FrameProtocolError(f"Invalid channel id: {channel_id}")

    if not 0 <= payload_len <= MAX_PAYLOAD_SIZE:
        raise FrameProtocolError(f"Invalid payload length: {payload_len}")

    if frame_type in CONTROL_FRAME_TYPES:
        if channel_id != CONTROL_CHANNEL_ID:
            raise FrameProtocolError("Control frames must use channel id 0")
    elif channel_id == CONTROL_CHANNEL_ID:
        raise FrameProtocolError("Channel frames must use channel id 1..65535")


def encode_frame(frame_type: int, channel_id: int, payload: bytes = b'') -> bytes:
    """Encode an active 5-byte-header tunnel frame."""
    if payload is None:
        payload = b''
    if not isinstance(payload, (bytes, bytearray)):
        raise FrameProtocolError("Frame payload must be bytes")

    payload_bytes = payload if isinstance(payload, bytes) else bytes(payload)
    validate_frame_header(frame_type, channel_id, len(payload_bytes))
    return struct.pack('>BHH', frame_type, channel_id, len(payload_bytes)) + payload_bytes


def parse_frame_header(data: bytes) -> Tuple[int, int, int]:
    """Parse and validate an active frame header."""
    if len(data) < FRAME_HEADER_SIZE:
        raise FrameProtocolError("Insufficient data for frame header")

    frame_type, channel_id, payload_len = struct.unpack('>BHH', data[:FRAME_HEADER_SIZE])
    validate_frame_header(frame_type, channel_id, payload_len)
    return frame_type, channel_id, payload_len


# Local scheduling only: no changes to FC1 framing or the implicit credit window.
FAIR_DATA_QUANTUM = 16384


class FairFrameSender:
    """One writer per reverse session; FIFO per channel, round robin across channels.

    A caller waits for its frame to be written/drained. At most 128 submitted
    frames are admitted (normal FC1 has <=16 data producers); cancellation
    discards a frame not yet started. A bounded control burst protects CONNECT,
    CLOSE and credit updates without starving queued DATA. Control cannot jump
    over earlier DATA on the same channel. No retransmission or replay here.
    """
    def __init__(self, write_frame):
        self.write_frame = write_frame
        self.queues = {}
        self.slots = asyncio.Semaphore(128)
        self.task = None
        self.closed = False
        self.control_streak = 0
        self.queued_bytes = 0
        self.peak_queued_bytes = 0
        self.max_wait_ms = 0.0
        self.max_write_ms = 0.0
        self.frames_written = 0

    async def send(self, frame_type, channel_id, payload):
        if self.closed:
            return False
        try:
            validate_frame_header(frame_type, channel_id, len(payload))
        except FrameProtocolError:
            return False
        async with self.slots:
            if self.closed:
                return False
            fut = asyncio.get_running_loop().create_future()
            self.queues.setdefault(channel_id, deque()).append(
                (frame_type, payload, fut, time.monotonic()))
            self.queued_bytes += len(payload) + FRAME_HEADER_SIZE
            self.peak_queued_bytes = max(self.peak_queued_bytes, self.queued_bytes)
            if self.task is None:
                self.task = asyncio.create_task(self._run())
            try:
                return await fut
            except asyncio.CancelledError:
                # Remove a cancelled queued frame now, even when the writer is
                # blocked. Otherwise repeated cancel/re-submit could bypass
                # the queue bound by releasing semaphore slots prematurely.
                q = self.queues.get(channel_id)
                if q is not None:
                    for item in q:
                        if item[2] is fut:
                            q.remove(item)
                            self.queued_bytes -= len(payload) + FRAME_HEADER_SIZE
                            break
                    if not q:
                        self.queues.pop(channel_id, None)
                raise

    def _take(self):
        # Dict insertion order is the round-robin order; put serviced channels
        # at the tail. Skip cancelled heads before selecting a control frame.
        for cid in list(self.queues):
            q = self.queues[cid]
            while q and q[0][2].cancelled():
                _, payload, _, _ = q.popleft()
                self.queued_bytes -= len(payload) + FRAME_HEADER_SIZE
            if not q:
                self.queues.pop(cid)
        if not self.queues:
            return None
        first = next(iter(self.queues))
        data = next((cid for cid, q in self.queues.items() if q[0][0] == FRAME_DATA), None)
        control = next((cid for cid, q in self.queues.items() if q[0][0] != FRAME_DATA), None)
        if control is not None and (self.control_streak < 4 or data is None):
            cid = control
            self.control_streak = min(4, self.control_streak + 1)
        elif data is not None:
            cid = data
            self.control_streak = 0
        else:
            cid = first
        q = self.queues.pop(cid)
        frame_type, payload, fut, queued_at = q.popleft()
        if q:
            self.queues[cid] = q
        self.queued_bytes -= len(payload) + FRAME_HEADER_SIZE
        self.max_wait_ms = max(self.max_wait_ms, (time.monotonic()-queued_at)*1000)
        return frame_type, cid, payload, fut

    async def _run(self):
        current = None
        try:
            while not self.closed:
                current = self._take()
                if current is None:
                    return
                kind, cid, payload, fut = current
                started = time.monotonic()
                ok = await self.write_frame(kind, cid, payload)
                self.max_write_ms = max(self.max_write_ms, (time.monotonic()-started)*1000)
                if ok:
                    self.frames_written += 1
                if not fut.done():
                    fut.set_result(bool(ok))
                current = None
                if not ok:
                    # The underlying writer handles session failure. A malformed
                    # caller frame must not leave any queued waiters hung.
                    self.closed = True
                    return
                # drain() can complete synchronously; admit other producers.
                await asyncio.sleep(0)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception('Reverse fair frame writer failed')
            self.closed = True
        finally:
            if current is not None and not current[3].done():
                current[3].set_result(False)
            if self.closed or self.queues:
                self._fail_pending()
            self.task = None

    def _fail_pending(self):
        for q in self.queues.values():
            for _, _, fut, _ in q:
                if not fut.done():
                    fut.set_result(False)
        self.queues.clear()
        self.queued_bytes = 0

    async def close(self):
        self.closed = True
        self._fail_pending()
        task = self.task
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)



def tune_reverse_socket(writer, config):
    """Only reverse tunnel sockets, never destination sockets or global sysctl.

    TCP_NOTSENT_LOWAT limits unsent backlog, not congestion window or bytes in
    flight. Kernel/OS support is optional; report actual effective values.
    """
    sock = writer.get_extra_info('socket')
    if sock is None:
        return {}
    effective = {}
    for name, value in (('TCP_NOTSENT_LOWAT', config.reverse_notsent_lowat),
                        ('TCP_CONGESTION', config.reverse_tcp_congestion)):
        option = getattr(socket, name, None)
        if option is None:
            if value not in (0, 'system'):
                logger.warning('Reverse socket option %s unavailable', name)
            continue
        try:
            if name == 'TCP_NOTSENT_LOWAT' and value:
                sock.setsockopt(socket.IPPROTO_TCP, option, value)
            elif name == 'TCP_CONGESTION' and value != 'system':
                sock.setsockopt(socket.IPPROTO_TCP, option, value.encode('ascii'))
        except (OSError, ValueError, AttributeError) as exc:
            logger.warning('Reverse socket option %s=%s not applied: %s; reading actual setting', name, value, type(exc).__name__)
        try:
            if name == 'TCP_NOTSENT_LOWAT':
                effective['notsent_lowat'] = sock.getsockopt(socket.IPPROTO_TCP, option) & 0xffffffff
            else:
                effective['congestion'] = sock.getsockopt(socket.IPPROTO_TCP, option, 32).split(b'\x00',1)[0].decode('ascii')
        except (OSError, ValueError, AttributeError):
            pass
    return effective


def fair_sender_summary(sessions):
    """Aggregate lifetime high-water marks of currently live session senders."""
    senders = [s.fair_sender for s in sessions if getattr(s, 'fair_sender', None) is not None]
    return dict(fair_senders=len(senders),fair_queued_bytes=sum(s.queued_bytes for s in senders),
                fair_queue_peak_bytes=max((s.peak_queued_bytes for s in senders), default=0),
                fair_queue_wait_max_ms=round(max((s.max_wait_ms for s in senders), default=0),2),
                fair_write_drain_max_ms=round(max((s.max_write_ms for s in senders), default=0),2))


def reverse_selection_key(occupancy, sid, tunnel):
    """Bounded load penalty for new channels only; never migrate active TCP flows.

    At the access side we can observe local sender queue and local receive
    backpressure, not the remote sender's delivery rate. A low idle delivery
    rate is NOT a quality signal. Preserve warm/least-occupied tie breaking.
    """
    config = tunnel.transport_config
    if not tunnel.flow_control or not config.reverse_load_aware_selection or not tunnel.writer:
        return occupancy, sid
    info = tcp_diagnostics(tunnel.writer)
    pending = info.get('notsent_bytes',0) + info.get('write_buffer',0)
    pending += sum(f.queued_bytes for f in tunnel.flows.values())
    sender = getattr(tunnel, 'fair_sender', None)
    if sender is not None:
        pending += sender.queued_bytes
    recent = tunnel.payload_pressure.value()
    penalty = min(8, pending // (128*1024) + int(recent) // (256*1024))
    return occupancy + penalty, sid


class PayloadPressure:
    """Short-lived load signal based on actual DATA, not stale TCP delivery rate.

    The decay is 0.5 s and the score is capped at 2 MiB. It is only a routing
    heuristic for new channels; it cannot measure path capacity or remote loss.
    """
    def __init__(self):
        self.updated = time.monotonic()
        self.bytes = 0.0

    def value(self, now=None):
        now = time.monotonic() if now is None else now
        return self.bytes * math.exp(-max(0.0, now-self.updated)/0.5)

    def add(self, n):
        now = time.monotonic()
        self.bytes = min(2*1024*1024, self.value(now)+n)
        self.updated = now


class TCPIntervalStats:
    """Sample matching socket lifetimes only. Ignore counter resets/new sockets.

    Counters are local TCP sender bytes, not packet-loss estimates. Sampling
    cannot recover counters for sockets closed between intervals.
    """
    def __init__(self):
        self.previous = {}

    def update(self, writers):
        current = {}
        for sid, writer in writers.items():
            info = tcp_diagnostics(writer)
            if info:
                current[(sid, writer)] = info
        sent = retrans = rwnd = sndbuf = matched = 0
        rtts = []
        for key, info in current.items():
            if 'rtt_us' in info:
                rtts.append(info['rtt_us'])
            old = self.previous.get(key)
            if not old:
                continue
            names = ('bytes_sent','bytes_retrans')
            if not all(n in old and n in info and info[n] >= old[n] for n in names):
                continue
            matched += 1
            sent += info['bytes_sent']-old['bytes_sent']
            retrans += info['bytes_retrans']-old['bytes_retrans']
            rwnd += max(0,info.get('rwnd_limited_us',0)-old.get('rwnd_limited_us',0))
            sndbuf += max(0,info.get('sndbuf_limited_us',0)-old.get('sndbuf_limited_us',0))
        self.previous = current
        rtts.sort()
        median = (rtts[(len(rtts)-1)//2]+rtts[len(rtts)//2])/2000 if rtts else 0.0
        return dict(tcp_sampled=len(current),tcp_matched=matched,tcp_sent_delta=sent,
                    tcp_retrans_delta=retrans,tcp_retrans_pct=round(100*retrans/sent,2) if sent else None,
                    tcp_rtt_median_ms=round(median,2),tcp_rwnd_limited_delta_us=rwnd,
                    tcp_sndbuf_limited_delta_us=sndbuf,
                    tcp_max_notsent=max((v.get('notsent_bytes',0) for v in current.values()),default=0),
                    tcp_max_write_buffer=max((v.get('write_buffer',0) for v in current.values()),default=0))


class ChannelFlow:
    """Bounded, credit-based independent receive worker for negotiated reverse channels.

    Both endpoints start with the same implicit window. Bytes are credited only
    after local write/drain. CLOSE is ordered after all prior DATA, not after a
    blocking wait in the shared frame receiver. No background drain per writer.
    """
    def __init__(self, channel_id, send_frame, close_local, fair=False):
        self.frame_size = FAIR_DATA_QUANTUM if fair else MAX_PAYLOAD_SIZE
        self.channel_id = channel_id
        self.send_frame = send_frame
        self.close_local = close_local
        self.send_credit = FLOW_WINDOW
        self.recv_credit = FLOW_WINDOW
        self.credit_event = asyncio.Event()
        self.credit_event.set()
        self.ready = asyncio.Event()
        self.queue = deque()
        self.queued_bytes = 0
        self.remote_eof = False
        self.closed = False
        self.task = None
        self.writer = None

    def feed(self, payload):
        if self.closed or self.remote_eof or not payload or len(payload) > self.recv_credit:
            raise FrameProtocolError('invalid DATA or receive window exceeded')
        self.recv_credit -= len(payload)
        self.queued_bytes += len(payload)
        # Coalesce tiny frames to bound object count as well as payload bytes.
        if self.queue and len(self.queue[-1]) + len(payload) <= MAX_PAYLOAD_SIZE:
            self.queue[-1].extend(payload)
        else:
            self.queue.append(bytearray(payload))
        self.ready.set()

    def update(self, payload):
        if len(payload) != 4:
            raise FrameProtocolError('invalid WINDOW_UPDATE length')
        amount = struct.unpack('>I', payload)[0]
        if not amount or self.send_credit + amount > FLOW_WINDOW:
            raise FrameProtocolError('invalid WINDOW_UPDATE credit')
        self.send_credit += amount
        self.credit_event.set()

    def eof(self):
        self.remote_eof = True
        self.ready.set()
        self.credit_event.set()

    def abort(self):
        self.closed = True
        self.queue.clear()
        self.queued_bytes = 0
        self.ready.set()
        self.credit_event.set()
        if self.task and self.task is not asyncio.current_task():
            self.task.cancel()

    def attach(self, writer):
        if self.task is not None or self.closed:
            raise RuntimeError('invalid flow attach')
        self.writer = writer
        self.task = asyncio.create_task(self._deliver())

    async def send(self, data):
        offset = 0
        while offset < len(data):
            while not self.send_credit and not self.closed and not self.remote_eof:
                self.credit_event.clear()
                await self.credit_event.wait()
            if self.closed or self.remote_eof:
                return False
            n = min(self.send_credit, len(data)-offset, self.frame_size)
            self.send_credit -= n
            if not await self.send_frame(FRAME_DATA, self.channel_id, data[offset:offset+n]):
                return False
            offset += n
            # Cooperatively schedule even when write/drain completes synchronously.
            await asyncio.sleep(0)
        return True

    async def _deliver(self):
        delivered = 0
        try:
            while not self.closed:
                if not self.queue:
                    if self.remote_eof:
                        await self.close_local(False)
                        return
                    self.ready.clear()
                    await self.ready.wait()
                    continue
                payload = self.queue.popleft()
                self.writer.write(payload)
                await self.writer.drain()
                self.queued_bytes -= len(payload)
                delivered += len(payload)
                if not self.remote_eof and (delivered >= FLOW_UPDATE_THRESHOLD or self.recv_credit <= FLOW_UPDATE_THRESHOLD):
                    self.recv_credit += delivered
                    if not await self.send_frame(FRAME_WINDOW_UPDATE, self.channel_id, struct.pack('>I', delivered)):
                        await self.close_local(False)
                        return
                    delivered = 0
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning('Flow delivery failed ch=%s error=%s', self.channel_id, type(exc).__name__)
            await self.close_local(True)



def make_connect_payload(host: str, port: int) -> bytes:
    """Create a CONNECT payload: host_len(1) + host + port(2)."""
    if not host:
        raise FrameProtocolError("CONNECT host is empty")

    host_bytes = host.encode('utf-8')
    if len(host_bytes) > 255:
        raise FrameProtocolError("CONNECT host is too long")

    if not 1 <= int(port) <= 65535:
        raise FrameProtocolError(f"Invalid CONNECT port: {port}")

    return struct.pack('>B', len(host_bytes)) + host_bytes + struct.pack('>H', int(port))


def parse_connect_payload(payload: bytes) -> Tuple[str, int]:
    """Parse and validate a CONNECT payload."""
    if len(payload) < 4:
        raise FrameProtocolError("CONNECT payload too short")

    host_len = payload[0]
    if host_len == 0:
        raise FrameProtocolError("CONNECT host is empty")

    expected_len = 1 + host_len + 2
    if len(payload) != expected_len:
        raise FrameProtocolError("CONNECT payload length mismatch")

    host = payload[1:1 + host_len].decode('utf-8')
    port = struct.unpack('>H', payload[1 + host_len:expected_len])[0]
    if not 1 <= port <= 65535:
        raise FrameProtocolError(f"Invalid CONNECT port: {port}")

    return host, port


class ActiveFrameBuffer:
    """Accumulates stream bytes and extracts complete active frames."""

    def __init__(self):
        self.buffer = bytearray()

    def append(self, data: bytes):
        self.buffer.extend(data)

    def get_frames(self) -> List[ActiveFrame]:
        return [
            ActiveFrame(frame_type, channel_id, payload)
            for frame_type, channel_id, payload in self.iter_frames()
        ]

    def iter_frames(self):
        """Yield complete frames without allocating an intermediate frame list."""
        while len(self.buffer) >= FRAME_HEADER_SIZE:
            frame_type, channel_id, payload_len = parse_frame_header(self.buffer)
            total_len = FRAME_HEADER_SIZE + payload_len

            if len(self.buffer) < total_len:
                break

            payload = bytes(self.buffer[FRAME_HEADER_SIZE:total_len])
            del self.buffer[:total_len]
            yield frame_type, channel_id, payload

    def clear(self):
        self.buffer.clear()


# ============================================================================
# Tunnel Protocol Message
# ============================================================================

@dataclass
class TunnelMessage:
    """
    Binary protocol for multiplexed tunnel traffic.

    Wire format (before encryption):
    ┌─────────┬────────────┬────────────┬──────────────┬─────────────┐
    │ Version │ Msg Type   │ Channel ID │ Payload Len  │   Payload   │
    │ 1 byte  │  1 byte    │  2 bytes   │  2 bytes     │  variable   │
    └─────────┴────────────┴────────────┴──────────────┴─────────────┘
    """
    msg_type: MsgType
    channel_id: int
    payload: bytes

    HEADER_SIZE = 6  # 1 + 1 + 2 + 2

    def serialize(self) -> bytes:
        """Serialize message to bytes."""
        header = struct.pack(
            '>BBHH',
            PROTOCOL_VERSION,
            self.msg_type,
            self.channel_id,
            len(self.payload)
        )
        return header + self.payload

    @classmethod
    def deserialize(cls, data: bytes) -> Tuple['TunnelMessage', bytes]:
        """Deserialize message from bytes. Returns (message, remaining_bytes)."""
        if len(data) < cls.HEADER_SIZE:
            raise ValueError("Insufficient data for header")

        version, msg_type, channel_id, payload_len = struct.unpack(
            '>BBHH', data[:cls.HEADER_SIZE]
        )

        if version != PROTOCOL_VERSION:
            raise ValueError(f"Unknown protocol version: {version}")

        total_len = cls.HEADER_SIZE + payload_len
        if len(data) < total_len:
            raise ValueError("Insufficient data for payload")

        payload = data[cls.HEADER_SIZE:total_len]
        remaining = data[total_len:]

        return cls(MsgType(msg_type), channel_id, payload), remaining

    @classmethod
    def data(cls, channel_id: int, data: bytes) -> 'TunnelMessage':
        """Create a DATA message."""
        return cls(MsgType.DATA, channel_id, data)

    @classmethod
    def connect(cls, channel_id: int, host: str, port: int) -> 'TunnelMessage':
        """Create a CONNECT message."""
        # Payload: host_len (1) + host + port (2)
        host_bytes = host.encode('utf-8')
        payload = struct.pack('>B', len(host_bytes)) + host_bytes + struct.pack('>H', port)
        return cls(MsgType.CONNECT, channel_id, payload)

    @classmethod
    def connect_ok(cls, channel_id: int) -> 'TunnelMessage':
        """Create a CONNECT_OK message."""
        return cls(MsgType.CONNECT_OK, channel_id, b'')

    @classmethod
    def connect_fail(cls, channel_id: int, reason: str = '') -> 'TunnelMessage':
        """Create a CONNECT_FAIL message."""
        return cls(MsgType.CONNECT_FAIL, channel_id, reason.encode('utf-8'))

    @classmethod
    def close(cls, channel_id: int) -> 'TunnelMessage':
        """Create a CLOSE message."""
        return cls(MsgType.CLOSE, channel_id, b'')

    @classmethod
    def keepalive(cls) -> 'TunnelMessage':
        """Create a KEEPALIVE message."""
        return cls(MsgType.KEEPALIVE, 0, b'')

    @classmethod
    def keepalive_ack(cls) -> 'TunnelMessage':
        """Create a KEEPALIVE_ACK message."""
        return cls(MsgType.KEEPALIVE_ACK, 0, b'')

    def parse_connect(self) -> Tuple[str, int]:
        """Parse CONNECT payload to get host and port."""
        if self.msg_type != MsgType.CONNECT:
            raise ValueError("Not a CONNECT message")
        host_len = self.payload[0]
        host = self.payload[1:1+host_len].decode('utf-8')
        port = struct.unpack('>H', self.payload[1+host_len:3+host_len])[0]
        return host, port


# ============================================================================
# Cryptography
# ============================================================================

class TunnelCrypto:
    """
    Handles encryption/decryption of tunnel messages.
    Uses ChaCha20-Poly1305 for authenticated encryption.
    Key derivation from pre-shared secret using HKDF.
    """

    def __init__(self, secret: str, is_server: bool = False):
        """
        Initialize crypto with pre-shared secret.

        Args:
            secret: Pre-shared key string
            is_server: True for server, False for client
        """
        self.secret = secret.encode('utf-8')
        self.is_server = is_server

        # Derive separate keys for client->server and server->client
        self._derive_keys()

        # Sequence numbers for nonce generation (prevent replay)
        self.send_seq = 0
        self.recv_seq = 0

    def _derive_keys(self):
        """Derive encryption keys from secret using HKDF."""
        # Derive master key
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,  # 32 bytes for each direction
            salt=b'smtp-tunnel-v1',
            info=b'tunnel-keys',
            backend=default_backend(),
        )
        key_material = hkdf.derive(self.secret)

        # Split into client->server and server->client keys
        c2s_key = key_material[:32]
        s2c_key = key_material[32:]

        if self.is_server:
            self.send_key = ChaCha20Poly1305(s2c_key)
            self.recv_key = ChaCha20Poly1305(c2s_key)
        else:
            self.send_key = ChaCha20Poly1305(c2s_key)
            self.recv_key = ChaCha20Poly1305(s2c_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt data with authenticated encryption.
        Returns: nonce (12 bytes) + ciphertext + tag (16 bytes)
        """
        # Generate nonce from sequence number + random
        nonce = struct.pack('>Q', self.send_seq) + os.urandom(4)
        self.send_seq += 1

        ciphertext = self.send_key.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    def decrypt(self, data: bytes) -> bytes:
        """
        Decrypt and verify data.
        Input: nonce (12 bytes) + ciphertext + tag (16 bytes)
        Returns: plaintext
        """
        if len(data) < NONCE_SIZE + TAG_SIZE:
            raise ValueError("Data too short")

        nonce = data[:NONCE_SIZE]
        ciphertext = data[NONCE_SIZE:]

        plaintext = self.recv_key.decrypt(nonce, ciphertext, None)
        self.recv_seq += 1

        return plaintext

    def generate_auth_token(self, timestamp: int, username: str = None) -> str:
        """
        Generate authentication token for SMTP AUTH.
        Uses HMAC-SHA256 with timestamp to prevent replay.

        Args:
            timestamp: Unix timestamp
            username: Optional username (for multi-user mode)

        Returns:
            Base64 encoded token
        """
        if username:
            message = f"smtp-tunnel-auth:{username}:{timestamp}".encode()
            mac = hmac.new(self.secret, message, hashlib.sha256).digest()
            # Format: base64(username:timestamp:mac)
            token = f"{username}:{timestamp}:{base64.b64encode(mac).decode()}"
        else:
            # Legacy format for backward compatibility
            message = f"smtp-tunnel-auth:{timestamp}".encode()
            mac = hmac.new(self.secret, message, hashlib.sha256).digest()
            # Format: base64(timestamp:mac)
            token = f"{timestamp}:{base64.b64encode(mac).decode()}"
        return base64.b64encode(token.encode()).decode()

    def verify_auth_token(self, token: str, max_age: int = 300) -> Tuple[bool, Optional[str]]:
        """
        Verify authentication token.

        Args:
            token: Base64 encoded auth token
            max_age: Maximum age in seconds (default 5 minutes)

        Returns:
            Tuple of (is_valid, username) - username is None for legacy tokens
        """
        try:
            decoded = base64.b64decode(token).decode()
            parts = decoded.split(':')

            if len(parts) == 3:
                # New format: username:timestamp:mac
                username, timestamp_str, mac_b64 = parts
                timestamp = int(timestamp_str)
            elif len(parts) == 2:
                # Legacy format: timestamp:mac
                username = None
                timestamp_str, mac_b64 = parts
                timestamp = int(timestamp_str)
            else:
                return False, None

            # Check timestamp freshness
            now = int(time.time())
            if abs(now - timestamp) > max_age:
                return False, None

            # Verify HMAC
            expected_token = self.generate_auth_token(timestamp, username)
            if hmac.compare_digest(token, expected_token):
                return True, username
            return False, None
        except Exception:
            return False, None

    @staticmethod
    def verify_auth_token_multi_user(token: str, users: dict, max_age: int = 300) -> Tuple[bool, Optional[str]]:
        """
        Verify authentication token against multiple users.

        Args:
            token: Base64 encoded auth token
            users: Dict of {username: UserConfig} or {username: secret_string}
            max_age: Maximum age in seconds (default 5 minutes)

        Returns:
            Tuple of (is_valid, username)
        """
        import logging
        logger = logging.getLogger('smtp-tunnel')
        try:
            decoded = base64.b64decode(token).decode()
            parts = decoded.split(':')

            if len(parts) != 3:
                logger.debug(f"Auth: Invalid token format, got {len(parts)} parts")
                return False, None

            username, timestamp_str, mac_b64 = parts
            timestamp = int(timestamp_str)

            # Check timestamp freshness
            now = int(time.time())
            if abs(now - timestamp) > max_age:
                logger.debug(f"Auth: Timestamp expired. Diff: {abs(now-timestamp)}s")
                return False, None

            # Look up user
            if username not in users:
                logger.debug(f"Auth: User '{username}' not found")
                return False, None

            user_data = users[username]
            if isinstance(user_data, UserConfig):
                secret = user_data.secret
            elif isinstance(user_data, dict):
                secret = user_data.get('secret', '')
            else:
                secret = str(user_data)

            # Verify HMAC with user's secret
            crypto = TunnelCrypto(secret)
            expected_token = crypto.generate_auth_token(timestamp, username)
            if hmac.compare_digest(token, expected_token):
                return True, username
            logger.debug(f"Auth: HMAC mismatch for user '{username}'")
            return False, None
        except Exception as e:
            logger.warning(f"Auth: Exception - {e}")
            return False, None


# ============================================================================
# Traffic Shaping
# ============================================================================

class TrafficShaper:
    """
    Implements DPI evasion through traffic shaping:
    - Random delays between messages
    - Padding to standard sizes
    - Occasional dummy messages
    """

    # Standard padding sizes (common email attachment sizes)
    PAD_SIZES = [4096, 8192, 16384, 32768]

    def __init__(
        self,
        min_delay_ms: int = 50,
        max_delay_ms: int = 500,
        dummy_probability: float = 0.1
    ):
        """
        Initialize traffic shaper.

        Args:
            min_delay_ms: Minimum delay between messages
            max_delay_ms: Maximum delay between messages
            dummy_probability: Probability of sending dummy message
        """
        self.min_delay_ms = min_delay_ms
        self.max_delay_ms = max_delay_ms
        self.dummy_probability = dummy_probability

    async def delay(self):
        """Add random delay to simulate human behavior."""
        delay_ms = random.randint(self.min_delay_ms, self.max_delay_ms)
        await asyncio.sleep(delay_ms / 1000.0)

    def pad_data(self, data: bytes) -> bytes:
        """
        Pad data to next standard size.
        Padding format: data_length (2 bytes) + data + random_padding
        """
        data_len = len(data)

        # Find next standard size (need space for 2-byte length prefix)
        total_needed = data_len + 2
        target_size = self.PAD_SIZES[-1]  # Default to largest
        for size in self.PAD_SIZES:
            if total_needed <= size:
                target_size = size
                break

        padding_len = target_size - total_needed
        padding = os.urandom(padding_len) if padding_len > 0 else b''

        # Format: length prefix + data + padding
        return struct.pack('>H', data_len) + data + padding

    @staticmethod
    def unpad_data(padded_data: bytes) -> bytes:
        """Remove padding from data."""
        if len(padded_data) < 2:
            return padded_data

        # Read data length from first 2 bytes
        data_len = struct.unpack('>H', padded_data[:2])[0]

        # Extract data (skip 2-byte length prefix)
        return padded_data[2:2 + data_len]

    def should_send_dummy(self) -> bool:
        """Determine if we should send a dummy message."""
        return random.random() < self.dummy_probability

    def generate_dummy_data(self, min_size: int = 100, max_size: int = 1000) -> bytes:
        """Generate random dummy data."""
        size = random.randint(min_size, max_size)
        return os.urandom(size)


# ============================================================================
# SMTP Message Generation
# ============================================================================

class SMTPMessageGenerator:
    """
    Generates realistic-looking SMTP messages to wrap tunnel data.
    """

    # Realistic subject lines
    SUBJECTS = [
        "Re: Your order #{order_id} has shipped",
        "Invoice attached - Account #{account_id}",
        "Meeting notes from {date}",
        "Fwd: Document you requested",
        "Weekly report - Week {week}",
        "RE: Quick question about the project",
        "Updated files attached",
        "Confirmation: Your appointment on {date}",
        "Receipt for your purchase",
        "Action required: Please review",
        "FW: Important update",
        "Re: Follow up on our conversation",
    ]

    # Sender domains (common providers)
    DOMAINS = [
        "gmail.com", "outlook.com", "yahoo.com", "protonmail.com",
        "icloud.com", "mail.com", "hotmail.com"
    ]

    # First names for realistic From headers
    FIRST_NAMES = [
        "John", "Jane", "Michael", "Sarah", "David", "Emily",
        "James", "Emma", "Robert", "Olivia", "William", "Sophia"
    ]

    LAST_NAMES = [
        "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia",
        "Miller", "Davis", "Rodriguez", "Martinez", "Wilson", "Anderson"
    ]

    # Text bodies for the plain text part
    BODY_TEMPLATES = [
        "Please find the attached document.\n\nBest regards",
        "As discussed, here are the files.\n\nThanks",
        "Attached is the information you requested.\n\nRegards",
        "Please review the attached.\n\nThank you",
        "Here's the document.\n\nBest",
    ]

    def __init__(self, from_domain: str = "example.com", to_domain: str = "example.org"):
        """
        Initialize message generator.

        Args:
            from_domain: Domain for sender addresses
            to_domain: Domain for recipient addresses
        """
        self.from_domain = from_domain
        self.to_domain = to_domain
        self._message_counter = 0

    def generate_message_id(self) -> str:
        """Generate a realistic Message-ID."""
        random_part = os.urandom(8).hex()
        timestamp = int(time.time() * 1000) % 1000000
        return f"<{random_part}.{timestamp}@{self.from_domain}>"

    def generate_subject(self) -> str:
        """Generate a realistic subject line."""
        template = random.choice(self.SUBJECTS)
        now = datetime.now()
        return template.format(
            order_id=random.randint(10000, 99999),
            account_id=random.randint(1000, 9999),
            date=now.strftime("%B %d"),
            week=now.isocalendar()[1]
        )

    def generate_sender(self) -> Tuple[str, str]:
        """Generate realistic From name and address."""
        first = random.choice(self.FIRST_NAMES)
        last = random.choice(self.LAST_NAMES)
        name = f"{first} {last}"

        # Generate email variations
        email_styles = [
            f"{first.lower()}.{last.lower()}",
            f"{first.lower()}{last.lower()}",
            f"{first[0].lower()}{last.lower()}",
            f"{first.lower()}{random.randint(1, 99)}",
        ]
        email = f"{random.choice(email_styles)}@{random.choice(self.DOMAINS)}"

        return name, email

    def generate_recipient(self) -> Tuple[str, str]:
        """Generate realistic To address."""
        first = random.choice(self.FIRST_NAMES)
        last = random.choice(self.LAST_NAMES)
        name = f"{first} {last}"
        email = f"{first.lower()}.{last.lower()}@{self.to_domain}"
        return name, email

    def generate_boundary(self) -> str:
        """Generate MIME boundary."""
        return f"----=_Part_{os.urandom(6).hex()}"

    def wrap_tunnel_data(self, tunnel_data: bytes, filename: str = "document.dat") -> Tuple[str, str, str, str]:
        """
        Wrap tunnel data in a realistic MIME email message.

        Returns:
            Tuple of (from_addr, to_addr, subject, message_body)
        """
        from_name, from_addr = self.generate_sender()
        to_name, to_addr = self.generate_recipient()
        subject = self.generate_subject()
        message_id = self.generate_message_id()
        boundary = self.generate_boundary()

        # Current date in RFC 2822 format
        now = datetime.now(timezone.utc)
        date_str = now.strftime("%a, %d %b %Y %H:%M:%S %z")

        # Base64 encode tunnel data (76 char line width per RFC 2045)
        b64_data = base64.b64encode(tunnel_data).decode('ascii')
        b64_lines = [b64_data[i:i+76] for i in range(0, len(b64_data), 76)]
        b64_formatted = '\r\n'.join(b64_lines)

        # Build MIME message
        body_text = random.choice(self.BODY_TEMPLATES)

        message = f"""From: {from_name} <{from_addr}>
To: {to_name} <{to_addr}>
Subject: {subject}
Date: {date_str}
Message-ID: {message_id}
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="{boundary}"

--{boundary}
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

{body_text}

--{boundary}
Content-Type: application/octet-stream
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="{filename}"

{b64_formatted}
--{boundary}--"""

        # Convert to CRLF line endings
        message = message.replace('\n', '\r\n')

        return from_addr, to_addr, subject, message

    def extract_tunnel_data(self, message: str) -> Optional[bytes]:
        """
        Extract tunnel data from MIME message.

        Returns:
            Extracted binary data or None if not found
        """
        try:
            # Find base64 attachment section
            # Look for Content-Transfer-Encoding: base64 followed by data
            lines = message.replace('\r\n', '\n').split('\n')
            in_attachment = False
            b64_lines = []

            for i, line in enumerate(lines):
                if 'Content-Transfer-Encoding: base64' in line:
                    in_attachment = True
                    continue

                if in_attachment:
                    if line.startswith('--'):
                        break
                    if line.strip():
                        b64_lines.append(line.strip())

            if b64_lines:
                b64_data = ''.join(b64_lines)
                return base64.b64decode(b64_data)

            return None
        except Exception:
            return None


# ============================================================================
# SMTP State Machine
# ============================================================================

class SMTPState:
    """SMTP session state machine for protocol compliance."""

    INITIAL = 'initial'
    GREETED = 'greeted'
    TLS_STARTED = 'tls_started'
    AUTHENTICATED = 'authenticated'
    MAIL_FROM = 'mail_from'
    RCPT_TO = 'rcpt_to'
    DATA = 'data'
    QUIT = 'quit'

    # SMTP Response codes
    READY = 220
    CLOSING = 221
    AUTH_SUCCESS = 235
    OK = 250
    START_INPUT = 354
    AUTH_CONTINUE = 334
    TEMP_FAIL = 421
    SYNTAX_ERROR = 500
    COMMAND_UNRECOGNIZED = 502
    BAD_SEQUENCE = 503
    AUTH_REQUIRED = 530
    AUTH_FAILED = 535


# ============================================================================
# Configuration
# ============================================================================

@dataclass
class UserConfig:
    """Per-user configuration."""
    username: str
    secret: str
    whitelist: List[str] = None  # Per-user IP whitelist (empty = allow all)
    logging: bool = True  # Per-user logging

    def __post_init__(self):
        if self.whitelist is None:
            self.whitelist = []


@dataclass
class ServerConfig:
    """Server configuration."""
    host: str = '0.0.0.0'
    port: int = 587
    hostname: str = 'mail.example.com'
    cert_file: str = 'server.crt'
    key_file: str = 'server.key'
    users_file: str = 'users.yaml'  # Path to users configuration
    log_users: bool = True  # Global logging setting (can be overridden per-user)


class IPWhitelist:
    """
    IP address whitelist with CIDR notation support.

    Usage:
        whitelist = IPWhitelist(['192.168.1.0/24', '10.0.0.1'])
        if whitelist.is_allowed('192.168.1.100'):
            # allow connection
    """

    def __init__(self, entries: List[str] = None, name: str = 'IP whitelist'):
        """
        Initialize whitelist.

        Args:
            entries: List of IP addresses or CIDR ranges
                    Empty list = allow all connections
        """
        self.entries = entries or []
        self.name = name
        self._parsed = []
        self._parse_entries()

    def _parse_entries(self):
        """Parse IP entries into ipaddress network objects."""
        for entry in self.entries:
            entry = (entry or '').strip()
            try:
                # Try parsing as network (CIDR notation)
                if '/' in entry:
                    network = ipaddress.ip_network(entry, strict=False)
                    self._parsed.append(network)
                else:
                    # Single IP address
                    addr = ipaddress.ip_address(entry)
                    # Convert to /32 (IPv4) or /128 (IPv6) network
                    if addr.version == 4:
                        network = ipaddress.ip_network(f"{entry}/32")
                    else:
                        network = ipaddress.ip_network(f"{entry}/128")
                    self._parsed.append(network)
            except ValueError as e:
                raise ValueError(
                    f"{self.name} contains invalid IP/CIDR entry: {entry}"
                ) from e

    def is_allowed(self, ip: str) -> bool:
        """
        Check if an IP address is allowed.

        Args:
            ip: IP address to check

        Returns:
            True if allowed (empty whitelist = allow all),
            False if not in whitelist
        """
        # Empty whitelist means allow all
        if not self.entries:
            return True

        try:
            addr = ipaddress.ip_address(ip)

            for network in self._parsed:
                if addr in network:
                    return True

            return False
        except ValueError:
            # Invalid IP address
            return False

    def __bool__(self):
        """Return True if whitelist has entries (is active)."""
        return bool(self.entries)


@dataclass
class ClientConfig:
    """Client configuration."""
    server_host: str = 'localhost'
    server_port: int = 587
    socks_port: int = 1080
    socks_host: str = '127.0.0.1'
    username: str = ''  # Username for multi-user auth
    secret: str = ''
    allow_insecure_no_ca: bool = False


@dataclass
class TunnelConfig:
    """Runtime tunnel behavior shared by client and server."""
    keepalive_interval: float = 0.0  # 0 disables application-level keepalive
    keepalive_timeout: float = 30.0
    reconnect_initial_delay: float = 2.0
    reconnect_max_delay: float = 30.0
    reconnect_jitter: float = 0.2
    connections: int = 1
    connect_timeout: float = 10.0
    adaptive_connections: bool = False
    min_connections: int = 2
    max_connections: int = 16
    scale_up_active_channels: int = 2  # channels per target session
    scale_up_bytes_per_second: int = 131072  # accepted for legacy config; no longer triggers scale-up
    scale_down_idle_seconds: float = 300.0
    scale_down_noise_bytes: int = 65536
    scale_down_noise_window_seconds: float = 300.0
    short_channel_ignore_seconds: float = 2.0
    short_channel_ignore_bytes: int = 65536
    scale_up_min_channel_age_seconds: float = 2.0
    scale_up_min_user_bytes: int = 65536
    session_start_interval_seconds: float = 2.0
    session_start_jitter_seconds: float = 5.0
    reconnect_global_backoff: bool = True
    reconnect_circuit_breaker_failures: int = 10
    reconnect_circuit_breaker_window_seconds: float = 120.0
    reconnect_circuit_breaker_cooldown: float = 300.0
    idle_session_recycle: bool = False
    idle_session_recycle_min_age_seconds: float = 3600.0
    idle_session_recycle_jitter_seconds: float = 900.0
    idle_session_recycle_max_per_cycle: int = 1


@dataclass
class MetricsConfig:
    """Runtime diagnostics for reverse sessions."""
    enabled: bool = True
    log_interval: float = 30.0
    verbose: bool = False


@dataclass
class LoggingConfig:
    """Privacy and event logging behavior."""
    log_destinations: bool = False
    log_session_events: bool = True
    log_metrics: bool = True


@dataclass
class TransportConfig:
    """Transport buffering and socket tuning."""
    read_chunk_size: int = 65535
    drain_bytes: int = 262144  # legacy accepted; writes now drain in owning coroutine
    drain_interval_ms: int = 10  # legacy accepted; no background drain tasks
    socket_send_buffer: int = 0
    socket_recv_buffer: int = 0
    tcp_nodelay: bool = True
    tcp_keepalive: bool = True
    pending_buffer_limit: int = 1048576
    reverse_flow_control: bool = True
    reverse_fair_scheduling: bool = True
    reverse_load_aware_selection: bool = False
    reverse_notsent_lowat: int = 262144
    reverse_tcp_congestion: str = "system"


@dataclass
class PerformanceConfig:
    """Named performance profile."""
    profile: str = 'balanced'


@dataclass
class SMTPConfig:
    """SMTP compatibility knobs."""
    ehlo_name: str = 'tunnel-client.local'


@dataclass
class ReverseListenTLSConfig:
    """TLS server settings for Access Node reverse-listen mode."""
    cert_mode: str = TLS_CERT_MODE_EXISTING
    domain: str = ''
    cert_file: str = ''
    key_file: str = ''
    letsencrypt_email: str = ''
    letsencrypt_challenge: str = 'http-01'
    auto_renew: bool = True


@dataclass
class ReverseMTLSConfig:
    """Optional mTLS settings for reverse mode."""
    enabled: bool = False
    client_ca_cert: str = ''
    client_cert_file: str = ''
    client_key_file: str = ''


@dataclass
class ReverseListenConfig:
    """Access Node reverse listener settings."""
    listen_host: str = '0.0.0.0'
    listen_port: int = 587
    auth_username: str = ''
    auth_secret: str = ''
    auth_secret_file: str = ''
    allowed_dialer_ips: List[str] = None
    tls: ReverseListenTLSConfig = None
    mtls: ReverseMTLSConfig = None

    def __post_init__(self):
        if self.allowed_dialer_ips is None:
            self.allowed_dialer_ips = []
        if self.tls is None:
            self.tls = ReverseListenTLSConfig()
        if self.mtls is None:
            self.mtls = ReverseMTLSConfig()


@dataclass
class ReverseDialTLSConfig:
    """TLS client verification settings for Exit Node reverse-dial mode."""
    verify_mode: str = TLS_VERIFY_SYSTEM_CA
    ca_cert: str = ''
    cert_fingerprint_sha256: str = ''


@dataclass
class ReverseDialConfig:
    """Exit Node reverse dialer settings."""
    access_host: str = ''
    access_port: int = 587
    tls_server_name: str = ''
    auth_username: str = ''
    auth_secret: str = ''
    auth_secret_file: str = ''
    tls: ReverseDialTLSConfig = None
    mtls: ReverseMTLSConfig = None

    def __post_init__(self):
        if self.tls is None:
            self.tls = ReverseDialTLSConfig()
        if self.mtls is None:
            self.mtls = ReverseMTLSConfig()


@dataclass
class StealthConfig:
    """Stealth/traffic shaping configuration."""
    min_delay_ms: int = 50
    max_delay_ms: int = 500
    pad_to_sizes: List[int] = None
    dummy_message_probability: float = 0.1

    def __post_init__(self):
        if self.pad_to_sizes is None:
            self.pad_to_sizes = [4096, 8192, 16384]


def load_config(path: str) -> dict:
    """Load configuration from YAML file."""
    import yaml
    with open(path, 'r') as f:
        return yaml.safe_load(f) or {}


def _as_float(value, default: float, name: str, minimum: float = None) -> float:
    """Parse a numeric config value with a clear validation error."""
    if value is None:
        value = default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number")
    if minimum is not None and parsed < minimum:
        raise ValueError(f"{name} must be >= {minimum:g}")
    return parsed


def _as_port(value, default: int, name: str) -> int:
    """Parse and validate a TCP port."""
    if value is None:
        value = default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    if not 1 <= parsed <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535")
    return parsed


def _as_bool(value, default: bool, name: str) -> bool:
    """Parse a boolean config value."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ('1', 'true', 'yes', 'on'):
            return True
        if lowered in ('0', 'false', 'no', 'off'):
            return False
    raise ValueError(f"{name} must be a boolean")


def _as_int(value, default: int, name: str, minimum: int = None, maximum: int = None) -> int:
    """Parse an integer config value with bounds."""
    if value is None:
        value = default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    if minimum is not None and parsed < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if maximum is not None and parsed > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return parsed


def _as_optional_int(value, default: int, name: str, minimum: int = None, maximum: int = None) -> int:
    """Parse an optional integer config value. 0 disables optional settings."""
    if value is None:
        return default
    return _as_int(value, default, name, minimum, maximum)


def _as_str_list(value, name: str) -> List[str]:
    """Parse a list of strings."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    parsed = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{name} entries must be non-empty strings")
        parsed.append(item.strip())
    return parsed


def validate_ip_whitelist_entries(entries: List[str], name: str) -> List[str]:
    """Validate exact IP and CIDR whitelist entries, returning normalized strings."""
    parsed = _as_str_list(entries, name)
    IPWhitelist(parsed, name)
    return parsed


def load_secret_value(inline_secret: str = '', secret_file: str = '', name: str = 'secret') -> str:
    """Load a secret from either an inline value or a file, preferring the file."""
    if secret_file:
        if not os.path.exists(secret_file):
            raise ValueError(f"{name}_file does not exist: {secret_file}")
        if not os.path.isfile(secret_file):
            raise ValueError(f"{name}_file is not a file: {secret_file}")
        with open(secret_file, 'r', encoding='utf-8') as f:
            secret = f.readline().strip()
        if not secret:
            raise ValueError(f"{name}_file is empty: {secret_file}")
        return secret
    return (inline_secret or '').strip()


def normalize_sha256_fingerprint(value: str) -> str:
    """Normalize a SHA-256 fingerprint to lowercase hex without separators."""
    normalized = (value or '').replace(':', '').replace(' ', '').lower()
    if normalized and (len(normalized) != 64 or any(c not in '0123456789abcdef' for c in normalized)):
        raise ValueError("SHA-256 certificate fingerprint must be 64 hex characters")
    return normalized


def sha256_fingerprint_from_der(cert_der: bytes) -> str:
    """Return lowercase SHA-256 fingerprint for DER certificate bytes."""
    return hashlib.sha256(cert_der).hexdigest()


def sha256_fingerprint_from_pem_file(path: str) -> str:
    """Return SHA-256 fingerprint for the first PEM certificate in a file."""
    with open(path, 'r', encoding='utf-8') as f:
        pem = f.read()
    der = ssl.PEM_cert_to_DER_cert(pem)
    return sha256_fingerprint_from_der(der)


def verify_peer_fingerprint(ssl_object, expected_fingerprint: str) -> bool:
    """Verify the peer certificate fingerprint from a live TLS connection."""
    expected = normalize_sha256_fingerprint(expected_fingerprint)
    if not expected or ssl_object is None:
        return False
    cert_der = ssl_object.getpeercert(binary_form=True)
    if not cert_der:
        return False
    actual = sha256_fingerprint_from_der(cert_der)
    return hmac.compare_digest(actual, expected)


def build_tunnel_config(config_data: dict) -> TunnelConfig:
    """Build TunnelConfig from raw YAML with backward-compatible defaults."""
    tunnel_conf = (config_data or {}).get('tunnel', {}) or {}
    config = TunnelConfig(
        keepalive_interval=_as_float(
            tunnel_conf.get('keepalive_interval'), 0.0,
            'tunnel.keepalive_interval', minimum=0.0
        ),
        keepalive_timeout=_as_float(
            tunnel_conf.get('keepalive_timeout'), 30.0,
            'tunnel.keepalive_timeout', minimum=1.0
        ),
        reconnect_initial_delay=_as_float(
            tunnel_conf.get('reconnect_initial_delay'), 2.0,
            'tunnel.reconnect_initial_delay', minimum=0.1
        ),
        reconnect_max_delay=_as_float(
            tunnel_conf.get('reconnect_max_delay'), 30.0,
            'tunnel.reconnect_max_delay', minimum=0.1
        ),
        reconnect_jitter=_as_float(
            tunnel_conf.get('reconnect_jitter'), 0.2,
            'tunnel.reconnect_jitter', minimum=0.0
        ),
        connections=_as_int(
            tunnel_conf.get('connections'), 1,
            'tunnel.connections', minimum=1
        ),
        connect_timeout=_as_float(
            tunnel_conf.get('connect_timeout'), 10.0,
            'tunnel.connect_timeout', minimum=0.1
        ),
        adaptive_connections=_as_bool(
            tunnel_conf.get('adaptive_connections'), False,
            'tunnel.adaptive_connections'
        ),
        min_connections=_as_int(
            tunnel_conf.get('min_connections'), 2,
            'tunnel.min_connections', minimum=1
        ),
        max_connections=_as_int(
            tunnel_conf.get('max_connections'), 16,
            'tunnel.max_connections', minimum=1
        ),
        scale_up_active_channels=_as_int(
            tunnel_conf.get('scale_up_active_channels'), 2,
            'tunnel.scale_up_active_channels', minimum=1
        ),
        scale_up_bytes_per_second=_as_int(
            tunnel_conf.get('scale_up_bytes_per_second'), 131072,
            'tunnel.scale_up_bytes_per_second', minimum=1
        ),
        scale_down_idle_seconds=_as_float(
            tunnel_conf.get('scale_down_idle_seconds'), 300.0,
            'tunnel.scale_down_idle_seconds', minimum=1.0
        ),
        scale_down_noise_bytes=_as_int(
            tunnel_conf.get('scale_down_noise_bytes'), 65536,
            'tunnel.scale_down_noise_bytes', minimum=0
        ),
        scale_down_noise_window_seconds=_as_float(
            tunnel_conf.get('scale_down_noise_window_seconds'), 300.0,
            'tunnel.scale_down_noise_window_seconds', minimum=1.0
        ),
        short_channel_ignore_seconds=_as_float(
            tunnel_conf.get('short_channel_ignore_seconds'), 2.0,
            'tunnel.short_channel_ignore_seconds', minimum=0.0
        ),
        short_channel_ignore_bytes=_as_int(
            tunnel_conf.get('short_channel_ignore_bytes'), 65536,
            'tunnel.short_channel_ignore_bytes', minimum=0
        ),
        scale_up_min_channel_age_seconds=_as_float(
            tunnel_conf.get('scale_up_min_channel_age_seconds'), 2.0,
            'tunnel.scale_up_min_channel_age_seconds', minimum=0.0
        ),
        scale_up_min_user_bytes=_as_int(
            tunnel_conf.get('scale_up_min_user_bytes'), 65536,
            'tunnel.scale_up_min_user_bytes', minimum=0
        ),
        session_start_interval_seconds=_as_float(
            tunnel_conf.get('session_start_interval_seconds'), 2.0,
            'tunnel.session_start_interval_seconds', minimum=0.0
        ),
        session_start_jitter_seconds=_as_float(
            tunnel_conf.get('session_start_jitter_seconds'), 5.0,
            'tunnel.session_start_jitter_seconds', minimum=0.0
        ),
        reconnect_global_backoff=_as_bool(
            tunnel_conf.get('reconnect_global_backoff'), True,
            'tunnel.reconnect_global_backoff'
        ),
        reconnect_circuit_breaker_failures=_as_int(
            tunnel_conf.get('reconnect_circuit_breaker_failures'), 10,
            'tunnel.reconnect_circuit_breaker_failures', minimum=1
        ),
        reconnect_circuit_breaker_window_seconds=_as_float(
            tunnel_conf.get('reconnect_circuit_breaker_window_seconds'), 120.0,
            'tunnel.reconnect_circuit_breaker_window_seconds', minimum=1.0
        ),
        reconnect_circuit_breaker_cooldown=_as_float(
            tunnel_conf.get('reconnect_circuit_breaker_cooldown'), 300.0,
            'tunnel.reconnect_circuit_breaker_cooldown', minimum=1.0
        ),
        idle_session_recycle=_as_bool(
            tunnel_conf.get('idle_session_recycle'), False,
            'tunnel.idle_session_recycle'
        ),
        idle_session_recycle_min_age_seconds=_as_float(
            tunnel_conf.get('idle_session_recycle_min_age_seconds'), 3600.0,
            'tunnel.idle_session_recycle_min_age_seconds', minimum=1.0
        ),
        idle_session_recycle_jitter_seconds=_as_float(
            tunnel_conf.get('idle_session_recycle_jitter_seconds'), 900.0,
            'tunnel.idle_session_recycle_jitter_seconds', minimum=0.0
        ),
        idle_session_recycle_max_per_cycle=_as_int(
            tunnel_conf.get('idle_session_recycle_max_per_cycle'), 1,
            'tunnel.idle_session_recycle_max_per_cycle', minimum=1
        ),
    )
    if config.reconnect_max_delay < config.reconnect_initial_delay:
        raise ValueError("tunnel.reconnect_max_delay must be >= tunnel.reconnect_initial_delay")
    if config.max_connections < config.min_connections:
        raise ValueError("tunnel.max_connections must be >= tunnel.min_connections")
    if config.connections > 24:
        logger.warning("tunnel.connections > 24 is not recommended without explicit testing")
    if config.max_connections > 24:
        logger.warning("tunnel.max_connections > 24 is not recommended without explicit testing")
    return config


def build_metrics_config(config_data: dict) -> MetricsConfig:
    """Build metrics logging config with production-safe defaults."""
    metrics_conf = (config_data or {}).get('metrics', {}) or {}
    return MetricsConfig(
        enabled=_as_bool(metrics_conf.get('enabled'), True, 'metrics.enabled'),
        log_interval=_as_float(
            metrics_conf.get('log_interval'), 30.0,
            'metrics.log_interval', minimum=1.0
        ),
        verbose=_as_bool(metrics_conf.get('verbose'), False, 'metrics.verbose'),
    )


def build_logging_config(config_data: dict) -> LoggingConfig:
    """Build privacy/event logging config."""
    logging_conf = (config_data or {}).get('logging', {}) or {}
    return LoggingConfig(
        log_destinations=_as_bool(
            logging_conf.get('log_destinations'), False,
            'logging.log_destinations'
        ),
        log_session_events=_as_bool(
            logging_conf.get('log_session_events'), True,
            'logging.log_session_events'
        ),
        log_metrics=_as_bool(
            logging_conf.get('log_metrics'), True,
            'logging.log_metrics'
        ),
    )


def build_performance_config(config_data: dict) -> PerformanceConfig:
    """Build named performance profile config."""
    performance_conf = (config_data or {}).get('performance', {}) or {}
    profile = (performance_conf.get('profile', 'balanced') or 'balanced').strip().lower()
    if profile not in ('compatibility', 'balanced', 'throughput'):
        raise ValueError("performance.profile must be compatibility, balanced, or throughput")
    return PerformanceConfig(profile=profile)


def build_transport_config(config_data: dict) -> TransportConfig:
    """Build transport tuning; reverse FC1 is negotiated independently."""
    transport_conf = (config_data or {}).get('transport', {}) or {}
    performance = build_performance_config(config_data)
    if performance.profile == 'compatibility':
        defaults = {
            'read_chunk_size': 32768,
            'drain_bytes': 65536,
            'drain_interval_ms': 0,
            'socket_send_buffer': 0,
            'socket_recv_buffer': 0,
            'pending_buffer_limit': 1048576,
        }
    elif performance.profile == 'throughput':
        defaults = {
            'read_chunk_size': 65535,
            'drain_bytes': 1048576,
            'drain_interval_ms': 25,
            'socket_send_buffer': 0,
            'socket_recv_buffer': 0,
            'pending_buffer_limit': 4194304,
        }
    else:
        defaults = {
            'read_chunk_size': 65535,
            'drain_bytes': 262144,
            'drain_interval_ms': 10,
            'socket_send_buffer': 0,
            'socket_recv_buffer': 0,
            'pending_buffer_limit': 1048576,
        }

    congestion = transport_conf.get("reverse_tcp_congestion", "system")
    if not isinstance(congestion, str) or not 1 <= len(congestion) <= 15 or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in congestion):
        raise ValueError("transport.reverse_tcp_congestion must be system or a Linux congestion algorithm name")

    return TransportConfig(
        read_chunk_size=_as_int(
            transport_conf.get('read_chunk_size'), defaults['read_chunk_size'],
            'transport.read_chunk_size', minimum=1024, maximum=65535
        ),
        drain_bytes=_as_int(
            transport_conf.get('drain_bytes'), defaults['drain_bytes'],
            'transport.drain_bytes', minimum=1
        ),
        drain_interval_ms=_as_int(
            transport_conf.get('drain_interval_ms'), defaults['drain_interval_ms'],
            'transport.drain_interval_ms', minimum=0
        ),
        socket_send_buffer=_as_optional_int(
            transport_conf.get('socket_send_buffer'), defaults['socket_send_buffer'],
            'transport.socket_send_buffer', minimum=0
        ),
        socket_recv_buffer=_as_optional_int(
            transport_conf.get('socket_recv_buffer'), defaults['socket_recv_buffer'],
            'transport.socket_recv_buffer', minimum=0
        ),
        tcp_nodelay=_as_bool(
            transport_conf.get('tcp_nodelay'), True,
            'transport.tcp_nodelay'
        ),
        tcp_keepalive=_as_bool(
            transport_conf.get('tcp_keepalive'), True,
            'transport.tcp_keepalive'
        ),
        pending_buffer_limit=_as_int(
            transport_conf.get('pending_buffer_limit'), defaults['pending_buffer_limit'],
            'transport.pending_buffer_limit', minimum=65536
        ),
        reverse_flow_control=_as_bool(transport_conf.get('reverse_flow_control'), True, 'transport.reverse_flow_control'),
        reverse_fair_scheduling=_as_bool(transport_conf.get('reverse_fair_scheduling'), True, 'transport.reverse_fair_scheduling'),
        reverse_load_aware_selection=_as_bool(transport_conf.get('reverse_load_aware_selection'), False, 'transport.reverse_load_aware_selection'),
        reverse_notsent_lowat=_as_int(transport_conf.get('reverse_notsent_lowat'), 262144, 'transport.reverse_notsent_lowat', minimum=0, maximum=4194304),
        reverse_tcp_congestion=congestion,
    )


def format_destination(host: str, port: int, logging_config: LoggingConfig = None) -> str:
    """Return a destination string, redacting host/IP by default."""
    logging_config = logging_config or LoggingConfig()
    if logging_config.log_destinations:
        return f"{host}:{port}"
    return "[redacted]"


def get_client_mode(config_data: dict) -> str:
    """Return client mode with backward-compatible default."""
    client_conf = (config_data or {}).get('client', {}) or {}
    mode = client_conf.get('mode', MODE_NORMAL) or MODE_NORMAL
    if mode not in (MODE_NORMAL, MODE_REVERSE_LISTEN):
        raise ValueError("client.mode must be normal or reverse-listen")
    return mode


def get_server_mode(config_data: dict) -> str:
    """Return server mode with backward-compatible default."""
    server_conf = (config_data or {}).get('server', {}) or {}
    mode = server_conf.get('mode', MODE_NORMAL) or MODE_NORMAL
    if mode not in (MODE_NORMAL, MODE_REVERSE_DIAL):
        raise ValueError("server.mode must be normal or reverse-dial")
    return mode


def build_reverse_listen_config(config_data: dict) -> ReverseListenConfig:
    """Build reverse-listen config from nested or legacy-flat client keys."""
    client_conf = (config_data or {}).get('client', {}) or {}
    reverse_conf = client_conf.get('reverse', {}) or {}
    tls_conf = reverse_conf.get('tls', client_conf.get('reverse_tls', {}) or {}) or {}
    mtls_conf = reverse_conf.get('mtls', client_conf.get('reverse_mtls', {}) or {}) or {}

    cert_mode = tls_conf.get('cert_mode', TLS_CERT_MODE_EXISTING) or TLS_CERT_MODE_EXISTING
    if cert_mode in ('letsencrypt-http', 'letsencrypt-dns'):
        cert_mode = TLS_CERT_MODE_LETSENCRYPT
    if cert_mode not in (TLS_CERT_MODE_LETSENCRYPT, TLS_CERT_MODE_EXISTING, TLS_CERT_MODE_PRIVATE_CA):
        raise ValueError("client.reverse.tls.cert_mode must be letsencrypt, existing, or private-ca")

    challenge = tls_conf.get('letsencrypt_challenge', 'http-01') or 'http-01'
    if challenge not in ('http-01', 'dns-01', 'manual'):
        raise ValueError("client.reverse.tls.letsencrypt_challenge must be http-01, dns-01, or manual")

    tls = ReverseListenTLSConfig(
        cert_mode=cert_mode,
        domain=tls_conf.get('domain', '') or '',
        cert_file=tls_conf.get('cert_file', '') or '',
        key_file=tls_conf.get('key_file', '') or '',
        letsencrypt_email=tls_conf.get('letsencrypt_email', '') or '',
        letsencrypt_challenge=challenge,
        auto_renew=_as_bool(tls_conf.get('auto_renew'), True, 'client.reverse.tls.auto_renew'),
    )

    mtls = ReverseMTLSConfig(
        enabled=_as_bool(mtls_conf.get('enabled'), False, 'client.reverse.mtls.enabled'),
        client_ca_cert=mtls_conf.get('client_ca_cert', '') or '',
    )

    config = ReverseListenConfig(
        listen_host=reverse_conf.get('listen_host', client_conf.get('reverse_listen_host', '0.0.0.0')) or '0.0.0.0',
        listen_port=_as_port(
            reverse_conf.get('listen_port', client_conf.get('reverse_listen_port')),
            587,
            'client.reverse.listen_port'
        ),
        auth_username=reverse_conf.get('auth_username', client_conf.get('username', '')) or '',
        auth_secret=reverse_conf.get('auth_secret', client_conf.get('secret', '')) or '',
        auth_secret_file=reverse_conf.get('auth_secret_file', client_conf.get('secret_file', '')) or '',
        allowed_dialer_ips=validate_ip_whitelist_entries(
            reverse_conf.get('allowed_dialer_ips', client_conf.get('reverse_allowed_dialer_ips')),
            'client.reverse.allowed_dialer_ips'
        ),
        tls=tls,
        mtls=mtls,
    )
    config.auth_secret = load_secret_value(config.auth_secret, config.auth_secret_file, 'client.reverse.auth_secret')
    return config


def build_reverse_dial_config(config_data: dict) -> ReverseDialConfig:
    """Build reverse-dial config from nested or legacy-flat server keys."""
    server_conf = (config_data or {}).get('server', {}) or {}
    reverse_conf = server_conf.get('reverse', {}) or {}
    tls_conf = reverse_conf.get('tls', {}) or {}
    mtls_conf = reverse_conf.get('mtls', server_conf.get('reverse_mtls', {}) or {}) or {}

    verify_mode = tls_conf.get('verify_mode', 'system-ca') or 'system-ca'
    legacy_ca = server_conf.get('reverse_ca_cert')
    legacy_fingerprint = server_conf.get('reverse_cert_fingerprint_sha256')
    if legacy_ca and verify_mode == 'system-ca':
        verify_mode = TLS_VERIFY_PRIVATE_CA
    if legacy_fingerprint:
        verify_mode = TLS_VERIFY_FINGERPRINT

    if verify_mode not in (TLS_VERIFY_SYSTEM_CA, TLS_VERIFY_PRIVATE_CA, TLS_VERIFY_FINGERPRINT):
        raise ValueError("server.reverse.tls.verify_mode must be system-ca, private-ca, or fingerprint")

    tls = ReverseDialTLSConfig(
        verify_mode=verify_mode,
        ca_cert=tls_conf.get('ca_cert', legacy_ca or '') or '',
        cert_fingerprint_sha256=normalize_sha256_fingerprint(
            tls_conf.get('cert_fingerprint_sha256', legacy_fingerprint or '') or ''
        ),
    )

    mtls = ReverseMTLSConfig(
        enabled=_as_bool(mtls_conf.get('enabled'), False, 'server.reverse.mtls.enabled'),
        client_cert_file=mtls_conf.get('client_cert_file', '') or '',
        client_key_file=mtls_conf.get('client_key_file', '') or '',
    )

    access_host = reverse_conf.get('access_host', server_conf.get('reverse_client_host', '')) or ''
    tls_server_name = reverse_conf.get('tls_server_name', server_conf.get('reverse_tls_server_name', access_host)) or access_host

    config = ReverseDialConfig(
        access_host=access_host,
        access_port=_as_port(
            reverse_conf.get('access_port', server_conf.get('reverse_client_port')),
            587,
            'server.reverse.access_port'
        ),
        tls_server_name=tls_server_name,
        auth_username=reverse_conf.get('auth_username', server_conf.get('reverse_username', '')) or '',
        auth_secret=reverse_conf.get('auth_secret', server_conf.get('reverse_secret', '')) or '',
        auth_secret_file=reverse_conf.get('auth_secret_file', server_conf.get('reverse_secret_file', '')) or '',
        tls=tls,
        mtls=mtls,
    )
    config.auth_secret = load_secret_value(config.auth_secret, config.auth_secret_file, 'server.reverse.auth_secret')
    return config


def build_smtp_config(config_data: dict) -> SMTPConfig:
    """Build SMTPConfig from raw YAML with backward-compatible defaults."""
    smtp_conf = (config_data or {}).get('smtp', {}) or {}
    ehlo_name = smtp_conf.get('ehlo_name', SMTPConfig().ehlo_name) or SMTPConfig().ehlo_name
    if not isinstance(ehlo_name, str):
        raise ValueError("smtp.ehlo_name must be a string")
    ehlo_name = ehlo_name.strip()
    if not ehlo_name:
        raise ValueError("smtp.ehlo_name must not be empty")
    return SMTPConfig(ehlo_name=ehlo_name)


def validate_tcp_port(value, default: int, name: str) -> int:
    """Public wrapper for port validation used by config checks."""
    return _as_port(value, default, name)


def load_users(path: str) -> Dict[str, UserConfig]:
    """
    Load users from YAML file.

    Args:
        path: Path to users.yaml

    Returns:
        Dict of {username: UserConfig}
    """
    import yaml

    try:
        with open(path, 'r') as f:
            data = yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {}

    users = {}
    users_data = data.get('users', {})

    for username, user_data in users_data.items():
        if isinstance(user_data, dict):
            users[username] = UserConfig(
                username=username,
                secret=user_data.get('secret', ''),
                whitelist=user_data.get('whitelist', []),
                logging=user_data.get('logging', True)
            )
        elif isinstance(user_data, str):
            # Simple format: username: secret
            users[username] = UserConfig(
                username=username,
                secret=user_data,
                whitelist=[],
                logging=True
            )

    return users


def save_users(path: str, users: Dict[str, UserConfig]):
    """
    Save users to YAML file.

    Args:
        path: Path to users.yaml
        users: Dict of {username: UserConfig}
    """
    lines = ["# SMTP Tunnel Users", "# Managed by smtp-tunnel-adduser", "", "users:"]

    for username, user in users.items():
        lines.append(f"  {username}:")
        lines.append(f"    secret: {user.secret}")
        lines.append(f"    logging: {str(user.logging).lower()}")

        if user.whitelist:
            lines.append("    whitelist:")
            for ip in user.whitelist:
                lines.append(f"      - {ip}")
        else:
            lines.append("    # whitelist:")
            lines.append("    #   - 192.168.1.100")
            lines.append("    #   - 10.0.0.0/8")

        lines.append("")

    with open(path, 'w') as f:
        f.write('\n'.join(lines))


# ============================================================================
# Utilities
# ============================================================================

class FrameBuffer:
    """
    Buffer for accumulating and parsing tunnel messages.
    Handles partial reads and message boundaries.
    """

    def __init__(self):
        self.buffer = b''

    def append(self, data: bytes):
        """Add data to buffer."""
        self.buffer += data

    def get_messages(self) -> List[TunnelMessage]:
        """
        Extract complete messages from buffer.
        Returns list of messages, updates buffer to contain remainder.
        """
        messages = []

        while len(self.buffer) >= TunnelMessage.HEADER_SIZE:
            try:
                # Peek at payload length
                _, _, _, payload_len = struct.unpack(
                    '>BBHH', self.buffer[:TunnelMessage.HEADER_SIZE]
                )
                total_len = TunnelMessage.HEADER_SIZE + payload_len

                if len(self.buffer) < total_len:
                    break  # Wait for more data

                msg, remaining = TunnelMessage.deserialize(self.buffer)
                messages.append(msg)
                self.buffer = remaining

            except ValueError:
                break

        return messages

    def clear(self):
        """Clear the buffer."""
        self.buffer = b''


class AsyncQueue:
    """Simple async queue wrapper for message passing."""

    def __init__(self, maxsize: int = 0):
        self._queue = asyncio.Queue(maxsize=maxsize)

    async def put(self, item):
        await self._queue.put(item)

    async def get(self):
        return await self._queue.get()

    def put_nowait(self, item):
        self._queue.put_nowait(item)

    def get_nowait(self):
        return self._queue.get_nowait()

    def empty(self) -> bool:
        return self._queue.empty()

    def qsize(self) -> int:
        return self._queue.qsize()

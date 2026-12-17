# SMTP Tunnel Proxy — Technical reference

Current application version: **1.3.3**. The release preparation changes installer documentation, tests and an opt-in install profile; the three application modules are unchanged from the evaluated 1.3.3 commit. See [README](README.md) for install commands, [CHANGELOG](CHANGELOG.md) for history and [BENCHMARKS](docs/BENCHMARKS.md) for measurement limits.

## Architecture and address families

Normal mode: `client.py` initiates authenticated TCP/TLS connections to `server.py` and provides local SOCKS5. Reverse mode: `server.py` initiates connections to the `client.py` Access listener. The Access still serves SOCKS5 and the Exit still opens destination TCP connections. Connection initiation is independent of the direction of user data.

`asyncio.open_connection` and `asyncio.start_server` use the configured host; the wire protocol is not IPv4- or IPv6-specific. Normal listener `server.host` and reverse listener `client.reverse.listen_host` select the binding. `0.0.0.0` is IPv4, `::` is IPv6. Neither means a guaranteed dual-stack listener. The dial host may resolve through DNS A or AAAA; reverse supports a separate `server.reverse.tls_server_name` for certificate identity. An IPv6 literal in a host field is quoted without brackets. IP/CIDR allowlists accept both families; entries must match the actual peer source family. Do not assume an IPv4 allowlist entry matches an IPv4-mapped IPv6 address.

SOCKS5 accepts TCP CONNECT using IPv4, domain and IPv6 address types. The egress host resolves/opens destination connections. The SOCKS5 listener negotiates no authentication, so access to that port must be restricted. BIND, UDP ASSOCIATE and IP packet forwarding are outside scope.

## Active wire protocol

The connection starts with an SMTP-like text handshake including EHLO and STARTTLS, followed by authentication inside TLS and a binary-mode negotiation. After binary negotiation the stream is not ordinary SMTP mail. TLS server roles are the normal Server or reverse Access. TLS client roles are the normal Client or reverse Exit.

The active frame header is 5 bytes, big-endian (`>BHH`):

| Field | Size | Meaning |
|---|---:|---|
| Type | 1 byte | Frame type |
| Channel ID | 2 bytes | 0 for session keepalive, 1–65535 for channel frames |
| Payload length | 2 bytes | Maximum 65,535 bytes |

| Type | Frame |
|---|---|
| 0x01 | DATA |
| 0x02 | CONNECT |
| 0x03 | CONNECT_OK |
| 0x04 | CONNECT_FAIL |
| 0x05 | CLOSE |
| 0x06 | KEEPALIVE |
| 0x07 | KEEPALIVE_ACK |
| 0x08 | WINDOW_UPDATE (negotiated FC1 only) |

CONNECT payload: one-byte UTF-8 host length, host bytes, two-byte big-endian port. Frame parsing validates type, ID, length and CONNECT structure. Binary framing avoids per-DATA SMTP command round trips; actual throughput is also constrained by CPU, TLS, queues, congestion control, target behavior and path quality.

### Reverse FC1 (introduced in 1.3.2)

After authenticated TLS, an enabled Access advertises `STP-FC1` in the AUTH success response. An enabled Exit requests `BINARY FC1`, and the Access confirms FC1 in its binary response. Legacy peers or disabled FC1 negotiate legacy framing. Normal mode retains legacy framing. The FC1 wire format is unchanged in 1.3.3.

Each direction starts with 2 MiB of implicit send/receive credit per channel. A receiver decrements credit before queueing and returns it after writing/draining to its local target or application stream. WINDOW_UPDATE contains a positive four-byte big-endian credit increment. Updates are batched (256 KiB threshold, or when the remaining receive credit is low); credit cannot exceed the initial window. `drain()` does not imply the final application has consumed the bytes. A per-channel receive worker processes DATA and ordered remote CLOSE independently of other channels in the session. Bad credit/window metadata is a protocol error.

FC1 has a limit of 16 active/pending channels per session. Up to 32 MiB per session can be represented by inbound credit-backed payload queues, in addition to Python object overhead, queued sends, TLS/kernel buffers and destination sockets. This is **not a whole-process memory limit**. A burst beyond available capacity may be rejected. FC1 has full-close semantics; TCP half-close is not a negotiated feature.

### Reverse fair scheduler (1.3.3)

When FC1 and `reverse_fair_scheduling` are enabled locally, the sending ChannelFlow uses DATA chunks of at most 16 KiB. One per-session coroutine owns the frame writer. It preserves FIFO order within a channel and serves eligible heads round-robin, with at most four consecutive control selections while DATA is pending. Control frames do not overtake earlier DATA in the same channel. Admission is limited to 128 submitted frames; each producer awaits its own completion. Cancellation removes unsent frames and a failed/closed session resolves pending waiters and cancels the writer.

The approach is local to a peer: it does not add frame types, reassemble streams across sessions, resume lost TCP flows or require a new handshake capability. TCP ordered delivery still imposes head-of-line blocking within each session. A write/drain can stall the shared sender. This is not a full implementation of FQ-CoDel or QUIC.

## Session pool and scaling

A channel is assigned to one healthy session, normally with least occupancy and earlier-session tie preference. The experimental `reverse_load_aware_selection` adds a bounded local queue/recent-payload penalty; local signals do not measure true remote downlink quality. It is disabled by default because mixed-load trials showed regressions.

Adaptive mode targets `min_connections` through `max_connections`, launches sessions with stagger and jitter, and increases target when real active channel count exceeds `target * scale_up_active_channels` and the current target is connected. `scale_up_bytes_per_second` remains parseable but is not an expansion trigger. Short low-byte channels and keepalives are distinguished from real user activity. Ordinary scale-down requires zero active channels and sufficient idle time; long-lived channels may hold the target high. Idle recycle is off by default. The implementation does not migrate live channels; disconnection interrupts affected TCP flows. Pending connect accounting includes the handshake, and canceled opening reservations are released.

Reverse dial reconnect uses bounded exponential backoff and configurable global/circuit-breaker behavior. The installer preset starts with adaptive 4–8 sessions and a fixed-mode fallback of 8, but generic defaults and explicit existing configs remain unchanged. Keepalive interval/timeout 90/240 seconds are profile settings, not universal network requirements.

## TCP tuning and observability

The Linux reverse tunnel socket, not every socket on the host, supports optional TCP_NOTSENT_LOWAT and TCP_CONGESTION settings:

| Key under `transport` | Default | Interpretation |
|---|---|---|
| `reverse_flow_control` | `true` | Negotiate FC1 with a compatible peer |
| `reverse_fair_scheduling` | `true` | Use the local scheduler for FC1 |
| `reverse_load_aware_selection` | `false` | Experimental placement heuristic |
| `reverse_notsent_lowat` | `262144` | Threshold for unsent TCP backlog; 0 leaves OS setting unchanged |
| `reverse_tcp_congestion` | `system` | Preserve installed system choice or request an available algorithm |

Unsupported socket options warn and log actual values when readable. LOWAT is not a hard total send-queue cap, congestion window or throughput limit. Explicit legacy drain keys are accepted for compatibility; they do not restore the old delayed-drain behavior. Socket send/receive buffer value 0 leaves OS autotuning in place. Changing scheduler/LOWAT config is not equivalent to rolling back all code changes. No global sysctl changes are made by the runtime.

Concise `Reverse status` metrics can be used with `metrics.enabled: true`, `log_interval: 30`, `verbose: false`. Per-session details can be enabled temporarily; destination redaction does not make the entire log anonymous.

| Metric | Interpretation |
|---|---|
| `active`, `connecting`, `target`, `active_channels` | Pool/session/channel state |
| `failures`, `disconnects` | Process-lifetime counters, may include intentional stops |
| `user_total_mbps` | Application byte throughput in both directions over interval; not TCP delivery |
| `tcp_sampled`, `tcp_matched` | Socket samples and valid matching-lifetime counter pairs |
| `tcp_sent_delta`, `tcp_retrans_delta`, `tcp_retrans_pct` | Local transmitted bytes and retransmitted bytes over matching intervals; ratio is null if no bytes sent |
| `tcp_rtt_median_ms` | Median local smoothed TCP RTT for sampled sockets, not end-user RTT |
| `tcp_max_notsent`, `tcp_max_write_buffer` | Maximum current queue snapshots across sampled sockets, not continuous peaks |
| `tcp_rwnd_limited_delta_us`, `tcp_sndbuf_limited_delta_us` | Matching socket interval time counters summed across sockets |
| `fair_senders`, `fair_queued_bytes` | Live scheduler count and currently queued bytes |
| `fair_queue_peak_bytes`, `fair_queue_wait_max_ms`, `fair_write_drain_max_ms` | Maximum of current live sender lifetime high-water marks; not per-interval percentiles |

Linux TCP_INFO fields are length-guarded. New/reset/disappearing sockets are excluded from interval differences; compare coverage before calculating aggregate ratios. Never sum cumulative counters across successive samples. Retransmitted-byte fraction is not a measured packet-loss rate and may include spurious retransmissions. Compare application performance separately.

## Configuration, lifecycle and recovery

Runtime files: `/opt/smtp-tunnel/{client,server,common}.py`, venv under `/opt/smtp-tunnel/venv`, active config `/etc/smtp-tunnel/config.yaml`, normal user database `users.yaml`, reverse shared secret and certificate paths as configured. `config.yaml` in the repository is an example, not a live credential store. `--check` validates the role-specific config without starting the listener.

The installer creates a systemd unit with network-online ordering, `Restart=always` and `RestartSec=5`. It enables the service unless `--skip-start` is selected; enabling may need verification on a specific host. Code-only `smtp-tunnel-update` stages a pinned snapshot, validates the role/config, saves previous code, and performs a restart with health check and rollback. It does not modify live config, certificates, firewall, users or unit. A successful process health check does not prove a working peer connection. Installer migrations, unlike the updater, may alter requested settings. For custom layouts inspect and adapt the update procedure.

A systemd service restart is different from a host reboot. Any reboot closes active channels; recovery requires DNS, routes, network, persistent firewall and dependent application services to be ready. External health automation should not restart a healthy tunnel merely because an unrelated external IP check changes.

## Security model and limits

TLS transports the active binary frames and uses TLS 1.2+ listener contexts. HMAC-SHA256 authentication with a timestamp (and username in the multi-user form) proves knowledge of a shared secret. Timestamp freshness bounds token age; it is not a proof of replay prevention within the acceptance window. Legacy cryptography/helper code is not a second encryption layer for the active binary stream. No independent security audit is claimed.

Normal Client uses system trust or a configured CA; an explicitly enabled insecure normal-mode setting is unsafe. Reverse Exit supports system CA, private CA, or a deliberately pinned SHA-256 certificate fingerprint (pinning replaces CA/hostname verification). Validate the peer identity and protect private keys; mTLS is not implemented. Use source-IP restrictions and firewall rules where appropriate. The SOCKS5 listener itself is unauthenticated. Destination traffic beyond the Exit has the security properties of the application's own protocol. TLS fingerprinting and network-level traffic analysis remain possible. See [SECURITY.md](SECURITY.md).

## Testing and references

Local tests use real TCP/TLS across IPv4/IPv6 loopback with data integrity checks; installer and updater tests isolate system actions. The previous comparative relay tests used separate processes and an application relay that terminates TCP, not a WAN loss emulator. Details and limited anonymized real-world observations are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

Design references: [asyncio streams](https://docs.python.org/3/library/asyncio-stream.html), [Linux TCP sysctl documentation](https://docs.kernel.org/networking/ip-sysctl.html), [tcp(7)](https://man7.org/linux/man-pages/man7/tcp.7.html), [RFC 8290](https://www.rfc-editor.org/rfc/rfc8290.html) (fair queueing inspiration, not implemented as-is), [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) (alternative transport, not implemented), and [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438.html) (CUBIC).

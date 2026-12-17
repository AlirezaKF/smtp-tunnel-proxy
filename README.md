# SMTP Tunnel Proxy

**Current release: 1.3.3** · [راهنمای فارسی](README-fa.md) · [Technical documentation](TECHNICAL.md) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/AlirezaKF/smtp-tunnel-proxy/releases)

SMTP Tunnel Proxy is a Python TCP proxy with a local SOCKS5 listener, authenticated STARTTLS and persistent binary-framed connections. It supports normal and reverse connection topologies over IPv4 and IPv6. Version 1.3.3 improves reverse-mode scheduling and TCP queue control without changing the FC1 wire protocol.

This is a TCP proxy, not a general IP VPN or an SMTP mail server. It does not support SOCKS5 UDP ASSOCIATE, and it does not guarantee performance, privacy from traffic analysis, or reachability on every network. Operate it only where authorized.

## Choose a topology

```text
Normal mode
Application -> local SOCKS5 -> Client -- TCP/TLS --> Server -> TCP destination
Reverse mode
Application -> local SOCKS5 -> Access Node <--- TCP/TLS -- Exit Node -> TCP destination
                                         Exit initiates the connection
```

| Role | Program | Configuration | Listener |
|---|---|---|---|
| Normal client | client.py | client.mode: normal | Local SOCKS5 |
| Normal server | server.py | server.mode: normal | Tunnel TCP port |
| Reverse Access Node | client.py | client.mode: reverse-listen | SOCKS5 + tunnel TCP port |
| Reverse Exit Node | server.py | server.mode: reverse-dial | No inbound tunnel listener required |

In reverse mode the Access Node holds the TLS certificate/key; the Exit Node verifies it. Sessions carry traffic in both directions regardless of which endpoint initiated TCP.

## Requirements and IP families

- Linux with systemd (installer targets Ubuntu/Debian), Python 3.8 or newer accepted by the installer; use a maintained Python version, preferably 3.11+.
- A reachable listener and valid certificate for the chosen TLS name. DNS, routing, firewall and provider policies must allow that path.
- An application or VPN frontend that can forward TCP connections to SOCKS5. The local SOCKS5 listener has no client authentication: keep it loopback-only or otherwise strictly restrict access.

The outer tunnel and the destination connection are separate address-family choices. An IPv4 outer tunnel may reach IPv6 destinations if the Exit has IPv6 connectivity, and vice versa.

| Desired outer connection | Listener address (`--listen-host`) | Dial address |
|---|---|---|
| IPv4 | `0.0.0.0` or specific local IPv4 | hostname with A record, or IPv4 literal in reverse mode |
| IPv6 | `::` or specific local IPv6 | hostname with AAAA record, or IPv6 literal in reverse mode |

Do not assume that an IPv6 wildcard listener accepts IPv4, or that a dual-record hostname automatically selects the best path. Choose a matching address family and verify the listening socket with `ss -ltn`. To serve both families, plan and verify separate bindings/instances; automatic dual-stack listening is not guaranteed by the installer. TLS hostname verification is independent of routing: use a DNS name covered by the certificate. For an explicit reverse dial IP, keep `--reverse-domain` set to the certificate's DNS name. Use unbracketed IPv6 literals in the YAML host fields (quote the string).

All addresses below are examples or placeholders. `192.0.2.0/24` and `2001:db8::/32` are documentation ranges, not real endpoints. The examples use the project's public repository URL, not any deployment's private information.

## Fresh installation

On each Linux host, install Git if needed, then obtain a fixed release. Inspect the installer before executing it with privileges.

```bash
git clone --branch v1.3.3 --single-branch https://github.com/AlirezaKF/smtp-tunnel-proxy.git
cd smtp-tunnel-proxy
```

For existing installations, use the [code-only update procedure](#update-without-reinstalling) instead. Do not delete `/etc/smtp-tunnel` to upgrade. Installer migrations are explicit and may restart the service.

### Normal mode

On the normal Server (example IPv4 listener):

```bash
sudo bash install.sh --role server --hostname mail.example.com \
  --listen-host 0.0.0.0 --listen-port 587 --export-client-package
```

Replace the example hostname. For IPv6, choose `--listen-host '::'` and configure the matching DNS record. The installer can generate a private CA and certificate. Follow the interactive prompts; if no user package was created, use:

```bash
sudo smtp-tunnel-adduser example-user --output-dir /root
sudo systemctl restart smtp-tunnel
```

Transfer the generated client package securely to the normal Client. It contains user credentials; do not publish it. Then on the Client:

```bash
sudo bash install.sh --role client \
  --from-package /root/smtp-tunnel-client-example-user.tar.gz
```

Alternatively, configure the normal Client using `--server-host`, `--server-port`, `--username`, `--secret-file` and `--ca-cert` for a private CA. The DNS name must match the certificate. No custom CA means system CA verification, not insecure verification.

### Reverse mode

Create a strong shared secret on one host and transfer it securely to the other. Do not expose it in arguments, Git or chat logs.

```bash
sudo sh -c 'umask 077; python3 -c "import secrets; print(secrets.token_urlsafe(32))" > /root/reverse.secret'
```

Use the same secret and username on both nodes. Replace `access.example.com`, `admin@example.com` and the documentation IP in the following examples. Restrict incoming tunnel connections to the real Exit Node source address. A reachable TCP listener (and, if using ACME HTTP-01, reachable TCP/80) is required.

**Access Node** (IPv4 example, Let's Encrypt HTTP-01):

```bash
sudo bash install.sh --role client --mode reverse-listen \
  --listen-host 0.0.0.0 --reverse-port 587 \
  --reverse-domain access.example.com \
  --reverse-cert-mode letsencrypt --letsencrypt-challenge http-01 \
  --letsencrypt-email admin@example.com \
  --allowed-dialer-ip 192.0.2.20 \
  --username example-user --secret-file /root/reverse.secret \
  --socks-host 127.0.0.1 --socks-port 1080 \
  --production-reverse-tuning --non-interactive --yes
```

For an IPv6 connection, use `--listen-host '::'` and the actual Exit IPv6 address or CIDR in `--allowed-dialer-ip` (documentation example `2001:db8::20`). The Access DNS record, firewall and ACME challenge must match the reachable path. A DNS-01 challenge, existing certificate (`--reverse-cert-mode existing` with certificate/key paths), or private CA (`--reverse-cert-mode private-ca`) is also possible. Private CA deployments require the public CA certificate on the Exit; never transfer the Access private key.

**Exit Node** (hostname may resolve via IPv4 or IPv6):

```bash
sudo bash install.sh --role server --mode reverse-dial \
  --reverse-host access.example.com --reverse-port 587 \
  --reverse-domain access.example.com --tls-verify-mode system-ca \
  --username example-user --secret-file /root/reverse.secret \
  --production-reverse-tuning --non-interactive --yes
```

For a private CA use `--tls-verify-mode private-ca --reverse-ca-cert /path/to/ca.crt`. A deliberately verified certificate fingerprint is another supported reverse option; plan certificate rotation accordingly. mTLS is not implemented. The Exit Node needs outbound connectivity to the Access Node, not an inbound tunnel port. Configure both address families' firewall rules as required; the installer only assists with supported firewall helpers.

### Recommended reverse profile

The opt-in `--production-reverse-tuning` preset selects the following starting point for new installs (unless an applicable explicit option overrides it):

```yaml
tunnel:
  connections: 8             # fixed-mode fallback, not adaptive target
  adaptive_connections: true
  min_connections: 4
  max_connections: 8
  scale_up_active_channels: 2
  scale_down_idle_seconds: 180
  keepalive_interval: 90
  keepalive_timeout: 240
performance:
  profile: throughput
metrics:
  enabled: true
  log_interval: 30
  verbose: false
transport:
  reverse_flow_control: true
  reverse_fair_scheduling: true
  reverse_load_aware_selection: false
  reverse_notsent_lowat: 262144
  reverse_tcp_congestion: system
logging:
  log_destinations: false
  log_session_events: true
  log_metrics: true
```

The pool settings apply to the Reverse Exit dialer; the Access negotiates FC1 and distributes incoming channels. The 4–8 range is a practical starting point, not a universal optimum or a new runtime cap. Existing explicit configuration is not rewritten by the updater. Generic normal-mode defaults are unchanged. `scale_up_bytes_per_second` remains accepted for legacy configs but no longer triggers scale-up. The experimental load-aware placement remains off because some mixed-load tests regressed. `system` keeps the existing congestion algorithm (BBR, CUBIC or another installed algorithm); no global sysctl setting is changed.

## Verify service and use SOCKS5

On each host:

```bash
systemctl is-active smtp-tunnel
systemctl is-enabled smtp-tunnel
sudo journalctl -u smtp-tunnel -n 30 --no-pager
```

On the Client or Access Node:

```bash
curl -fsS --noproxy '' -x socks5h://127.0.0.1:1080 https://example.com/ -o /dev/null
```

On a Reverse Exit Node, inspect established sessions and concise metrics:

```bash
ss -tin state established '( dport = :587 )'
sudo journalctl -u smtp-tunnel --since '10 minutes ago' --no-pager | grep 'Reverse status:'
```

If using another port, change the `ss` filter. In a VPN frontend, configure the local SOCKS5 endpoint as a TCP outbound; do not expose it publicly. Application UDP does not pass through this proxy. Test the actual application/device, not just server-side curl. See [benchmark methodology and observations](docs/BENCHMARKS.md).

## Update without reinstalling

For the standard installation layout and service name, fetch the updater from this fork at a fixed release. Run on the corresponding hosts, Access first and Exit second in reverse mode. Do not run the installer or reset your configuration for a code-only update.

```bash
REF=v1.3.3
curl -fsSL "https://raw.githubusercontent.com/AlirezaKF/smtp-tunnel-proxy/$REF/smtp-tunnel-update" -o /tmp/smtp-tunnel-update
sudo bash /tmp/smtp-tunnel-update --ref "$REF"
```

The updater stages one snapshot, checks Python/shell syntax and the active role/configuration, backs up code and restarts the service. It does not change live settings, credentials, certificates, firewall rules or the systemd unit. It automatically rolls back a detected startup-health failure; connectivity and real traffic still need verification. For a verified local source use `--source-dir /path/to/repository`. Custom service names or install paths need manual adaptation; the updater targets the standard layout. An upgrade interrupts active channels; mixed FC1 versions are supported but keeping both peers on the same release is recommended.

Use the exact rollback path printed by the updater:

```bash
sudo bash /var/backups/smtp-tunnel/UPDATE_BACKUP/rollback.sh
```

Do not use the example placeholder path literally. Rollback restores previous code, not live configuration changes made separately. Installer backups have their own rollback script; use the relevant backup type.

## Operations and troubleshooting

| Symptom | Check |
|---|---|
| Service does not start | `systemctl status smtp-tunnel`; validate the relevant `client.py` or `server.py` using `--check -c /etc/smtp-tunnel/config.yaml` with the installed venv. |
| Reverse listener unreachable | DNS A/AAAA, `--listen-host`, chosen IP family, firewall, provider routing and the configured port. |
| TLS/auth failure | Certificate name, expiry, trust chain or pinned fingerprint, matching secret/username and system clocks. Never bypass verification as a speed fix. |
| All sessions disappear together | Check PID/start time, systemd logs, timers/cron/watchdogs on both hosts. A healthy tunnel must not be restarted merely because an unrelated egress IP probe changes. |
| Slow interactive traffic | Compare small/large transfers from the actual client, inspect queue/drain maxima and TCP retransmission deltas. Do not assume a single speed test identifies the cause. |
| Pool remains at maximum | Long-lived active channels can prevent scale-down. Inspect demand before lowering the cap or recycling sessions. |

Normal user management: `sudo smtp-tunnel-listusers`, `sudo smtp-tunnel-adduser example-user`, `sudo smtp-tunnel-deluser example-user`. Restart the normal Server after changing its user database. Reverse authentication uses the separate shared secret, not that user database.

The installer enables the standard service unless `--skip-start` is selected. A host reboot interrupts live channels; check service enablement and persistent network/firewall/frontend configuration before relying on automatic recovery. For ACME certificates, verify renewal and whether a service reload/restart is needed after certificate changes. Avoid unrelated periodic forced restarts.

## Diagnostics and tests

Concise 30-second metrics include TCP retransmitted-byte deltas, sampled/matched sockets, median RTT, unsent/write-buffer snapshots and scheduler high-water marks even with `verbose: false`. `tcp_retrans_pct` is **not packet loss**. High-water marks are not interval percentiles or user-perceived latency. For details see [TECHNICAL.md](TECHNICAL.md).

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_update.sh
bash tests/test_installer.sh
```

The test suite uses local TCP/TLS, IPv4 and IPv6 loopback; the installer/updater tests isolate paths and mock system operations. GitHub Actions runs tests, not deployment. Local relay benchmarks do not recreate WAN packet loss. See [benchmarks](docs/BENCHMARKS.md) for the anonymized field observations, reproducible lab method and limitations.

## Security and license

See [SECURITY.md](SECURITY.md). Do not publish credentials, raw configs, private keys, client packages, server addresses or unredacted logs. The active binary stream is carried within TLS; this is not a claim of an independently audited cryptographic protocol or anonymity. License: [GPL-3.0](LICENSE). The existing license and source notices are unchanged.

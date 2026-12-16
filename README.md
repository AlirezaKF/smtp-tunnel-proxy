# SMTP Tunnel Proxy — Installation and Usage Guide

SMTP Tunnel Proxy is a TCP tunnel with a local SOCKS5 listener. It carries client/server traffic through an SMTP-like / STARTTLS connection.

Default normal architecture:

```text
V2Ray / Application
        │
        ▼
Local SOCKS5 on client
127.0.0.1:1080
        │
        ▼
Persistent outbound tunnel
SMTP-like handshake + STARTTLS + auth + binary frames
        │
        ▼
VPS server on port 587
        │
        ▼
Internet
```

Normal mode remains the default and is backward compatible. This version also supports optional true reverse mode:

```text
V2Ray / Application
        |
        v
Access Node in Iran
local SOCKS5 127.0.0.1:1080
reverse listener on port 587
        ^
        |
Exit Node on foreign VPS dials inward
SMTP-like handshake + STARTTLS + auth + binary frames
        |
        v
Internet exit from VPS
```

In reverse mode the Iran-side Access Node is the TLS server and needs the certificate/key. The VPS Exit Node is the TLS client and must verify the Access Node certificate.

> No tunnel can guarantee that it will never be detected or blocked by DPI/firewall systems. This project aims to improve stability, configurability, and remove obvious static fingerprints, but detection is still possible.

---

## Values to Replace

This guide uses placeholders. Replace them before running commands:

```text
GITHUB_USER/REPO_NAME    your GitHub repository path
YOUR_DOMAIN              a domain or hostname that belongs to your VPS
IRAN_SERVER_IP           client server IP address
USERNAME                 tunnel username, for example client1
```

Example:

```text
YOUR_DOMAIN = mail.example.com
USERNAME = client1
```

Do not use domains like `gmail.com`, `outlook.com`, or any domain you do not own.

---

## Installation Layout

After installation:

```text
/opt/smtp-tunnel/                  application files
/opt/smtp-tunnel/venv/             Python virtualenv
/etc/smtp-tunnel/config.yaml       main config
/etc/smtp-tunnel/users.yaml        users and secrets
/etc/smtp-tunnel/certs/            CA and certificates
/etc/systemd/system/smtp-tunnel.service
/var/backups/smtp-tunnel/          backups and rollback.sh
/usr/local/bin/smtp-tunnel-adduser
/usr/local/bin/smtp-tunnel-deluser
/usr/local/bin/smtp-tunnel-listusers
/usr/local/bin/smtp-tunnel-update
```

---

## Requirements

On the foreign VPS:

```text
Ubuntu/Debian Linux
Python 3.8+
Normal mode: port 587 must be open on the VPS
Reverse mode: outbound access to the Access Node reverse port, current tested target 587
A domain or hostname is recommended
```

On the client server:

```text
Ubuntu/Debian Linux
root or sudo access
A free local SOCKS port, usually 127.0.0.1:1080
```

For reverse mode, the Iran-side Access Node must also have an inbound TCP port reachable from the VPS. If the Access Node is behind NAT/CGNAT, true reverse mode requires port forwarding or another rendezvous design.

---

# Reverse Mode Quick Install

Iran-side Access Node with Let's Encrypt HTTP-01:

```bash
curl -fsSL https://raw.githubusercontent.com/AlirezaKF/smtp-tunnel-proxy/main/scripts/bootstrap.sh | sudo bash -s -- \
  --role client \
  --mode reverse-listen \
  --repo AlirezaKF/smtp-tunnel-proxy \
  --ref main \
  --socks-host 127.0.0.1 \
  --socks-port 1080 \
  --reverse-domain ACCESS_DOMAIN \
  --reverse-port 587 \
  --reverse-cert-mode letsencrypt \
  --letsencrypt-challenge http-01 \
  --letsencrypt-email admin@example.com \
  --allowed-dialer-ip VPS_PUBLIC_IP \
  --username reverse1 \
  --secret-file /root/reverse.secret \
  --adaptive-connections \
  --min-connections 2 \
  --max-connections 16 \
  --scale-up-active-channels 2 \
  --scale-up-bytes-per-second 131072 \
  --performance-profile throughput \
  --yes
```

For HTTP-01, `ACCESS_DOMAIN` must resolve to the Iran-side Access Node, public TCP/80 must be reachable, and no other service may occupy port 80 during issuance.

VPS Exit Node:

```bash
curl -fsSL https://raw.githubusercontent.com/AlirezaKF/smtp-tunnel-proxy/main/scripts/bootstrap.sh | sudo bash -s -- \
  --role server \
  --mode reverse-dial \
  --repo AlirezaKF/smtp-tunnel-proxy \
  --ref main \
  --reverse-host ACCESS_DOMAIN \
  --reverse-port 587 \
  --reverse-domain ACCESS_DOMAIN \
  --tls-verify-mode system-ca \
  --username reverse1 \
  --secret-file /root/reverse.secret \
  --connections 16 \
  --adaptive-connections \
  --min-connections 2 \
  --max-connections 16 \
  --scale-up-active-channels 2 \
  --scale-up-bytes-per-second 131072 \
  --performance-profile throughput \
  --yes
```

Firewall recommendation on the Access Node:

```bash
sudo ufw allow from VPS_PUBLIC_IP to any port 587 proto tcp
```

Test from the Access Node:

```bash
curl -x socks5h://127.0.0.1:1080 https://ifconfig.me
```

Verify that multiple reverse sessions are established from the VPS:

```bash
sudo ss -tnp | grep ':587'
sudo journalctl -u smtp-tunnel -f
```

Stage 2 reverse mode uses `tunnel.connections` independent tunnel sessions. New SOCKS channels are assigned to the least-active reverse session. This improves aggregate throughput and concurrent flows when the network benefits from parallel streams. It does not stripe one TCP flow across multiple tunnels, so a single download or single TCP connection can still be limited by one tunnel session.

Final tested production target for this deployment:

```yaml
tunnel:
  connections: 16
  adaptive_connections: true
  min_connections: 2
  max_connections: 16
  scale_up_active_channels: 2
  scale_up_bytes_per_second: 131072
  scale_down_idle_seconds: 180
  scale_down_noise_bytes: 65536
  scale_down_noise_window_seconds: 300
  short_channel_ignore_seconds: 2
  short_channel_ignore_bytes: 65536
  scale_up_min_channel_age_seconds: 2
  scale_up_min_user_bytes: 65536
  session_start_interval_seconds: 2
  session_start_jitter_seconds: 5
  reconnect_global_backoff: true
  reconnect_circuit_breaker_failures: 10
  reconnect_circuit_breaker_window_seconds: 120
  reconnect_circuit_breaker_cooldown: 300
  idle_session_recycle: false
  keepalive_interval: 90
  keepalive_timeout: 240
  connect_timeout: 10

performance:
  profile: throughput

metrics:
  enabled: true
  log_interval: 30
  verbose: false

logging:
  log_destinations: false
  log_session_events: true
  log_metrics: true

transport:
  # Numeric settings inherit performance.profile.
  tcp_nodelay: true
  tcp_keepalive: true
```

Adaptive mode treats very short, small channels as a noise floor. This is useful
when DNS or DoH is intentionally routed through the local SOCKS listener: those
channels are still forwarded normally and counted in diagnostics, but they do
not by themselves scale the reverse pool to `max_connections` or block idle
scale-down.

Real tunnel tests matter more than raw `iperf3` for this path: `iperf3` can connect but pass no useful data while the tunnel still works. In recent tunnel curl tests, port `587` matched the SMTP-like transport best; `2525` is a fallback, and `8443` remains usable but is no longer the current recommended default. Adaptive `2-16` sessions is the recommended quieter daily production setting. Fixed `20` sessions is useful for temporary maximum-speed testing but has a larger idle footprint. Avoid repeated heavy speedtests on a fresh IP/path; start with normal use for 30-60 minutes before stress testing.

Connection-count guidance from deployment testing:

- `4`: conservative
- `8`: improved aggregate throughput
- `12`: good balance
- `16`: current recommended production maximum for this deployment
- `20`: temporary fixed maximum-speed testing; larger idle footprint
- `24`: experimental; may improve download but can hurt upload and increase noise
- `>24`: not recommended without explicit testing

Fixed high-speed mode:

```bash
sudo bash ./install.sh --role server --mode reverse-dial \
  --connections 20 \
  --no-adaptive-connections \
  --performance-profile throughput \
  --migrate-config --non-interactive
```

Count session distribution on the VPS Exit Node:

```bash
sudo journalctl -u smtp-tunnel --since "10 minutes ago" --no-pager \
  | grep -oE '\[reverse session [0-9]+\]' \
  | sort \
  | uniq -c
```

Verify periodic reverse status logs:

```bash
sudo journalctl -u smtp-tunnel -f | grep -i 'Reverse status'
```

Adaptive scale-down is based on user DATA bytes and channel open/close activity.
Keepalive/control frames can increase diagnostic `bytes_in` and `bytes_out`, but
they do not keep the tunnel "busy" for adaptive scale decisions.

Lightweight concurrency test:

```bash
for i in 1 2 3 4 5 6 7 8; do
  curl -sS --max-time 10 \
    -x socks5h://127.0.0.1:1080 \
    -o /dev/null \
    -w "req$i code:%{http_code} total:%{time_total}\n" \
    https://ifconfig.me &
done
wait
```

Four-flow throughput test:

```bash
for i in 1 2 3 4; do
  curl -sS -L --http1.1 --connect-timeout 10 --max-time 25 \
    -x socks5h://127.0.0.1:1080 \
    -o /dev/null \
    -w "flow$i code:%{http_code} bytes:%{size_download} speed:%{speed_download} total:%{time_total}\n" \
    "https://speed.cloudflare.com/__down?bytes=50000000" &
done
wait
```

By default, CONNECT destination hostnames and IPs are redacted in logs. Set `logging.log_destinations: true` only for short debug windows when you need full destination visibility.

For throughput testing, you can temporarily switch the VPS and Access Node to:

```yaml
performance:
  profile: throughput
```

This keeps the same wire protocol. In 1.3.1, `throughput` allows a larger early-DATA buffer and leaves TCP socket autotuning enabled unless explicitly overridden. `balanced` is a conservative baseline; measure on your own path.

Local VPS HTTP baseline test:

```bash
python3 -m http.server 18080 --bind 127.0.0.1
curl -o /dev/null -w "local bytes:%{size_download} speed:%{speed_download} total:%{time_total}\n" \
  http://127.0.0.1:18080/
```

CPU and TCP state checks:

```bash
top -p "$(pgrep -f 'smtp-tunnel|client.py|server.py' | paste -sd, -)"
sudo ss -tinp | grep ':587'
```

Raw reverse-port baseline test:

```bash
# Access Node
sudo systemctl stop smtp-tunnel
sudo iperf3 -s -p PORT --one-off

# Exit Node
iperf3 -c ACCESS_IP -p PORT -P 4 -t 20
```

Recommended tunnel ports to compare: `587`, `2525`, `8443`, `5202`, and `443` if free. The tunnel cannot exceed a bad path, but raw `iperf3` is not a reliable selector here because the real tunnel may pass data when raw iperf3 does not. Server-side HTTP endpoints such as Cloudflare speed tests can rate-limit concurrent curls with HTTP `429`, so treat those results as endpoint-limited when they return tiny byte counts. Mobile speed tests may differ from server-side multi-flow tests, and upload/download can behave differently.

Verify the production reverse session count:

```bash
sudo ss -tnp | grep ':587' | wc -l
```

Expected under load with `max_connections: 16` is up to `16`; idle adaptive daily mode should return toward `min_connections: 2`.

Production status log:

```bash
sudo journalctl -u smtp-tunnel -f | grep -iE 'Reverse status|disconnect|reconnect|failure'
```

Expected idle steady state: `active=2` and `failures=0`. Under real load, adaptive mode can ramp toward `active=16`.

Troubleshooting:

- If user experience is slow, temporarily test fixed `20` or adaptive `min_connections: 4`, `max_connections: 16`.
- If phone download is low but 16 sessions are active, the app may not use enough parallel flows.
- If upload is low, try lowering `max_connections` to `16`.
- If `active` drops below the configured count, inspect firewall and reconnect logs.
- If failures increase or the circuit breaker triggers, reduce `max_connections` and investigate the path/IP.
- If one single download remains slow, future single-flow striping is the relevant optional work.

Let's Encrypt renewal test:

```bash
sudo certbot renew --dry-run
```

DNS-01/manual mode is available with `--reverse-cert-mode letsencrypt --letsencrypt-challenge dns-01`. It requires DNS control. DNS API provider plugins are not automated in Stage 1.

Private CA fallback is available with `--reverse-cert-mode private-ca`. Copy the generated public CA from the Access Node or use the exported reverse-dial bundle, then install the VPS with `--tls-verify-mode private-ca --reverse-ca-cert /path/to/ca.crt`.

Reverse-dial bundles do not include the reverse auth secret unless you explicitly pass `--include-reverse-secret` or answer yes to the installer prompt. Bundles never include the Access Node TLS private key, Let's Encrypt `privkey.pem`, `users.yaml`, or unrelated secrets.

---

# Production Reverse Migration

To migrate an existing reverse-listen Access Node to the tested production port/profile without replacing TLS settings, credentials, SOCKS settings, or Let's Encrypt paths:

```bash
curl -fsSL https://raw.githubusercontent.com/AlirezaKF/smtp-tunnel-proxy/main/scripts/bootstrap.sh | sudo bash -s -- \
  --role client \
  --mode reverse-listen \
  --repo AlirezaKF/smtp-tunnel-proxy \
  --ref main \
  --reverse-port 587 \
  --performance-profile throughput \
  --migrate-config \
  --non-interactive
```

To migrate an existing reverse-dial Exit Node:

```bash
curl -fsSL https://raw.githubusercontent.com/AlirezaKF/smtp-tunnel-proxy/main/scripts/bootstrap.sh | sudo bash -s -- \
  --role server \
  --mode reverse-dial \
  --repo AlirezaKF/smtp-tunnel-proxy \
  --ref main \
  --reverse-port 587 \
  --connections 16 \
  --adaptive-connections \
  --min-connections 2 \
  --max-connections 16 \
  --scale-up-active-channels 2 \
  --scale-up-bytes-per-second 131072 \
  --performance-profile throughput \
  --migrate-config \
  --non-interactive
```

The migration path only changes the requested reverse port, `tunnel.connections` on reverse-dial when passed, explicitly requested adaptive fields, `performance.profile` when passed, and missing runtime defaults under `metrics`, `logging`, `transport` (TCP flags only), and `tunnel.connect_timeout`. Existing explicit transport overrides are preserved.

You can also use the preset flag in reverse mode:

```bash
sudo bash ./install.sh --role server --mode reverse-dial --production-reverse-tuning --migrate-config --non-interactive
```

`--production-reverse-tuning` sets the current production reverse defaults: reverse port `587`, `performance.profile: throughput`, and for reverse-dial `connections: 16`, `adaptive_connections: true`, `min_connections: 2`, `max_connections: 16`, `scale_up_active_channels: 2`, `scale_up_bytes_per_second: 131072`, `scale_down_idle_seconds: 180`, `keepalive_interval: 90`, and `keepalive_timeout: 240` unless those values were explicitly provided.

---

# VPS IP Change Without Reinstall

Changing the foreign VPS public IP does not require reinstalling the tunnel. On the Access Node, update only `client.reverse.allowed_dialer_ips` in `/etc/smtp-tunnel/config.yaml`, then allow the new VPS IP in the firewall:

```bash
sudo ufw allow from NEW_VPS_IP to any port 587 proto tcp
sudo systemctl restart smtp-tunnel
```

Then restart the Exit Node service:

```bash
sudo systemctl restart smtp-tunnel
```

Verify:

```bash
sudo ss -tnp | grep ':587'
sudo journalctl -u smtp-tunnel -f | grep -iE 'Reverse status|disconnect|reconnect|failure'
```

Do not rewrite reverse domain, certificate paths, Let's Encrypt settings, username, secret file path, SOCKS host/port, or performance profile for an IP-only VPS change.

Path checks:

```bash
nc -vz -w5 ACCESS_DOMAIN 587
sudo tcpdump -ni any host VPS_IP and port 587
```

ICMP/ping alone is not conclusive.

---

# Clean Reverse Reinstall

Preserve only the shared reverse secret before a clean reinstall:

```bash
sudo mkdir -p /root/smtp-tunnel-keep
sudo cp /etc/smtp-tunnel/reverse.secret /root/smtp-tunnel-keep/reverse.secret
sudo chmod 600 /root/smtp-tunnel-keep/reverse.secret
```

Clean removal:

```bash
sudo systemctl stop smtp-tunnel 2>/dev/null || true
sudo systemctl disable smtp-tunnel 2>/dev/null || true
sudo rm -f /etc/systemd/system/smtp-tunnel.service
sudo rm -rf /opt/smtp-tunnel
sudo rm -rf /etc/smtp-tunnel
sudo rm -rf /var/log/smtp-tunnel
sudo rm -f /usr/local/bin/smtp-tunnel-*
sudo systemctl daemon-reload
sudo systemctl reset-failed
```

Do not remove `/etc/letsencrypt`, Xray/3x-ui files, or `/root/smtp-tunnel-keep/reverse.secret` during tunnel reinstall.

---

# Fresh Install on the VPS, Server Role

If you want a clean install, remove the previous installation first:

```bash
sudo systemctl stop smtp-tunnel 2>/dev/null || true
sudo systemctl disable smtp-tunnel 2>/dev/null || true

sudo pkill -f 'python.*server.py' 2>/dev/null || true
sudo pkill -f 'python.*client.py' 2>/dev/null || true
sudo pkill -f smtp-tunnel 2>/dev/null || true

sudo rm -f /etc/systemd/system/smtp-tunnel.service
sudo rm -rf /opt/smtp-tunnel
sudo rm -rf /etc/smtp-tunnel
sudo rm -rf /var/log/smtp-tunnel
sudo rm -f /usr/local/bin/smtp-tunnel-*

sudo systemctl daemon-reload
sudo systemctl reset-failed

sudo ss -ltnp | grep ':587' || true
```

If the final command prints nothing, port 587 is free.

Install the server:

```bash
curl -fsSL https://raw.githubusercontent.com/GITHUB_USER/REPO_NAME/main/scripts/bootstrap.sh | sudo bash -s -- \
  --role server \
  --repo GITHUB_USER/REPO_NAME \
  --ref main \
  --hostname YOUR_DOMAIN \
  --listen-port 587 \
  --ehlo-name YOUR_DOMAIN \
  --service-name smtp-tunnel \
  --export-client-package \
  --yes
```

Choose a simple username during installation:

```text
client1
client2
iran1
```

The secret may be complex, but the username should stay simple.

---

## Recommended Interactive Server Answers

If the installer prompts you:

```text
systemd service name: press Enter
server listen host: press Enter
server listen port: press Enter
public hostname/domain: YOUR_DOMAIN
EHLO name: press Enter
Generate private CA and server certificate now? y
Create the first user now? y
username: USERNAME
secret: press Enter to auto-generate, or enter a strong secret manually
Export a client bundle to /root for this user? y
```

A successful install should show:

```text
Generating private CA and server certificate
OK: server config is valid
Service is active: smtp-tunnel
Client service bundle created
```

---

## Check the Server

On the VPS:

```bash
sudo systemctl status smtp-tunnel --no-pager
sudo journalctl -u smtp-tunnel -n 100 --no-pager
sudo ss -ltnp | grep ':587' || true
sudo ls -lh /etc/smtp-tunnel/certs/
ls -lh /root/smtp-tunnel-client-*.tar.gz
```

Validate the config:

```bash
sudo /opt/smtp-tunnel/venv/bin/python /opt/smtp-tunnel/server.py \
  -c /etc/smtp-tunnel/config.yaml \
  --check
```

Expected result:

```text
OK: server config is valid
```

---

# Add a New User on the Server

Create a new user:

```bash
cd /opt/smtp-tunnel
sudo ./smtp-tunnel-adduser USERNAME --output-dir /root
sudo systemctl restart smtp-tunnel
```

Or, if the wrapper is installed correctly:

```bash
sudo smtp-tunnel-adduser USERNAME --output-dir /root
sudo systemctl restart smtp-tunnel
```

This should create a client package:

```text
/root/smtp-tunnel-client-USERNAME.tar.gz
```

List users:

```bash
sudo smtp-tunnel-listusers
```

Delete a user:

```bash
sudo smtp-tunnel-deluser USERNAME
sudo systemctl restart smtp-tunnel
```

Important: the server reads `users.yaml` at startup, so restart the service after adding or deleting users.

---

# Copy the Client Package to the Client Server

On the VPS:

```bash
scp /root/smtp-tunnel-client-USERNAME.tar.gz root@IRAN_SERVER_IP:/root/
```

If the filename is different:

```bash
ls -lh /root/smtp-tunnel-client-*.tar.gz
```

---

# Fresh Install on the Client Server, Client Role

Remove any previous installation first:

```bash
sudo systemctl stop smtp-tunnel 2>/dev/null || true
sudo systemctl disable smtp-tunnel 2>/dev/null || true

sudo pkill -f 'python.*server.py' 2>/dev/null || true
sudo pkill -f 'python.*client.py' 2>/dev/null || true
sudo pkill -f smtp-tunnel 2>/dev/null || true

sudo rm -f /etc/systemd/system/smtp-tunnel.service
sudo rm -rf /opt/smtp-tunnel
sudo rm -rf /etc/smtp-tunnel
sudo rm -rf /var/log/smtp-tunnel
sudo rm -f /usr/local/bin/smtp-tunnel-*

sudo systemctl daemon-reload
sudo systemctl reset-failed

sudo ss -ltnp | grep ':1080' || true
```

If port 1080 is already in use, stop the conflicting service or choose another SOCKS port during client installation.

Install the client from the package:

```bash
curl -fsSL https://raw.githubusercontent.com/GITHUB_USER/REPO_NAME/main/scripts/bootstrap.sh -o /root/bootstrap.sh

sudo bash /root/bootstrap.sh \
  --role client \
  --repo GITHUB_USER/REPO_NAME \
  --ref main \
  --from-package /root/smtp-tunnel-client-USERNAME.tar.gz
```

---

## Check the Client

On the client server:

```bash
sudo systemctl status smtp-tunnel --no-pager
sudo journalctl -u smtp-tunnel -n 100 --no-pager
sudo ss -ltnp | grep ':1080' || true
```

Validate the config:

```bash
sudo /opt/smtp-tunnel/venv/bin/python /opt/smtp-tunnel/client.py \
  -c /etc/smtp-tunnel/config.yaml \
  --check
```

---

# Test the SOCKS Connection

On the client server:

```bash
curl -x socks5h://127.0.0.1:1080 https://ifconfig.me
```

Concurrent test:

```bash
for i in 1 2 3 4 5; do
  curl -x socks5h://127.0.0.1:1080 https://ifconfig.me &
done
wait
```

If an output IP is returned, the tunnel is working.

---

# V2Ray Configuration

Configure V2Ray to use the local SOCKS5 proxy:

```text
SOCKS host: 127.0.0.1
SOCKS port: 1080
SOCKS version: 5
```

For curl and command-line tools, prefer `socks5h` so DNS resolution also goes through the proxy:

```bash
curl -x socks5h://127.0.0.1:1080 https://ifconfig.me
```

---

# Service Management

On both servers:

```bash
sudo systemctl status smtp-tunnel --no-pager
sudo systemctl restart smtp-tunnel
sudo systemctl stop smtp-tunnel
sudo systemctl start smtp-tunnel
sudo journalctl -u smtp-tunnel -f
```

Enable at boot:

```bash
sudo systemctl enable smtp-tunnel
```

---

# Upgrade an Existing Installation

To upgrade without deleting configs or secrets:

On the server:

```bash
curl -fsSL https://raw.githubusercontent.com/GITHUB_USER/REPO_NAME/main/scripts/bootstrap.sh | sudo bash -s -- \
  --role server \
  --repo GITHUB_USER/REPO_NAME \
  --ref main \
  --non-interactive
```

On the client:

```bash
curl -fsSL https://raw.githubusercontent.com/GITHUB_USER/REPO_NAME/main/scripts/bootstrap.sh | sudo bash -s -- \
  --role client \
  --repo GITHUB_USER/REPO_NAME \
  --ref main \
  --non-interactive
```

The installer creates backups before replacing files.

---

# Rollback

If an install or upgrade fails, the installer prints a backup path, for example:

```text
/var/backups/smtp-tunnel/YYYYMMDD-HHMMSS/
```

Rollback:

```bash
sudo /var/backups/smtp-tunnel/YYYYMMDD-HHMMSS/rollback.sh
sudo systemctl daemon-reload
sudo systemctl restart smtp-tunnel
```

---

# Important Config Settings

Config path:

```text
/etc/smtp-tunnel/config.yaml
```

Recommended fresh-install settings:

```yaml
tunnel:
  keepalive_interval: 90
  keepalive_timeout: 240
  reconnect_initial_delay: 2
  reconnect_max_delay: 60
  reconnect_jitter: 0.35

smtp:
  ehlo_name: YOUR_DOMAIN
```

Use your own domain or hostname for `smtp.ehlo_name`.

---

# Certificates and TLS

Server certificate and CA files are created here:

```text
/etc/smtp-tunnel/certs/
```

Important files:

```text
ca.crt
ca.key
server.crt
server.key
```

Only `ca.crt` is needed on the client.

Never upload these files to GitHub:

```text
ca.key
server.key
real users.yaml
real config.yaml containing secrets
real client packages
secret files
```

---

# Troubleshooting

## Service does not start

```bash
sudo systemctl status smtp-tunnel --no-pager
sudo journalctl -u smtp-tunnel -n 150 --no-pager
```

## Server port is not listening

On the VPS:

```bash
sudo ss -ltnp | grep ':587' || true
```

## Client SOCKS port is not listening

On the client server:

```bash
sudo ss -ltnp | grep ':1080' || true
```

## Certificate errors

On the server:

```bash
sudo ls -lh /etc/smtp-tunnel/certs/
```

These files should exist:

```text
ca.crt
server.crt
server.key
```

If they do not exist:

```bash
sudo mkdir -p /etc/smtp-tunnel/certs

sudo /opt/smtp-tunnel/venv/bin/python /opt/smtp-tunnel/generate_certs.py \
  --hostname YOUR_DOMAIN \
  --output-dir /etc/smtp-tunnel/certs

sudo systemctl restart smtp-tunnel
```

## Authentication failed

On the server:

```bash
sudo smtp-tunnel-listusers
sudo journalctl -u smtp-tunnel -n 100 --no-pager
```

After adding a new user:

```bash
sudo systemctl restart smtp-tunnel
```

## Incomplete package

If user creation prints warnings like:

```text
client.py not found
common.py not found
requirements.txt not found
```

run the command from the application directory:

```bash
cd /opt/smtp-tunnel
sudo ./smtp-tunnel-adduser USERNAME --output-dir /root
```

Then inspect the package:

```bash
tar -tzf /root/smtp-tunnel-client-USERNAME.tar.gz | head -50
```

---

# Known Issue

You may see this after installation:

```text
workdir: unbound variable
```

If the following messages appeared before it:

```text
OK: server config is valid
Service is active: smtp-tunnel
Bootstrap complete
```

then installation completed. The `scripts/bootstrap.sh` cleanup logic should still be fixed so it does not reference an undefined variable.

---

# Security Notes

- `users.yaml` contains user secrets.
- Do not publish private keys.
- Do not pass production secrets through command-line arguments.
- Use the package generated for the specific user.
- Restart the server after adding or deleting users.
- A public repository must not contain real configs, real secrets, private keys, or real client packages.

---

# Limitations

- This project does not guarantee that traffic will never be detected or blocked.
- Python/OpenSSL TLS fingerprints remain observable.
- Long-lived TLS over an SMTP-like port may look unusual.
- Reverse mode is optional. Stage 2 supports multiple reverse tunnel sessions for concurrent flows. mTLS and single-flow striping are planned separately.
- Use this tool only in environments where you have authorization and where its use is lawful.

---

# License

See `LICENSE`.

## 1.3.1 reliability update

The binary wire format and reverse TLS verification are unchanged. Normal-mode clients now use system CA verification if no custom CA is provided; a configured missing/invalid CA fails closed. Only explicitly setting `client.allow_insecure_no_ca: true` disables verification in normal mode with no CA configured (unsafe; testing only).

Update from this fork, not the upstream installer. `smtp-tunnel-update` stages a single repository snapshot, checks code and the existing configuration, backs up installed code, and rolls back on a detected restart failure. First replace the old updater from this repository; an old updater may still reference upstream. Use `sudo bash /path/to/new/smtp-tunnel-update --source-dir /path/to/repository` for offline servers, or `--ref COMMIT_SHA` to pin the update. Existing live configuration, credentials, certificates and service files are preserved. Restarting either node interrupts active channels.

For diagnostics, use `metrics.enabled: true`, `metrics.verbose: true` and `metrics.log_interval: 5` on the Exit Node temporarily. `Reverse TCP` reports local sender RTT, cwnd, total retransmissions, application write buffer and local/peer ports; correlate with `Assigned channel` on the Access Node by port (the two nodes allocate session IDs independently). `disconnects` is a process-lifetime counter, including intentional pool stops; `user_total_mbps` measures bytes accepted by the application in both directions, not confirmed TCP delivery. Disable verbose metrics after investigation. Selection is least-active with rotation on ties; no unvalidated throughput claims or automatic loss-based routing.

Regression tests: `python -m unittest discover -s tests -v` from the repository root.

## 1.3.2 — reverse flow-control release candidate

Reverse peers negotiate FC1 after authenticated TLS. It provides an independent 2 MiB credit window per channel in each direction, a receive worker, ordered DATA/CLOSE and a maximum of 16 concurrent channels per FC1 session. TCP-level head-of-line blocking remains. Old peers fall back to the legacy protocol, as do configurations with `transport.reverse_flow_control: false` on either peer. Normal mode keeps the legacy wire protocol. A closed channel does not mark an otherwise healthy session unhealthy.

Adaptive scale-up now requires real active channels to exceed `target * scale_up_active_channels` and all target sessions to be connected. `scale_up_bytes_per_second` remains accepted for backward-compatible configuration but no longer causes scale-up. Equal-occupancy selection prefers the earlier established healthy session instead of rotating on each request; this is not quality-aware routing. Existing pool bounds remain unchanged by the updater. For a constrained path, consider explicitly configuring a smaller adaptive range (e.g. 2–6) after checking demand. The per-session FC1 limit may reject bursts exceeding available channel capacity.

Additional Linux TCP_INFO fields are diagnostic only. Run `python -m unittest discover -s tests -v`, `bash tests/test_update.sh`, and `python tests/benchmark_delay.py --repo "$PWD" --delay-ms 90 --cap-mbps 40`. The delay relay splits TCP connections and does not model kernel packet loss or real WAN congestion control. See the release test report; no WAN throughput improvement is claimed.

## 1.3.3 — latency-oriented release candidate

Reverse FC1 uses a single bounded per-session frame scheduler, 16 KiB DATA
quanta, per-channel FIFO ordering, round-robin service, and a bounded control
burst. TCP_NOTSENT_LOWAT (256 KiB by default, reverse sockets only) limits
unsent backlog without changing global TCP buffers or congestion control.
Existing configs keep their explicit pool limits and TLS/authentication;
normal mode and the FC1 wire protocol remain unchanged.

New optional transport settings (omitting them selects the tested defaults):

```yaml
transport:
  reverse_fair_scheduling: true
  reverse_load_aware_selection: false
  reverse_notsent_lowat: 262144
  reverse_tcp_congestion: system
```

Load-aware placement is experimental and **disabled by default**: the tested
heuristic reduced some median delays but regressed worst-case latency and
mixed upload/download throughput. Do not enable it in production on the basis
of this benchmark. The socket congestion option selects an installed Linux
algorithm only for the outer reverse connection; unsupported values produce a
warning and the actual setting is logged. `0` for NOTSENT_LOWAT leaves the OS
setting unchanged. Turning fair scheduling off and using lowat 0 restores the
old frame scheduling and socket-queue behavior, not every old code path.

Concise metrics include matching-socket TCP interval deltas even when
`verbose: false`, plus scheduler queue and drain high-water marks. The
retransmission fraction is local TCP retransmitted bytes / transmitted bytes,
not packet loss. Newly observed and disappeared sockets are excluded from
interval deltas; `tcp_matched` indicates coverage. Queue/wait high-water
marks cover current sender lifetimes, not only the latest interval.

Verification: `python -m unittest discover -s tests -p 'test_*.py' -v`,
`bash tests/test_update.sh`, and `tests/benchmark_mixed.py` for independent
real peer processes. The delay/rate relay terminates TCP and its ordered
pauses are not actual packet loss. The local comparisons support a limited
latency improvement under some shared-load conditions, not a WAN speed
increase or an elimination of TCP head-of-line blocking. CUBIC was not
available in the test kernel. Treat this as a release candidate until the
actual end-to-end VPN workload confirms a benefit.

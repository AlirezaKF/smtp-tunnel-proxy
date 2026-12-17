#!/usr/bin/env bash
# No real installation or firewall mutation: load installer functions only.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
load_installer() {
    source <(sed '/^main "\$@"$/d' "$ROOT/install.sh")
}
(
    load_installer
    parse_args --role server --mode reverse-dial --production-reverse-tuning
    [[ "$CONNECTIONS:$MIN_CONNECTIONS:$MAX_CONNECTIONS:$ADAPTIVE_CONNECTIONS:$PERFORMANCE_PROFILE" == 8:4:8:1:throughput ]]
    [[ "$KEEPALIVE_INTERVAL:$KEEPALIVE_TIMEOUT:$SCALE_DOWN_IDLE_SECONDS" == 90:240:180 ]]
)
(
    load_installer
    parse_args --role server --mode reverse-dial --production-reverse-tuning --min-connections 9 --max-connections 12 --connections 10 --no-adaptive-connections --performance-profile balanced --reverse-port 2525
    [[ "$CONNECTIONS:$MIN_CONNECTIONS:$MAX_CONNECTIONS:$ADAPTIVE_CONNECTIONS:$PERFORMANCE_PROFILE:$SERVER_PORT" == 10:9:12:0:balanced:2525 ]]
)
(
    load_installer
    parse_args --role server --mode reverse-dial --production-reverse-tuning --max-connections 2
    [[ "$MIN_CONNECTIONS:$MAX_CONNECTIONS" == 2:2 ]]
)
(
    load_installer
    parse_args --role server --mode reverse-dial --production-reverse-tuning --min-connections 10
    [[ "$MIN_CONNECTIONS:$MAX_CONNECTIONS" == 10:10 ]]
)
(
    load_installer
    parse_args --role server --mode normal --production-reverse-tuning
    [[ "$CONNECTIONS:$MIN_CONNECTIONS:$MAX_CONNECTIONS:$ADAPTIVE_CONNECTIONS:$PERFORMANCE_PROFILE" == 1:2:16:0:balanced ]]
)
(
    load_installer
    # Replace the firewall helper with a recording shell function.
    calls=0
    ufw() { calls=$((calls+1)); [[ "$*" == 'allow from 192.0.2.20 to any port 587 proto tcp' || "$*" == 'allow from 2001:db8::20 to any port 587 proto tcp' ]]; }
    MODE=reverse-dial; ROLE=server
    open_firewall_server
    [[ "$calls" -eq 0 ]]
    MODE=reverse-listen; ROLE=client; REVERSE_ALLOWED_DIALER_IPS='192.0.2.20 2001:db8::20'
    open_firewall_server
    [[ "$calls" -eq 2 ]]
)
# Actual bind/preflight checks on the IPv4 and IPv6 loopback, not public IPs.
python - "$ROOT" <<'PY'
import socket, subprocess, sys
root = sys.argv[1]
for family, host in [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')]:
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        port = sock.getsockname()[1]
        command = ['bash', '-c', 'source <(sed \'/^main "\\$@"$/d\' "$1/install.sh"); port_available "$2" "$3"', 'test', root, host, str(port)]
        assert subprocess.run(command).returncode == 1, (host, 'occupied')
    assert subprocess.run(command).returncode == 0, (host, 'free')
PY
echo 'PASS: reverse preset, explicit overrides, range compatibility, normal defaults, mocked firewall, IPv4/IPv6 bind checks'

#!/bin/bash
# Exercise the real update script against isolated paths and a mocked systemctl.
# Does not alter a service or require root; mocks the root check in the temporary copy.
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/install/venv/bin" "$T/config" "$T/backups"
printf '#!/bin/bash\nexec "%s" "$@"\n' "$(command -v python)" > "$T/install/venv/bin/python"
chmod +x "$T/install/venv/bin/python"
# Use Python on PATH (with project dependencies) for the staging check.
cat > "$T/config/config.yaml" <<'EOF'
server:
  mode: reverse-dial
  reverse:
    access_host: localhost
    access_port: 587
    tls_server_name: localhost
    auth_username: test
    auth_secret: test-secret
    tls:
      verify_mode: system-ca
EOF
cp "$T/config/config.yaml" "$T/config.expected"
cat > "$T/bin/systemctl" <<'EOF'
#!/bin/bash
set -eu
case "$1" in
    show) echo "$MOCK_INSTALL/server.py";;
    stop) echo stopped > "$MOCK_STATE";;
    start) echo active > "$MOCK_STATE";;
    is-active)
        if [[ -e "$MOCK_FAIL" ]]; then rm "$MOCK_FAIL"; exit 1; fi
        grep -qx active "$MOCK_STATE";;
    *) exit 2;;
esac
EOF
chmod +x "$T/bin/systemctl"
export PATH="$T/bin:$PATH" MOCK_INSTALL="$T/install" MOCK_STATE="$T/state" MOCK_FAIL="$T/fail"
# Rewrite paths in the *test copy only*, including generated rollback heredoc.
sed -e "s|/opt/smtp-tunnel|$T/install|g" \
    -e "s|/etc/smtp-tunnel|$T/config|g" \
    -e "s|/var/backups/smtp-tunnel|$T/backups|g" \
    -e "s|/run/lock/smtp-tunnel-update.lock|$T/update.lock|g" \
    -e 's/\[\[ \$EUID -eq 0 \]\]/true/' "$ROOT/smtp-tunnel-update" > "$T/update.sh"
printf 'old sentinel\n' > "$T/install/server.py"
# Missing-file staging error must leave service and installed file untouched.
mkdir "$T/incomplete"
if bash "$T/update.sh" --source-dir "$T/incomplete"; then exit 1; fi
grep -qx 'old sentinel' "$T/install/server.py"
[[ ! -e "$MOCK_STATE" ]]
# Complete successful update.
bash "$T/update.sh" --source-dir "$ROOT"
cmp "$ROOT/server.py" "$T/install/server.py"
cmp "$T/config.expected" "$T/config/config.yaml"
# Forced post-start failure must restore the previous bytes and config.
printf 'previous code sentinel\n' > "$T/install/server.py"
touch "$MOCK_FAIL"
if bash "$T/update.sh" --source-dir "$ROOT"; then exit 1; fi
grep -qx 'previous code sentinel' "$T/install/server.py"
cmp "$T/config.expected" "$T/config/config.yaml"
grep -qx active "$MOCK_STATE"
echo 'PASS: staged missing-file rejection, complete update, rollback on restart-health failure, live config preservation'

#!/usr/bin/env bash
# First install only. Never edits the existing gateway or agent network.
set -euo pipefail
umask 077
[[ $(id -u) == 0 ]] || { echo "Run as the NAS administrator." >&2; exit 1; }
[[ $# -ge 4 ]] || { echo "Usage: $0 NAS_TAILSCALE_IP PHONE_TAILSCALE_IP PORT HOST_ID [HOST_ID...]" >&2; exit 1; }
bind=$1; phone=$2; port=$3; shift 3
src=$(cd "$(dirname "$0")" && pwd)
cfg=/etc/desktop-mcp-phone
dest=/usr/local/lib/desktop-mcp-phone
unit=/etc/systemd/system/desktop-mcp-phone.service
account=dmcpphone
[[ $(tailscale ip -4) == "$bind" ]] || { echo "Bind address must be this NAS's Tailscale address." >&2; exit 1; }
python3 - "$bind" "$phone" "$port" "$@" <<'PY'
import ipaddress, re, sys
a,b=map(ipaddress.IPv4Address,sys.argv[1:3])
net=ipaddress.IPv4Network("100.64.0.0/10")
assert a in net and b in net and a != b
assert 1024 <= int(sys.argv[3]) <= 65535 and sys.argv[3].isdigit()
assert len(sys.argv)>4 and all(re.fullmatch("[a-f0-9]{32}",v) for v in sys.argv[4:])
PY
[[ ! -e "$cfg" && ! -e "$dest" && ! -e "$unit" ]] || { echo "Refusing to overwrite an existing installation." >&2; exit 1; }
! getent passwd "$account" >/dev/null || { echo "Controller service account already exists." >&2; exit 1; }
[[ -z $(ss -H -lnt "sport = :$port") ]] || { echo "Port already in use." >&2; exit 1; }
[[ -s /etc/desktop-mcp/mcp-token && -s /etc/desktop-mcp/ca.pem ]] || exit 1
openssl verify -CAfile /etc/desktop-mcp/ca.pem /etc/desktop-mcp/server.pem
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s "$src" -p test_phone_controller.py
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$account"
install -d -o root -g "$account" -m 0750 "$cfg"
install -d -o root -g "$account" -m 0750 "$dest"
install -o root -g "$account" -m 0640 "$src/phone_controller.py" "$src/tunnel_stdio.py" "$dest/"
install -o "$account" -g "$account" -m 0600 /etc/desktop-mcp/mcp-token "$cfg/upstream-token"
install -o root -g "$account" -m 0640 /etc/desktop-mcp/ca.pem "$cfg/upstream-ca.pem"
openssl rand -hex 32 > "$cfg/phone-token"
chown "$account:$account" "$cfg/phone-token"
chmod 0600 "$cfg/phone-token"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1095 -subj '/CN=Desktop MCP Phone CA' -keyout "$cfg/ca.key" -out "$cfg/ca.pem" -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Desktop MCP Phone Controller' -keyout "$cfg/server.key" -out "$cfg/server.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:%s\n' "$bind" > "$cfg/server.ext"
openssl x509 -req -sha256 -days 365 -in "$cfg/server.csr" -CA "$cfg/ca.pem" -CAkey "$cfg/ca.key" -CAcreateserial -extfile "$cfg/server.ext" -out "$cfg/server.pem"
chown "$account:$account" "$cfg/server.key"
chmod 0600 "$cfg/server.key" "$cfg/ca.key"
chmod 0644 "$cfg/ca.pem" "$cfg/server.pem"
openssl verify -CAfile "$cfg/ca.pem" -verify_ip "$bind" "$cfg/server.pem"
hosts=""
for id in "$@"; do hosts+=" --host $id"; done
cat > "$unit" <<EOF
[Unit]
Description=Desktop MCP private Tailscale phone controller
Wants=network-online.target tailscaled.service
After=network-online.target tailscaled.service desktop-mcp-gateway.service

[Service]
Type=simple
User=$account
Group=$account
UMask=0077
ExecStart=/usr/bin/python3 -B $dest/phone_controller.py --bind $bind --phone-ip $phone --port $port --authority $bind:$port --cert $cfg/server.pem --key $cfg/server.key --ca $cfg/upstream-ca.pem --phone-token-file $cfg/phone-token --upstream-token-file $cfg/upstream-token $hosts
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost $phone/32
LimitNOFILE=128
TasksMax=32

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$unit"
systemd-analyze verify "$unit"
systemctl daemon-reload
if ! systemctl enable --now desktop-mcp-phone.service; then
    systemctl disable --now desktop-mcp-phone.service || true
    exit 1
fi
sleep 1
if ! systemctl is-active --quiet desktop-mcp-phone.service || [[ -z $(ss -H -lnt "sport = :$port") ]]; then
    journalctl -u desktop-mcp-phone.service -n 15 --no-pager >&2
    systemctl disable --now desktop-mcp-phone.service || true
    exit 1
fi
echo "Controller ready at https://$bind:$port/mcp; permitted phone: $phone; permitted PCs: $#"
echo "Provision the independent phone token and public CA using a trusted setup channel; do not disclose the upstream token."

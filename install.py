#!/usr/bin/python3 -I
"""Standalone Ubuntu relay installer. Run with python3 -I install.py --help."""
import argparse
import base64
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import struct
import subprocess
import sys
import time


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def hostname(value):
    labels = value.split(".")
    require(len(value) <= 253 and len(labels) >= 2 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels), "Invalid DNS name")
    return value


def public_ip(value):
    ip = ipaddress.ip_address(value)
    require(ip.is_global and not ip.is_multicast and not ip.is_reserved
            and "%" not in value, "Expected public IP")
    return str(ip)


def https(origin, host, source=None):
    stage = "TCP"
    start = time.monotonic()
    try:
        with socket.create_connection((origin, 443), timeout=6,
                                      source_address=(source, 0) if source else None) as raw:
            print("TCP 443 OK %d ms" % ((time.monotonic() - start) * 1000))
            stage = "TLS"
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as stream:
                print("TLS OK", stream.version())
                stage = "HTTP"
                stream.sendall(("GET /api/ping HTTP/1.1\r\nHost: " + host +
                                "\r\nConnection: close\r\n\r\n").encode("ascii"))
                response = http.client.HTTPResponse(stream)
                response.begin()
                print("HTTP", response.status)
                return response.status == 200 and bool(json.loads(response.read(4096)).get("alive"))
    except (OSError, ValueError, AttributeError, http.client.HTTPException) as err:
        print(stage, "failed:", type(err).__name__, getattr(err, "errno", None))
        return False


def stun(origin):
    # A STUN binding response confirms the UDP round trip, not media allocation.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((origin, 3478))
        success = 0
        for _ in range(3):
            tx = os.urandom(12)
            request = struct.pack("!HHI", 1, 0, 0x2112A442) + tx
            try:
                sock.send(request)
                response = sock.recv(2048)
                if (len(response) >= 20 and response[:2] == b"\x01\x01"
                        and response[4:20] == request[4:]
                        and int.from_bytes(response[2:4], "big") == len(response) - 20):
                    success += 1
            except OSError:
                pass
        print("UDP 3478 STUN replies %d/3" % success)
        return success == 3


def check(args):
    try:
        addr = socket.getaddrinfo(args.upstream, 443, type=socket.SOCK_STREAM)
        print("Origin in DNS:", args.origin in {x[4][0] for x in addr})
    except socket.gaierror:
        print("Origin DNS unavailable; using supplied address")
    ok = https(args.origin, args.upstream)
    if args.stun:
        ok = stun(args.origin) and ok
    if args.host:
        for host in (args.host, hostname("turn-" + args.host)):
            try:
                answers = {x[4][0] for x in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
            except socket.gaierror:
                answers = set()
            matches = answers == {args.ip}
            print(host, "DNS OK" if matches else "DNS pending")
            ok = ok and matches
    return ok


def read_peer(args):
    fd = os.open(args.peer_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
                "Use a root-only regular peer file (0600)")
        peer = json.loads(f.read(16384))
    require(peer["origin"] == args.origin and peer["ip"] == args.ip, "Peer addresses differ")
    for item in ("hub_key", "private_key"):
        key = base64.b64decode(peer[item], validate=True)
        require(len(key) == 32 and any(key), "Invalid tunnel key")
    require(re.fullmatch("[a-f0-9]{64}", peer["turn_secret"]), "Invalid relay secret")
    address = ipaddress.IPv4Address(peer["address"])
    require(isinstance(peer["address"], str) and address.is_private and not (address.is_loopback or address.is_link_local
            or address.is_unspecified or address.is_reserved), "Invalid tunnel address")
    return {k: peer[k] for k in ("private_key", "hub_key", "turn_secret", "address")}


def render(name, values):
    return re.sub(r"@@([a-z_]+)@@", lambda m: values[m[1]], TEMPLATES[name])


def shell(script):
    # No generated configuration or credentials in process arguments.
    return subprocess.run(["/bin/bash", "-seu", "-o", "pipefail"],
                          input="umask 077\nrun_step() {\n" + script + "\n}\nrun_step </dev/null\n",
                          text=True, env={"PATH": os.environ["PATH"], "DEBIAN_FRONTEND": "noninteractive",
                                          "LC_ALL": "C", "HOME": "/root"}).returncode


def install(args):
    require(os.geteuid() == 0, "Run installation as root")
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    folder = Path("/etc") / (args.name + "-node")
    values = dict(name=args.name, ip=args.ip, origin=args.origin, upstream=args.upstream,
                  api=args.host, turn=hostname("turn-" + args.host), email=args.email)
    if args.action != "prepare":
        require(args.peer_file, "Supply --peer-file via a private local file")
        values.update(read_peer(args))
    if args.action == "deploy":
        require(args.agree_tos and re.fullmatch(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+", args.email or ""),
                "Certificate issuance needs --email and explicit --agree-tos")
        for host in (values["api"], values["turn"]):
            require({r[4][0] for r in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)} == {args.ip},
                    "Correct DNS before deployment")
    with open("/run/" + args.name + "-node.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print("Checking VPS prerequisites", flush=True)
        require(shell(render("preflight", values)) == 0, "VPS preflight failed")
        if args.action == "prepare":
            print("Preparing dependencies", flush=True)
            require(shell(TEMPLATES["packages"]) == 0, "Package setup failed")
            for image in re.findall(r"^    image: (\S+)$", TEMPLATES["compose.yaml"], re.M):
                subprocess.run(["docker", "pull", image], check=True)
            print("Dependencies ready. No tunnel, certificates or public listeners configured.")
            return
        def stage(template, target):
            dest = folder / (target + ".new")
            dest.unlink(missing_ok=True)
            with open(dest, "x") as file:
                file.write(render(template, values))
        stage("tunnel_config", args.name + ".conf")
        require(shell(render("tunnel", values)) == 0, "Tunnel setup failed")
        require(https(args.origin, args.upstream, values["address"]), "Tunnel API check failed")
        if args.action == "deploy":
            require(shell(render("tls", values)) == 0, "Certificate setup failed")
            for name in ("compose.yaml", "turnserver.conf", "nginx.conf"):
                stage(name, name)
            require(shell(render("services", values)) == 0, "Service startup failed")
        print(args.action, "OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "prepare", "tunnel", "deploy"],
                        help="Read-only diagnostics, packages/images, tunnel, or tunnel plus TLS and services")
    parser.add_argument("--origin", required=True, type=public_ip, help="Primary server IPv4")
    parser.add_argument("--upstream", required=True, type=hostname, help="Primary HTTPS hostname")
    parser.add_argument("--ip", type=public_ip, help="VPS public IP")
    parser.add_argument("--host", type=hostname, help="VPS hostname (also uses turn- prefix)")
    parser.add_argument("--name", default="relay", help="Dedicated service prefix and tunnel device")
    parser.add_argument("--stun", action="store_true", help="Test UDP 3478 during check")
    parser.add_argument("--peer-file", help="Root-only local JSON with ip, origin, address, hub_key, private_key, turn_secret")
    parser.add_argument("--email", help="Certificate contact")
    parser.add_argument("--agree-tos", action="store_true", help="Accept ACME terms for deploy")
    args = parser.parse_args()
    require(":" not in args.origin and args.origin != args.ip, "Invalid origin IPv4")
    require(re.fullmatch("[a-z][a-z0-9]{2,11}", args.name), "Invalid service prefix")
    if args.action != "check" or args.host:
        require(args.host and args.ip and args.host != args.upstream, "Specify --ip and --host for this VPS")
    if args.action == "check":
        raise SystemExit(0 if check(args) else 1)
    install(args)


TEMPLATES = {
    "preflight": r"""test "$(id -u)" = 0
. /etc/os-release
[[ "$ID" == ubuntu && ( "$VERSION_ID" == 24.04 || "$VERSION_ID" == 26.04 ) ]]
[[ "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)" -ge 900000 ]]
[[ "$(df -Pk / | awk 'END{print $4}')" -ge 3000000 ]]
ip -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -Fxq '@@ip@@'
if [[ -f /etc/@@name@@-node/owner ]]; then
    grep -Fxq '@@api@@' /etc/@@name@@-node/owner
else
    test ! -e /etc/@@name@@-node
    test ! -e /etc/amnezia/amneziawg/@@name@@.conf
    test ! -e /sys/class/net/@@name@@
    rules=$(ip -4 rule show)
    if grep -Eq '^11000:|lookup 51888( |$)' <<<"$rules"; then exit 1; fi
    routes=$(ip -4 route show table all)
    if grep -Eq 'table 51888( |$)' <<<"$routes"; then exit 1; fi
    test ! -e /etc/letsencrypt/live/@@name@@-node
    listeners=$(ss -H -ltn 'sport = :80 or sport = :443 or sport = :3478 or sport = :8443 or sport = :8444')
    [[ -z "$listeners" ]]
    install -d -m 700 /etc/@@name@@-node
    printf '%s\n' '@@api@@' > /etc/@@name@@-node/owner
fi
""",
    "packages": r"""umask 022
export NEEDRESTART_MODE=l
apt-get -o DPkg::Lock::Timeout=120 update
apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends \
    ca-certificates curl certbot docker.io docker-compose-v2 software-properties-common \
    python3-launchpadlib gnupg "linux-headers-$(uname -r)"
if ! command -v awg-quick >/dev/null; then
    add-apt-repository --yes --enable-source ppa:amnezia/ppa
    apt-get -o DPkg::Lock::Timeout=120 install -y amneziawg
fi
modprobe amneziawg
systemctl enable --now docker
docker compose version
""",
    "tunnel_config": r"""[Interface]
Address = @@address@@/32
PrivateKey = @@private_key@@
MTU = 1380
Table = off
PostUp = ip route replace @@origin@@/32 dev %i table 51888
PostUp = ip rule add priority 11000 from @@address@@/32 to @@origin@@/32 lookup 51888
PreDown = ip rule del priority 11000 from @@address@@/32 to @@origin@@/32 lookup 51888

[Peer]
PublicKey = @@hub_key@@
Endpoint = @@origin@@:51888
AllowedIPs = @@origin@@/32
PersistentKeepalive = 25
""",
    "tunnel": r"""install -d -m 700 /etc/amnezia/amneziawg
target=/etc/amnezia/amneziawg/@@name@@.conf
if ! cmp -s /etc/@@name@@-node/@@name@@.conf.new "$target"; then
    if systemctl is-active --quiet awg-quick@@@name@@; then
        systemctl stop awg-quick@@@name@@
    fi
    install -m 600 /etc/@@name@@-node/@@name@@.conf.new "$target"
fi
rm -f /etc/@@name@@-node/@@name@@.conf.new
systemctl enable --now awg-quick@@@name@@
ip route get '@@origin@@' from '@@address@@' | grep -q 'dev @@name@@'
""",
    "tls": r"""certbot certonly --standalone --non-interactive --agree-tos --keep-until-expiring \
    --email '@@email@@' --cert-name @@name@@-node -d '@@api@@' -d '@@turn@@'
install -d /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/@@name@@-node <<'HOOK'
#!/bin/sh
set -eu
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/@@name@@-node ] || exit 0
cd /etc/@@name@@-node
docker compose exec -T proxy nginx -t
docker compose exec -T proxy nginx -s reload
HOOK
chmod 700 /etc/letsencrypt/renewal-hooks/deploy/@@name@@-node
systemctl enable --now certbot.timer
""",
    "services": r"""cd /etc/@@name@@-node
# Only the container's unprivileged coturn user needs to read this file.
chown 65534:65534 turnserver.conf.new
chmod 600 turnserver.conf.new
docker compose -f compose.yaml.new config --quiet
docker compose -f compose.yaml.new pull
docker run --rm --network none -v "$PWD/nginx.conf.new:/etc/nginx/nginx.conf:ro" \
    -v /etc/letsencrypt/live/@@name@@-node:/etc/letsencrypt/live/@@name@@-node:ro \
    -v /etc/letsencrypt/archive/@@name@@-node:/etc/letsencrypt/archive/@@name@@-node:ro \
    --entrypoint nginx "$(docker compose -f compose.yaml.new config --images proxy)" -t
for name in compose.yaml nginx.conf turnserver.conf; do
    mv -f "$name.new" "$name"
done
docker compose up -d --force-recreate --wait --wait-timeout 60
docker compose exec -T proxy nginx -t
""",
    "compose.yaml": r"""name: @@name@@-node
services:
  proxy:
    image: nginx@sha256:713fc2ebfd92e8217db451477182ee91944b123d2b1ee9fd5a8c6e91ca6c3a11
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - /etc/letsencrypt/live/@@name@@-node:/etc/letsencrypt/live/@@name@@-node:ro
      - /etc/letsencrypt/archive/@@name@@-node:/etc/letsencrypt/archive/@@name@@-node:ro
      - /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro
    logging: &logs
      driver: local
      options: {max-size: "10m", max-file: "3"}
  turn:
    image: coturn/coturn@sha256:bbefd3e1fdfdc0d58770fe01b581fd8b00d9f3a5580d00acb77cf719a6bc78e3
    network_mode: host
    restart: unless-stopped
    entrypoint: ["turnserver", "-c", "/etc/turnserver.conf"]
    volumes:
      - ./turnserver.conf:/etc/turnserver.conf:ro
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    logging: *logs
""",
    "nginx.conf": r"""user nginx;
worker_processes auto;
error_log /dev/stderr crit;
events { worker_connections 4096; }
stream {
    map $ssl_preread_server_name $destination {
        @@api@@  127.0.0.1:8443;
        @@turn@@ 127.0.0.1:8444;
        default "";
    }
    server {
        listen 443;
        listen [::]:443;
        ssl_preread on;
        proxy_protocol on;
        proxy_pass $destination;
        proxy_timeout 1h;
    }
    server {
        listen 127.0.0.1:8444 ssl proxy_protocol;
        ssl_certificate /etc/letsencrypt/live/@@name@@-node/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/@@name@@-node/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        proxy_pass 127.0.0.1:3478;
        proxy_timeout 1h;
    }
}
http {
    access_log off;
    server_tokens off;
    map $http_upgrade $connection_upgrade { default upgrade; '' close; }
    server {
        listen 127.0.0.1:8443 ssl proxy_protocol;
        server_name @@api@@;
        if ($host != @@api@@) { return 421; }
        ssl_certificate /etc/letsencrypt/live/@@name@@-node/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/@@name@@-node/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        client_max_body_size 256m;
        location ~ ^/(api/|app/|rtc(?:/|$)) {
            proxy_bind @@address@@;
            proxy_pass https://@@origin@@;
            proxy_ssl_server_name on;
            proxy_ssl_name @@upstream@@;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
            proxy_ssl_verify_depth 4;
            proxy_http_version 1.1;
            proxy_set_header Host @@upstream@@;
            proxy_set_header X-Forwarded-For $proxy_protocol_addr;
            proxy_set_header X-Real-IP $proxy_protocol_addr;
            proxy_set_header Forwarded "";
            proxy_set_header X-Forwarded-Host "";
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_read_timeout 1h;
            proxy_send_timeout 1h;
        }
        location / { return 404; }
    }
}
""",
    "turnserver.conf": r"""listening-ip=127.0.0.1
listening-port=3478
relay-ip=@@address@@
min-port=32000
max-port=32999
realm=@@turn@@
fingerprint
use-auth-secret
static-auth-secret=@@turn_secret@@
no-tls
no-udp
no-tcp-relay
no-multicast-peers
no-software-attribute
denied-peer-ip=0.0.0.0-255.255.255.255
denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
allowed-peer-ip=@@origin@@
total-quota=400
user-quota=8
pidfile=/tmp/turnserver.pid
log-file=stdout
""",
}

if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        print("Operation failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)

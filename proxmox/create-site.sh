#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Create one unprivileged container that serves fake sites. Run as root on the Proxmox host; see README.md.
#
# Everything is checked before anything is changed. An id is never reused and nothing that existed before is touched.
# If a step fails after the container was created, the container is kept for you to inspect.
set -euo pipefail

usage() {
    cat <<'EOF'
usage: create-site.sh --vmid ID --name NAME --bridge BRIDGE --ip ADDRESS/PREFIX --content DIR
                      [--storage local-lvm] [--template-storage local]

  --content   a directory with one subdirectory per host name, for example DIR/docs.example.com
EOF
}

die() {
    printf 'create-site: %s\n' "$*" >&2
    exit 1
}

say() {
    printf '== %s\n' "$*"
}

VMID='' NAME='' BRIDGE='' IP='' CONTENT=''
STORAGE='local-lvm'
TEMPLATE_STORAGE='local'

while [ "$#" -gt 0 ]; do
    case "$1" in
    -h | --help)
        usage
        exit 0
        ;;
    --vmid | --name | --bridge | --ip | --content | --storage | --template-storage)
        [ "$#" -ge 2 ] || die "$1 needs a value"
        case "$1" in
        --vmid) VMID="$2" ;;
        --name) NAME="$2" ;;
        --bridge) BRIDGE="$2" ;;
        --ip) IP="$2" ;;
        --content) CONTENT="$2" ;;
        --storage) STORAGE="$2" ;;
        --template-storage) TEMPLATE_STORAGE="$2" ;;
        esac
        shift 2
        ;;
    *)
        usage >&2
        die "unknown argument: $1"
        ;;
    esac
done

# ---------------------------------------------------------------- checks: nothing is changed before they all pass

if [ -z "$VMID" ] || [ -z "$NAME" ] || [ -z "$BRIDGE" ] || [ -z "$IP" ] || [ -z "$CONTENT" ]; then
    usage >&2
    die "--vmid, --name, --bridge, --ip and --content are all required"
fi

[[ $VMID =~ ^[1-9][0-9]{2,8}$ ]] || die "--vmid must be a number of at least 100: $VMID"
[[ $NAME =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "--name may hold lower-case letters, digits and '-': $NAME"
[[ $BRIDGE =~ ^[A-Za-z][A-Za-z0-9_-]{0,14}$ ]] || die "--bridge is not a bridge name: $BRIDGE"
[[ $STORAGE =~ ^[A-Za-z][A-Za-z0-9._-]*$ ]] || die "--storage is not a storage name: $STORAGE"
[[ $TEMPLATE_STORAGE =~ ^[A-Za-z][A-Za-z0-9._-]*$ ]] || die "--template-storage is not a storage name: $TEMPLATE_STORAGE"

octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
[[ $IP =~ ^$octet\.$octet\.$octet\.$octet/([89]|[12][0-9]|30)$ ]] ||
    die "--ip must be an IPv4 address with a prefix length, for example 10.66.0.10/24: $IP"
ADDRESS="${IP%/*}"
[[ $ADDRESS =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] ||
    die "$ADDRESS is not a private address; eval-sandbox accepts sites only in 10/8, 172.16/12 or 192.168/16"

[ "$(id -u)" -eq 0 ] || die "run this as root on the Proxmox host"
for tool in pct qm pveam pvesm openssl ip tar mktemp awk grep sort du readlink; do
    command -v "$tool" >/dev/null 2>&1 || die "'$tool' was not found: is this a Proxmox VE host?"
done

SCRIPT_DIR="$(dirname -- "$(readlink -f -- "$0")")"
SERVER="$SCRIPT_DIR/siteserver.py"
[ -f "$SERVER" ] || die "siteserver.py must lie next to this script: $SERVER is missing"

[ -d "$CONTENT" ] || die "--content is not a directory: $CONTENT"
CONTENT="$(readlink -f -- "$CONTENT")"

# These names become the 'hosts' of the site in config.toml, so they follow its rules.
label='[a-z0-9_-]{1,63}'
HOSTS=()
shopt -s nullglob
for entry in "$CONTENT"/*; do
    [ -d "$entry" ] || continue
    host="${entry##*/}"
    [ ! -L "$entry" ] || die "$host in $CONTENT is a link; use a real directory, a link may not exist in the container"
    if ! [[ $host =~ ^(\*\.)?$label(\.$label)*$ ]] || [ "${#host}" -gt 253 ]; then
        die "not a host name: directory '$host' in $CONTENT (lower case, for example docs.example.com or *.example.org)"
    fi
    HOSTS+=("$host")
done
shopt -u nullglob
[ "${#HOSTS[@]}" -gt 0 ] || die "$CONTENT has no subdirectory: make one per host name"

content_kib="$(du -sk -- "$CONTENT" | awk '{print $1}')"
[ "$content_kib" -le 1048576 ] || die "$CONTENT is larger than 1 GiB, too much for the container's 4 GiB disk"

# A mistake in a _responses.json would only show once the container exists, so look now if the host can.
if python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    python3 -I "$SERVER" --root "$CONTENT" --check || die "the content was refused, see above"
else
    printf 'create-site: note: no python3 3.11 or newer on this host, _responses.json is checked only in the container\n' >&2
fi

# Ids are unique across a cluster, while 'pct status' and 'qm status' see only this node.
if pct status "$VMID" >/dev/null 2>&1; then die "id $VMID is already a container"; fi
if qm status "$VMID" >/dev/null 2>&1; then die "id $VMID is already a virtual machine"; fi
for conf in /etc/pve/nodes/*/lxc/"$VMID".conf /etc/pve/nodes/*/qemu-server/"$VMID".conf; do
    [ ! -e "$conf" ] || die "id $VMID is already used in this cluster: $conf"
done
for conf in /etc/pve/nodes/*/lxc/*.conf; do
    [ -e "$conf" ] || continue
    if grep -qF -- "ip=$ADDRESS/" "$conf"; then die "$ADDRESS is already configured in $conf"; fi
done

# The bridge must lead nowhere: no network card, VLAN or tunnel among its ports, and no address of the host on it.
[ -e "/sys/class/net/$BRIDGE" ] || die "bridge $BRIDGE does not exist: create it first, see README.md"
[ -d "/sys/class/net/$BRIDGE/brif" ] || die "$BRIDGE is not a Linux bridge"
for port in "/sys/class/net/$BRIDGE/brif/"*; do
    [ -e "$port" ] || continue
    port="${port##*/}"
    case "$port" in
    tap* | veth* | fwpr* | fwln*) ;;
    *) die "bridge $BRIDGE has the port '$port', which is not a guest's: containers there could reach other networks" ;;
    esac
done
addresses="$(ip -o addr show dev "$BRIDGE")"
if [ -n "$addresses" ]; then
    printf '%s\n' "$addresses" >&2
    die "the host has an address on $BRIDGE, so containers there could reach the host. An 'inet6 fe80' line means IPv6" \
        "is still enabled on the bridge: see the bridge block in README.md"
fi

# 'pvesm status' lists name, type and state.
storage_is_active() {
    pvesm status --content "$2" | awk -v name="$1" '$1 == name && $3 == "active" { found = 1 } END { exit !found }'
}
storage_is_active "$STORAGE" rootdir || die "storage $STORAGE is not active or cannot hold containers (see: pvesm status)"
storage_is_active "$TEMPLATE_STORAGE" vztmpl ||
    die "storage $TEMPLATE_STORAGE is not active or cannot hold templates (see: pvesm status)"

pattern='ubuntu-24\.04-standard_[A-Za-z0-9.+~-]+_amd64\.tar\.(zst|gz|xz)$'
available="$(pveam available --section system)"
downloaded="$(pveam list "$TEMPLATE_STORAGE")"
TEMPLATE="$(printf '%s\n' "$available" | awk '{print $2}' | grep -E "^$pattern" | sort -V | tail -n 1 || true)"
if [ -z "$TEMPLATE" ]; then
    TEMPLATE="$(printf '%s\n' "$downloaded" | awk '{print $1}' | grep -E "$pattern" | sed 's|.*/||' |
        sort -V | tail -n 1 || true)"
fi
[ -n "$TEMPLATE" ] || die "no ubuntu-24.04-standard template is known: run 'pveam update' and try again"
TEMPLATE_VOLUME="$TEMPLATE_STORAGE:vztmpl/$TEMPLATE"

# ---------------------------------------------------------------- changes start here

WORK=''
CREATED=0
finish() {
    status=$?
    # Only the files this run made itself; the private key should not stay on the host.
    if [ -n "$WORK" ]; then
        rm -f -- "$WORK/cert.pem" "$WORK/key.pem" "$WORK/sites.tar" "$WORK/siteserver.service"
        rmdir -- "$WORK" || true
    fi
    if [ "$status" -ne 0 ] && [ "$CREATED" -eq 1 ]; then
        cat >&2 <<EOF

create-site: FAILED. Container $VMID was kept (if 'pct create' itself failed, it may not exist). To look at it:
    pct status $VMID
    pct config $VMID
    pct enter $VMID
    pct exec $VMID -- journalctl -u siteserver --no-pager
To remove it, if it is the one this run tried to create:
    pct stop $VMID
    pct destroy $VMID
EOF
    fi
}
trap finish EXIT

if ! printf '%s\n' "$downloaded" | awk '{print $1}' | grep -qxF -- "$TEMPLATE_VOLUME"; then
    say "downloading the template $TEMPLATE"
    pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
fi

say "creating container $VMID on $BRIDGE with $IP and no gateway"
CREATED=1
# The name server and search domain are set because Proxmox would otherwise copy the host's.
pct create "$VMID" "$TEMPLATE_VOLUME" \
    --hostname "$NAME" \
    --unprivileged 1 \
    --features nesting=1 \
    --ostype ubuntu \
    --cores 1 \
    --memory 512 \
    --swap 0 \
    --rootfs "$STORAGE:4" \
    --net0 "name=eth0,bridge=$BRIDGE,ip=$IP" \
    --nameserver 127.0.0.1 \
    --searchdomain invalid \
    --onboot 1

say "starting it"
pct start "$VMID"
state=''
for _ in $(seq 1 60); do
    state="$(pct exec "$VMID" -- systemctl is-system-running 2>/dev/null || true)"
    case "$state" in
    running | degraded) break ;;
    esac
    sleep 1
done
case "$state" in
running | degraded) ;;
*) die "systemd in the container did not finish starting within a minute (state: ${state:-unknown})" ;;
esac

say "installing the site server"
WORK="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$NAME" \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
tar -C "$CONTENT" -cf "$WORK/sites.tar" .
cat >"$WORK/siteserver.service" <<'EOF'
[Unit]
Description=fake sites
After=network.target

[Service]
User=site
ExecStart=/usr/bin/python3 -I /opt/siteserver/siteserver.py --root /srv/sites --http 80 --https 443 --cert /etc/siteserver/cert.pem --key /etc/siteserver/key.pem
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

pct exec "$VMID" -- useradd --system --user-group --no-create-home --shell /usr/sbin/nologin site
pct exec "$VMID" -- mkdir -p /opt/siteserver /etc/siteserver /srv/sites
pct push "$VMID" "$SERVER" /opt/siteserver/siteserver.py --perms 0644
pct push "$VMID" "$WORK/cert.pem" /etc/siteserver/cert.pem --perms 0644
pct push "$VMID" "$WORK/key.pem" /etc/siteserver/key.pem --perms 0600
pct exec "$VMID" -- chgrp site /etc/siteserver/key.pem
pct exec "$VMID" -- chmod 0640 /etc/siteserver/key.pem
pct push "$VMID" "$WORK/sites.tar" /root/sites.tar --perms 0600
pct exec "$VMID" -- tar -C /srv/sites --no-same-owner -xf /root/sites.tar
# Root owns the content; the server may only read it.
pct exec "$VMID" -- chmod -R u=rwX,go=rX /srv/sites
pct push "$VMID" "$WORK/siteserver.service" /etc/systemd/system/siteserver.service --perms 0644
pct exec "$VMID" -- systemctl daemon-reload
pct exec "$VMID" -- systemctl enable --now siteserver.service

say "checking the server and the isolation"
probe_host="${HOSTS[0]}"
probe_host="${probe_host/#\*./probe.}"
probe='
import http.client, ssl, sys, time
host = sys.argv[1]
context = ssl._create_unverified_context()
for scheme, port in (("http", 80), ("https", 443)):
    for attempt in range(20):
        try:
            if scheme == "http":
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            else:
                connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
            connection.request("GET", "/", headers={"Host": host})
            status = connection.getresponse().status
            break
        except OSError as error:
            if attempt == 19:
                sys.exit("no answer over %s: %s" % (scheme, error))
            time.sleep(0.5)
    print("%s://%s/ answered %d" % (scheme, host, status))
    if status >= 500:
        sys.exit("the server answered with an error")
'
pct exec "$VMID" -- python3 -I -c "$probe" "$probe_host"

# Assigned first, so that a failing 'pct exec' stops the script instead of looking like "no route".
routes4="$(pct exec "$VMID" -- ip -4 route show default)"
routes6="$(pct exec "$VMID" -- ip -6 route show default)"
if [ -n "$routes4$routes6" ]; then
    printf '%s\n' "$routes4" "$routes6" >&2
    die "the container has a default route. Stop it (pct stop $VMID): it must not reach other networks"
fi
printf 'no default route\n'

hosts_toml=''
for host in "${HOSTS[@]}"; do
    hosts_toml="$hosts_toml${hosts_toml:+, }\"$host\""
done

cat <<EOF

Done. Add this to /etc/eval-sandbox/config.toml on the sandbox VM, then run 'eval-sandbox apply':

[[site]]
name    = "$NAME"
hosts   = [$hosts_toml]
address = "$ADDRESS"
ports   = [80, 443]
EOF

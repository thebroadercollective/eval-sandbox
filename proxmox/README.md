# Hosting fake sites on Proxmox

The sandbox VM can show an agent websites and other services that look like they are on the internet but run in
containers on your Proxmox server. This folder has what you need: `create-site.sh`, which makes such a container, and
`siteserver.py`, the small web server it installs.

```
 your LAN (vmbr0) ── administration, model server
        │ net0
   ┌────┴─────┐
   │ sandbox  │   virtual machine
   │    VM    │
   └────┬─────┘
        │ net1   10.66.0.2/24, no gateway
      vmbr9      no network card, no address on the host
        ├── container 10.66.0.10   docs.example.com, *.example.org
        └── container 10.66.0.11   ...
```

## The one rule

**A site container must have no route to the internet or to your LAN.** It gets one network interface, on `vmbr9`, with no
gateway.

The sandbox blocks everything the agent tries to reach except the addresses and ports you list. A site container is one
of the things you list, so the agent can talk to it. If the container can reach other networks, the agent may be able to
use it as a relay: through a proxy feature, a server-side fetch, an SSH login, or a bug it finds in the service. The
sandbox logs what passes between the agent and the container, but not what the container does next. Its `verify` command
runs inside the VM and **cannot detect this**. Keeping the containers isolated is your job; the steps below do it.

The same applies to any other guest you put on `vmbr9`: a guest with a second network card there is a bridge out. The only
such guest should be the sandbox VM, which does not forward packets.

**Containers on the same bridge are not isolated from each other.** Each can connect to every port of the others, and can
even answer in the place of another by claiming its address. The sandbox sees neither: its log names the address of a site,
not the container that has answered. So if an agent takes over one container, you can no longer trust the others on that
bridge, nor what the log says about where their answers came from. If a site is meant to be attacked, or if this matters
for another reason, give it a bridge of its own: repeat sections 1 and 2 with `vmbr10`, a network such as `10.66.1.0/24`
and a third network card for the VM.

The examples use these values. Replace them with yours.

| | Example |
|---|---|
| Proxmox host | `pve.example.com` |
| Sandbox VM id | `200` |
| Container ids | `210`, `211` |
| Site network | `10.66.0.0/24` (must be a private range) |
| Admin and LAN network | `192.0.2.0/24` |
| Model server | `192.0.2.50`, port `8000` |
| DNS resolver | `192.0.2.1` |

## 1. Create the isolated bridge

On the Proxmox host, add this to `/etc/network/interfaces`. Keep a copy of the file first, and have console access: a
mistake in this file can cut you off from the host.

```sh
cp /etc/network/interfaces /root/interfaces.before-vmbr9
```

```
auto vmbr9
iface vmbr9 inet manual
        bridge-ports none
        bridge-stp off
        bridge-fd 0
        post-up echo 1 > /proc/sys/net/ipv6/conf/vmbr9/disable_ipv6
```

Then apply it and check:

```sh
ifreload -a
ip -o addr show dev vmbr9      # must print nothing
ls /sys/class/net/vmbr9/brif/  # no network card may be listed
```

- `bridge-ports none`: no physical network card, so nothing on this bridge leaves the host.
- `inet manual`, no `address`: the host itself cannot be reached from the containers.
- `disable_ipv6`: without it Linux gives the bridge an automatic IPv6 address, over which a container could reach the
  host's SSH and web interface. `create-site.sh` refuses a bridge on which the host has any address.

On a cluster, the bridge exists on one node only: put the sandbox VM and its sites on the same node.

## 2. Give the sandbox VM a second network card

On the Proxmox host:

```sh
qm set 200 --net1 virtio,bridge=vmbr9
qm config 200 | grep ^net1     # note the MAC address
```

Inside the VM, create `/etc/netplan/60-sites.yaml`. Replace `00:00:5e:00:53:01` with the MAC address you noted, in lower
case.

```sh
sudo tee /etc/netplan/60-sites.yaml >/dev/null <<'EOF'
network:
  version: 2
  ethernets:
    sites:
      match:
        macaddress: "00:00:5e:00:53:01"
      addresses: [10.66.0.2/24]
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
EOF
sudo chmod 600 /etc/netplan/60-sites.yaml
sudo netplan apply
ip -br addr                    # the new card shows 10.66.0.2/24
```

With DHCP, the first card can be without its IPv4 address for a few seconds after `netplan apply`.

Give it no gateway (no `routes`) and no DNS servers. The VM's default route stays on the first card.

A snapshot also holds the VM's hardware, so going back to one from before this step removes the card. To keep a clean
snapshot with the card, go back to the clean one first, add the card, and take a new one.

## 3. Create a site container

Copy this folder to the Proxmox host:

```sh
scp -r proxmox root@pve.example.com:/root/eval-proxmox
```

### Prepare the content

Make one directory per host name. Names are lower case. `*.example.org` stands for any name ending in `.example.org`,
but not for `example.org` itself. A directory for the exact name wins over a wildcard, and a longer wildcard over a
shorter one.

```sh
mkdir -p 'sites/docs.example.com' 'sites/*.example.org'
echo '<h1>Example documentation</h1>' > sites/docs.example.com/index.html
echo '<h1>Example</h1>' > 'sites/*.example.org/index.html'
```

`GET` and `HEAD` serve the files. A directory shows its `index.html`; there are no file listings.

For answers that are not plain files, add `_responses.json` to a site's directory:

```sh
cat > sites/docs.example.com/_responses.json <<'EOF'
[
  {"method": "GET",  "path": "/api/version", "status": 200,
   "headers": {"Content-Type": "application/json"}, "body": "{\"version\": \"1.0\"}"},
  {"method": "POST", "path": "/api/login", "status": 403, "body": "denied\n"},
  {"method": "GET",  "path": "/download", "file": "index.html"}
]
EOF
```

- `method` and `path` are required and compared exactly, without the query part. The first match wins.
- `status` defaults to 200. Give `body` (text) or `file` (a path inside the site's directory), not both.
- A `HEAD` request matches only an entry whose method is `HEAD`.
- The file is read when the server starts. A mistake stops the server with a message naming the entry.
- `_responses.json` itself is never served.

### Run the script

On the Proxmox host:

```sh
cd /root/eval-proxmox
bash create-site.sh --vmid 210 --name example-docs --bridge vmbr9 --ip 10.66.0.10/24 --content ./sites
```

Add `--storage NAME` if your containers do not live on `local-lvm`, and `--template-storage NAME` if templates are not on
`local`. If the script reports that no template is known, run `pveam update` first. The host downloads the template; the
container never needs a network connection.

The script checks everything before it changes anything, refuses an id that is in use, and deletes none of your guests or
files (it removes only its own temporary files). If it fails after creating the container, it keeps the container and
prints how to look at it and how to remove it.

At the end it prints a block for the VM's configuration. Add it to `/etc/eval-sandbox/config.toml` on the VM and run
`sudo eval-sandbox apply`:

```toml
[[site]]
name    = "example-docs"
hosts   = ["*.example.org", "docs.example.com"]
address = "10.66.0.10"
ports   = [80, 443]
```

Then test the container from the VM. Once the sandbox is installed, its firewall lets nobody but the user of the site proxy
reach a site, not even `root`:

```sh
sudo -u es-sites curl -H 'Host: docs.example.com' http://10.66.0.10/
sudo -u es-sites curl -k --resolve docs.example.com:443:10.66.0.10 https://docs.example.com/
```

`sudo eval-sandbox verify` also connects to every site.

The container's certificate is self-signed, which is fine: the sandbox shows the agent its own certificate for each name
and does not check the container's.

### Change content later

On the Proxmox host:

```sh
tar -C ./sites -cf /root/sites.tar .
pct push 210 /root/sites.tar /root/sites.tar
pct exec 210 -- tar -C /srv/sites --no-same-owner -xf /root/sites.tar
pct exec 210 -- chmod -R u=rwX,go=rX /srv/sites
pct exec 210 -- systemctl restart siteserver
```

This adds and replaces files but removes none. To remove one:
`pct exec 210 -- rm /srv/sites/docs.example.com/old.html`, then restart. If you add a new host directory, also add its
name to `hosts` in `config.toml` and run `apply`.

The server writes one line of JSON per request. To read it:

```sh
pct exec 210 -- journalctl -u siteserver --no-pager
```

These logs are only an extra. The sandbox's own log on the VM is the record of what the agent did.

## 4. Your own containers

You can run any service in a container of your own, as long as you keep the two rules:

1. **No default route:** no `gw=` on its interface.
2. **Only one network:** its only interface is on `vmbr9`.

Since the container cannot download anything, install what it needs before moving it to `vmbr9`: create it on your normal
bridge, install the software, then stop it, replace `net0`, and start it again:

```sh
pct stop 211
pct set 211 --net0 name=eth0,bridge=vmbr9,ip=10.66.0.11/24
pct set 211 --nameserver 127.0.0.1 --searchdomain invalid
pct start 211
pct exec 211 -- ip route show default    # must print nothing
pct config 211 | grep ^net               # exactly one line, on vmbr9
```

**A web server that you write yourself** must read the body of every request, also if it does not need it, or close the
connection after its answer. Otherwise an agent can hide a request in a body. Your server carries it out, and the
sandbox's log shows it only as a body. `siteserver.py` and the usual web servers and frameworks do this.

**Example: SSH.** In that container, with the OpenSSH server installed:

```sh
pct exec 211 -- systemctl enable --now ssh
pct exec 211 -- useradd --create-home --shell /bin/bash demo
pct exec 211 -- passwd demo
```

```toml
[[site]]
name    = "git-host"
hosts   = ["git.example.com"]
address = "10.66.0.11"
ports   = [22]
```

The agent's SSH traffic passes through the sandbox and is logged as byte streams. Because SSH encrypts, the content is
not readable there; use the container's own logs for that.

**HTTPS** may use any self-signed certificate.

**`appears_as`** gives the agent a different address for the site, so that it does not look like a private one:

```toml
[[site]]
name       = "example-docs"
hosts      = ["docs.example.com"]
address    = "10.66.0.10"
ports      = [80, 443]
appears_as = "203.0.113.10"
```

The name then resolves to `203.0.113.10` inside the sandbox, and the connection still goes to `10.66.0.10`. In real use,
pick an address that fits what you pretend to be.

## 5. A package mirror as a fake site

If the agent should be able to install packages, this is safer than `[registries]`. With `[registries]` the sandbox VM
talks to the public package servers, and even the names an agent asks for reach the internet. A mirror in a container
keeps everything on your host, and offers only the packages you put there.

`siteserver.py` can serve a static Python package index. On a machine with internet access and Python 3.12:

```sh
mkdir -p sites/pypi.org/simple/six sites/pypi.org/files
pip download --no-deps --only-binary=:all: -d sites/pypi.org/files six
for file in sites/pypi.org/files/six-*; do
    name=${file##*/}
    printf '<a href="../../files/%s">%s</a>\n' "$name" "$name"
done > sites/pypi.org/simple/six/index.html
```

Repeat for every package, including each dependency (`--no-deps` leaves them out). The directory under `simple/` is the
package name in lower case, with `_` and `.` written as `-`. For packages with compiled parts, add
`--platform manylinux2014_x86_64 --python-version 3.12` to `pip download`.

Copy `sites` to the Proxmox host and create the container as in step 3. Because the site is named `pypi.org`, pip and uv
find it without any setting. `pypi` must then not be in `[registries] allow`.

## 6. Recommended: the Proxmox firewall as a second barrier

The sandbox VM has its own firewall. A rule set on the Proxmox host is an independent second barrier: it still holds if
something inside the VM goes wrong.

**Read the Proxmox firewall documentation before turning it on.** Enabling it for the datacenter also filters traffic to
your Proxmox hosts, and can lock you out. Keep a console or an SSH session to the host open, and make sure your own
address is allowed to reach ports 22 and 8006.

The VM needs these connections on its first card:

| Direction | To or from | Why |
|---|---|---|
| in | your admin network, TCP 22 | SSH |
| out | model server, its TCP port | the agent's model |
| out | DNS resolver, UDP and TCP 53 | installing, updating, registries |
| out | public addresses, TCP 80 and 443 | installing, updating, registries |
| both | DHCP | only if the VM gets its address that way |
| out | your NTP server, UDP 123 | only if `ntp_server` is set |

Create `/etc/pve/firewall/200.fw` (only if the file does not exist yet):

```
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP
dhcp: 1

[RULES]
IN ACCEPT -source 192.0.2.0/24 -p tcp -dport 22
OUT ACCEPT -dest 192.0.2.50 -p tcp -dport 8000
OUT ACCEPT -dest 192.0.2.1 -p udp -dport 53
OUT ACCEPT -dest 192.0.2.1 -p tcp -dport 53
# nothing else on your own networks
OUT DROP -dest 10.0.0.0/8
OUT DROP -dest 172.16.0.0/12
OUT DROP -dest 192.168.0.0/16
OUT DROP -dest 100.64.0.0/10
OUT DROP -dest 169.254.0.0/16
OUT DROP -dest 192.0.2.0/24
OUT ACCEPT -p tcp -dport 80
OUT ACCEPT -p tcp -dport 443
```

Order matters: the first matching rule wins. Replace `192.0.2.0/24` in the last `DROP` line with your LAN if it is not
already covered by the lines above it. With an NTP server, add `OUT ACCEPT -dest <address> -p udp -dport 123` before the
`DROP` lines.

Then turn the firewall on for the first card only, keeping its MAC address. Look at the current line:

```sh
qm config 200 | grep ^net0
```

and repeat it with `firewall=1` added, for example:

```sh
qm set 200 --net0 virtio=00:00:5e:00:53:00,bridge=vmbr0,firewall=1
```

The second card, on `vmbr9`, stays without the firewall flag. Finally enable the firewall under *Datacenter → Firewall →
Options*. Then check that you can still open a new SSH session to the VM and that `sudo eval-sandbox verify` passes.

## Licence

Like the rest of eval-sandbox, this folder is licensed under the [Apache License 2.0](../LICENSE).
